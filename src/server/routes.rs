use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;

use crate::cli::ScanFocus;
use crate::config::{generate_random_hex_token, EffectiveConfig};
use crate::core::distiller::DistilledBrief;
use crate::core::graph::{DependencyGraph, GraphNode};
use crate::core::invariants::{extract_invariants, DEFAULT_INVARIANT_BUDGET_TOKENS};
use crate::core::orchestrator::plan_micro_tasks;
use crate::core::scan_job::{execute_scan_job, ScanJobSpec};
use crate::providers::routing::RoutingRole;
use crate::queue::model::NewJobRequest;
use crate::queue::QueueManager;
use crate::reporters::fs_guard::resolve_report_path;
use crate::reporters::model::ScanReport;
use crate::server::auth::{authorize_and_limit_with_sessions, constant_time_eq, RateLimiter};
use crate::server::dto::{
    JobStatusResponse, LoginRequest, LoginResponse, QueueEntry, QueueListResponse,
    SubmitJobRequest, SubmitJobResponse,
};

pub struct ServerState {
    pub expected_token: String,
    pub effective: EffectiveConfig,
    pub queue: Arc<QueueManager>,
    pub rate_limiter: Arc<RateLimiter>,
    pub poll_rate_limiter: Arc<RateLimiter>,
    pub server_ephemeral: bool,
    /// Ephemeral reports held strictly in RAM until fetched once (`Some` -> `take()` -> `None` => 410 Gone).
    pub ephemeral_reports: Arc<Mutex<HashMap<String, Option<ScanReport>>>>,
    /// Abort handles for active background scan tasks so `POST /api/jobs/{id}/cancel` drops in-flight LLM requests immediately.
    pub running_tasks: Arc<Mutex<HashMap<String, tokio::task::AbortHandle>>>,
}

struct RunningTaskGuard {
    map: Arc<Mutex<HashMap<String, tokio::task::AbortHandle>>>,
    job_id: String,
}

impl Drop for RunningTaskGuard {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&self.job_id);
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct JobOwnerQuery {
    pub project_id: String,
    pub actor: String,
    #[serde(default = "default_true")]
    pub include_report: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct QueueQuery {
    pub project_id: Option<String>,
    pub actor: Option<String>,
}

pub async fn health(State(state): State<Arc<ServerState>>) -> impl IntoResponse {
    let active_model = crate::providers::routing::resolve_route(&state.effective.machine, RoutingRole::Scan)
        .ok()
        .map(|r| r.config.model.clone());
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION"),
            "active_model": active_model,
            "max_chunks_per_job": state.effective.machine.queue.max_chunks_per_job,
            "max_request_mb": state.effective.machine.server.max_request_mb,
            "context_budget_tokens": state.effective.machine.budget.default_context_tokens
        })),
    )
}

pub async fn auth_login(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> impl IntoResponse {
    let key = format!("login:{}", peer_hint(&headers));
    if let Err(retry_after) = state.rate_limiter.check(&key) {
        let mut resp_headers = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp_headers.insert(header::RETRY_AFTER, val);
        }
        return (
            StatusCode::TOO_MANY_REQUESTS,
            resp_headers,
            Json(json!({ "error": "Too many login attempts", "retry_after_sec": retry_after })),
        )
            .into_response();
    }

    if !constant_time_eq(req.passphrase.trim().as_bytes(), state.expected_token.as_bytes()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid host passphrase. Check Host's ~/.crux/server.token." })),
        )
            .into_response();
    }

    let actor = if req.actor.trim().is_empty() {
        "client".to_string()
    } else {
        req.actor.trim().to_string()
    };
    let device = if req.device_name.trim().is_empty() {
        "unknown-device".to_string()
    } else {
        req.device_name.trim().to_string()
    };

    let raw_suffix = match generate_random_hex_token() {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };
    let session_token = format!("crux_s_{raw_suffix}");
    let ttl_days = state.effective.machine.server.session_ttl_days;
    let expires_ms = match state
        .queue
        .create_session(&session_token, &actor, &device, ttl_days)
    {
        Ok(ms) => ms,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    let expires_at = if expires_ms == i64::MAX {
        "never".to_string()
    } else {
        DateTime::<Utc>::from_timestamp_millis(expires_ms)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| "unknown".to_string())
    };

    tracing::info!(actor = %actor, device = %device, ttl_days = ttl_days, "CRUX serve issued session");

    (
        StatusCode::OK,
        Json(LoginResponse {
            session_token,
            expires_at,
            ttl_days,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
        }),
    )
        .into_response()
}

pub async fn auth_logout(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let token = match authorize_and_limit_with_sessions(
        &state.expected_token,
        &state.queue,
        &state.rate_limiter,
        &headers,
        peer_hint(&headers),
    ) {
        Ok(t) => t,
        Err(err) => return err.into_response(),
    };

    let _ = state.queue.revoke_session(&token);
    (StatusCode::OK, Json(json!({ "status": "logged_out" }))).into_response()
}

pub async fn submit_job(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<SubmitJobRequest>,
) -> impl IntoResponse {
    if let Err(err) = authorize_and_limit_with_sessions(
        &state.expected_token,
        &state.queue,
        &state.rate_limiter,
        &headers,
        peer_hint(&headers),
    ) {
        return err.into_response();
    }

    if req.project_id.trim().is_empty() || req.actor.trim().is_empty() || req.nodes.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "project_id, actor, and non-empty nodes are required" })),
        )
            .into_response();
    }

    let focus = ScanFocus::parse_lenient(Some(&req.focus));
    let route = RoutingRole::parse_lenient(req.route.as_deref());
    let brief = DistilledBrief {
        content: req.brief_content,
        raw_tokens: req.brief_raw_tokens,
        estimated_tokens: req.brief_tokens,
        redactions_count: 0,
        sources_used: Vec::new(),
        truncated: false,
    };

    let total_code_tokens = req.nodes.iter().map(|n| n.estimated_tokens).sum();
    let nodes = req
        .nodes
        .into_iter()
        .map(|n| GraphNode {
            abs_path: PathBuf::from(&n.rel_path),
            rel_path: n.rel_path,
            hop: n.hop,
            estimated_tokens: n.estimated_tokens,
            content: n.content,
            is_skeleton: n.is_skeleton,
        })
        .collect();
    let graph = DependencyGraph {
        nodes,
        raw_code_tokens: req.graph_raw_code_tokens,
        total_code_tokens,
        redactions_count: 0,
        skipped_files: 0,
        diff_source: None,
        enclosing_overflow: Vec::new(),
    };

    let invariants = extract_invariants(&brief.content, DEFAULT_INVARIANT_BUDGET_TOKENS);
    let plan = plan_micro_tasks(
        &brief,
        &invariants,
        &req.static_findings,
        &graph,
        focus,
        state.effective.machine.budget.default_context_tokens,
    );

    let outcome = match state.queue.enqueue(&NewJobRequest {
        project_id: req.project_id.clone(),
        actor: req.actor.clone(),
        project_name: req.project_name.clone(),
        target: req.target_scope.clone(),
        total_chunks: plan.len().max(1),
    }) {
        Ok(o) => o,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    let ticket = outcome.ticket().clone();
    let is_deduped = outcome.is_deduplicated();
    let is_ephemeral = state.server_ephemeral || req.ephemeral;

    // Zero-Retention Rule #6: log metadata only (NEVER source code, briefs, or tokens).
    tracing::info!(
        job_id = %ticket.job_id,
        project_id = %req.project_id,
        status = if is_deduped { "deduplicated" } else { "queued" },
        micro_tasks = plan.len(),
        "CRUX serve accepted job"
    );

    if !is_deduped {
        let state_bg = Arc::clone(&state);
        let job_id_bg = ticket.job_id.clone();
        let project_id_bg = req.project_id.clone();
        let report_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

        let job_id_track = job_id_bg.clone();
        let running_tasks_bg = Arc::clone(&state_bg.running_tasks);

        let handle = tokio::spawn(async move {
            let _task_guard = RunningTaskGuard {
                map: running_tasks_bg,
                job_id: job_id_bg.clone(),
            };
            let result = execute_scan_job(
                ScanJobSpec {
                    job_id: job_id_bg.clone(),
                    project_id: project_id_bg.clone(),
                    project_name: req.project_name,
                    actor: req.actor,
                    target_scope: req.target_scope,
                    focus,
                    route,
                    ephemeral: is_ephemeral,
                    quiet: true,
                    brief,
                    graph,
                    static_findings: req.static_findings,
                    verify_root: None, // Mode B: client verifies receipts against local disk.
                    report_root,
                },
                &state_bg.effective,
                Some(&state_bg.queue),
            )
            .await;

            match result {
                Ok(out) => {
                    if is_ephemeral {
                        let mut map = state_bg
                            .ephemeral_reports
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        map.insert(job_id_bg.clone(), Some(out.report.clone()));
                    }
                    tracing::info!(
                        job_id = %job_id_bg,
                        project_id = %project_id_bg,
                        status = "completed",
                        duration_ms = out.report.duration_ms,
                        "CRUX serve finished job"
                    );
                }
                Err(_) => {
                    tracing::warn!(
                        job_id = %job_id_bg,
                        project_id = %project_id_bg,
                        status = "failed",
                        "CRUX serve job failed"
                    );
                }
            }
        });
        if !handle.is_finished() {
            let mut map = state
                .running_tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(job_id_track, handle.abort_handle());
        }
    }

    (
        StatusCode::ACCEPTED,
        Json(SubmitJobResponse {
            status: if is_deduped { "deduplicated" } else { "queued" }.to_string(),
            job_id: ticket.job_id,
            position: ticket.position,
            ahead_actors: ticket.ahead_actors,
            estimated_wait_sec: ticket.estimated_wait_sec,
            micro_tasks: plan.len(),
        }),
    )
        .into_response()
}

pub async fn get_job_status(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
    Query(query): Query<JobOwnerQuery>,
) -> impl IntoResponse {
    if let Err(err) = authorize_and_limit_with_sessions(
        &state.expected_token,
        &state.queue,
        &state.poll_rate_limiter,
        &headers,
        peer_hint(&headers),
    ) {
        return err.into_response();
    }

    let job = match state.queue.get_job(&job_id) {
        Ok(Some(j)) => j,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("Job '{job_id}' not found") })),
            )
                .into_response();
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    // UE-02: Strict project_id + actor ownership enforcement.
    if job.project_id != query.project_id || job.actor != query.actor {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "ACCESS_DENIED (UE-02): job belongs to another project or actor" })),
        )
            .into_response();
    }

    let mut report: Option<ScanReport> = None;
    if query.include_report && job.status.as_str() == "completed" {
        let ephemeral_entry = {
            let mut map = state
                .ephemeral_reports
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.get_mut(&job_id).map(Option::take)
        };

        match ephemeral_entry {
            Some(Some(r)) => {
                report = Some(r);
            }
            Some(None) => {
                return (
                    StatusCode::GONE,
                    Json(json!({ "error": "Ephemeral report already retrieved and purged from memory" })),
                )
                    .into_response();
            }
            None => {
                if let Ok(path) = resolve_report_path(
                    &state.effective.reports_dir,
                    &job.project_id,
                    &job.actor,
                    &job.id,
                    "json",
                ) {
                    if let Ok(raw) = fs::read_to_string(path) {
                        report = serde_json::from_str::<ScanReport>(&raw).ok();
                    }
                }
            }
        }
    }

    (
        StatusCode::OK,
        Json(JobStatusResponse {
            job_id: job.id,
            project_id: job.project_id,
            actor: job.actor,
            status: job.status.as_str().to_string(),
            current_step: job.current_step,
            completed_chunks: job.completed_chunks,
            total_chunks: job.total_chunks,
            report,
        }),
    )
        .into_response()
}

pub async fn get_queue(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(query): Query<QueueQuery>,
) -> impl IntoResponse {
    if let Err(err) = authorize_and_limit_with_sessions(
        &state.expected_token,
        &state.queue,
        &state.rate_limiter,
        &headers,
        peer_hint(&headers),
    ) {
        return err.into_response();
    }

    let scope = query.project_id.as_deref().filter(|s| !s.trim().is_empty());
    let requester = query.actor.as_deref().unwrap_or("");
    let show_names = state.queue.show_actor_names();

    let jobs = match state.queue.list_queue(scope, false) {
        Ok(list) => list
            .into_iter()
            .map(|j| QueueEntry {
                job_id: j.id,
                project_id: j.project_id,
                actor: if show_names || (!requester.is_empty() && j.actor == requester) {
                    j.actor
                } else {
                    "teammate".to_string()
                },
                target: j.target,
                status: j.status.as_str().to_string(),
                current_step: j.current_step,
                completed_chunks: j.completed_chunks,
                total_chunks: j.total_chunks,
            })
            .collect(),
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    (StatusCode::OK, Json(QueueListResponse { jobs })).into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct StatsQuery {
    pub project_id: Option<String>,
    pub actor: Option<String>,
    pub since_ms: Option<i64>,
    #[serde(default)]
    pub leaderboard: bool,
    #[serde(default)]
    pub all: bool,
}

pub async fn cancel_job(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
    Query(query): Query<JobOwnerQuery>,
) -> impl IntoResponse {
    if let Err(err) = authorize_and_limit_with_sessions(
        &state.expected_token,
        &state.queue,
        &state.rate_limiter,
        &headers,
        peer_hint(&headers),
    ) {
        return err.into_response();
    }

    let job = match state.queue.get_job(&job_id) {
        Ok(Some(j)) => j,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("Job '{job_id}' not found") })),
            )
                .into_response();
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    // UE-02: Remote clients may only cancel their own job.
    if job.project_id != query.project_id || job.actor != query.actor {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "ACCESS_DENIED (UE-02): you can only cancel your own job." })),
        )
            .into_response();
    }

    match state.queue.cancel_job(&job_id, Some(&query.project_id)) {
        Ok(true) => {
            let aborted = {
                let mut map = state
                    .running_tasks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.remove(&job_id)
            };
            if let Some(handle) = aborted {
                handle.abort();
                tracing::info!(
                    job_id = %job_id,
                    "CRUX serve aborted in-flight worker task immediately"
                );
            }
            if let Ok(resolved) =
                crate::providers::routing::resolve_route(&state.effective.machine, RoutingRole::Scan)
            {
                if resolved.config.provider_type
                    == crate::config::machine::ProviderType::OpenaiCompatible
                {
                    let base_url = resolved
                        .config
                        .base_url
                        .clone()
                        .unwrap_or_else(|| "http://127.0.0.1:11434/v1".to_string());
                    if resolved.config.unload_after_scan
                        || resolved.config.num_ctx.is_some()
                        || crate::providers::ollama::is_likely_ollama_url(&base_url)
                    {
                        let model = resolved.config.model.clone();
                        tokio::spawn(async move {
                            let _ = crate::providers::ollama::unload_ollama_model(&base_url, &model).await;
                        });
                    }
                }
            }
            (
                StatusCode::OK,
                Json(crate::server::dto::CancelJobResponse {
                    job_id,
                    status: "cancelled".to_string(),
                }),
            )
                .into_response()
        }
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": format!("Job '{job_id}' is already finished or cancelled.") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_stats(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(query): Query<StatsQuery>,
) -> impl IntoResponse {
    if let Err(err) = authorize_and_limit_with_sessions(
        &state.expected_token,
        &state.queue,
        &state.rate_limiter,
        &headers,
        peer_hint(&headers),
    ) {
        return err.into_response();
    }

    let scope = if query.all {
        None
    } else {
        query.project_id.as_deref().filter(|s| !s.trim().is_empty())
    };
    let requester = query.actor.as_deref().unwrap_or("");
    let show_names = state.queue.show_actor_names();

    let actor_stats = if !query.leaderboard && !requester.is_empty() {
        state.queue.get_actor_stats(scope, requester, query.since_ms).ok()
    } else {
        None
    };
    let mut leaderboard = if query.leaderboard {
        state.queue.get_leaderboard(scope, query.since_ms).unwrap_or_default()
    } else {
        Vec::new()
    };
    if !show_names {
        for (i, row) in leaderboard.iter_mut().enumerate() {
            if row.actor != requester {
                row.actor = format!("dev-{:02}", i + 1);
            }
        }
    }
    let model_precision = state
        .queue
        .get_model_precision(scope, query.since_ms)
        .unwrap_or_default();

    (
        StatusCode::OK,
        Json(crate::server::dto::StatsResponse {
            actor_stats,
            leaderboard,
            model_precision,
        }),
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct FeedbackListQuery {
    pub project_id: Option<String>,
    #[serde(default)]
    pub all: bool,
    pub limit: Option<usize>,
}

pub async fn submit_feedback(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<crate::server::dto::FeedbackRequest>,
) -> impl IntoResponse {
    if let Err(err) = authorize_and_limit_with_sessions(
        &state.expected_token,
        &state.queue,
        &state.rate_limiter,
        &headers,
        peer_hint(&headers),
    ) {
        return err.into_response();
    }

    let resolved_model = req
        .model
        .filter(|m| !m.trim().is_empty())
        .or_else(|| {
            crate::providers::routing::resolve_route(&state.effective.machine, RoutingRole::Scan)
                .ok()
                .map(|r| r.config.model.clone())
        });

    match state.queue.record_feedback(&crate::queue::feedback::FeedbackInput {
        project_id: req.project_id,
        job_id: req.job_id,
        finding_id: req.finding_id,
        model: resolved_model,
        actor: req.actor,
        verdict: req.verdict,
        pattern_key: req.pattern_key,
        reason: req.reason,
        scope: req.scope,
    }) {
        Ok(id) => (
            StatusCode::OK,
            Json(crate::server::dto::FeedbackResponse {
                id,
                status: "recorded".to_string(),
            }),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn list_feedback(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(query): Query<FeedbackListQuery>,
) -> impl IntoResponse {
    if let Err(err) = authorize_and_limit_with_sessions(
        &state.expected_token,
        &state.queue,
        &state.rate_limiter,
        &headers,
        peer_hint(&headers),
    ) {
        return err.into_response();
    }

    let scope = if query.all {
        None
    } else {
        query.project_id.as_deref().filter(|s| !s.trim().is_empty())
    };
    let limit = query.limit.unwrap_or(50);

    match state.queue.list_feedback(scope, limit) {
        Ok(entries) => (
            StatusCode::OK,
            Json(crate::server::dto::FeedbackListResponse { entries }),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn delete_feedback(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Query(query): Query<JobOwnerQuery>,
) -> impl IntoResponse {
    if let Err(err) = authorize_and_limit_with_sessions(
        &state.expected_token,
        &state.queue,
        &state.rate_limiter,
        &headers,
        peer_hint(&headers),
    ) {
        return err.into_response();
    }

    match state
        .queue
        .delete_feedback(id, Some((&query.project_id, &query.actor)))
    {
        Ok(true) => (
            StatusCode::OK,
            Json(crate::server::dto::DeleteFeedbackResponse {
                id,
                status: "deleted".to_string(),
            }),
        )
            .into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": format!("Feedback entry #{id} not found or owned by another user (UE-02).")
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

fn peer_hint(headers: &HeaderMap) -> &str {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .unwrap_or("direct")
}
