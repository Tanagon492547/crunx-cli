mod auth;
mod feedback_stats;
mod jobs;

pub use auth::{auth_login, auth_logout};
pub use feedback_stats::{delete_feedback, get_stats, list_feedback, submit_feedback, FeedbackListQuery, StatsQuery};
pub use jobs::{cancel_job, get_job_status, get_queue, submit_job, JobOwnerQuery, QueueQuery};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde_json::json;

use crate::config::EffectiveConfig;
use crate::providers::routing::RoutingRole;
use crate::queue::QueueManager;
use crate::reporters::model::ScanReport;
use crate::server::auth::RateLimiter;

pub struct ServerState {
    pub expected_token: String,
    pub effective: EffectiveConfig,
    /// Optional path to `~/.crux/config.toml` for hot-reloading machine config in production (`None` in unit tests).
    pub config_path: Option<PathBuf>,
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


pub(super) fn load_live_effective(state: &ServerState) -> EffectiveConfig {
    if let Some(ref path) = state.config_path {
        if let Ok(fresh_machine) = crate::config::load_machine_config(path) {
            let mut next = state.effective.clone();
            next.machine = fresh_machine;
            return next;
        }
    }
    state.effective.clone()
}

pub async fn health(State(state): State<Arc<ServerState>>) -> impl IntoResponse {
    let live = load_live_effective(&state);
    let resolved =
        crate::providers::routing::resolve_route(&live.machine, RoutingRole::Scan).ok();
    let active_model = resolved.as_ref().map(|r| r.config.model.clone());
    let provider_timeout_sec = resolved
        .as_ref()
        .map(|r| r.config.timeout_sec.unwrap_or(600));
    let num_ctx = resolved.as_ref().and_then(|r| r.config.num_ctx);
    let think = resolved
        .as_ref()
        .and_then(|r| r.config.think.as_ref().map(ToString::to_string));
    let structured_output = resolved.as_ref().and_then(|r| r.config.structured_output);
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION"),
            "active_model": active_model,
            "max_chunks_per_job": live.machine.queue.max_chunks_per_job,
            "max_request_mb": live.machine.server.max_request_mb,
            "context_budget_tokens": live.machine.budget.default_context_tokens,
            "provider_timeout_sec": provider_timeout_sec,
            "job_timeout_sec": live.machine.queue.job_timeout_sec,
            "num_ctx": num_ctx,
            "think": think,
            "structured_output": structured_output,
            "max_output_tokens": live.machine.budget.max_output_tokens
        })),
    )
}


pub(super) fn peer_hint(headers: &HeaderMap) -> &str {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .unwrap_or("direct")
}
