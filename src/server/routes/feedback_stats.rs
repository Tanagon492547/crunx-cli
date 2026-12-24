use std::sync::Arc;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::providers::routing::RoutingRole;
use crate::server::auth::authorize_and_limit_with_sessions;
use super::{peer_hint, JobOwnerQuery, ServerState};

#[derive(Debug, Default, Deserialize)]
pub struct StatsQuery {
    pub project_id: Option<String>,
    pub actor: Option<String>,
    pub since_ms: Option<i64>,
    #[serde(default)]
    pub leaderboard: bool,
    #[serde(default)]
    pub models: bool,
    #[serde(default)]
    pub all: bool,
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
    let model_benchmarks = if query.models {
        state
            .queue
            .get_model_benchmarks(scope, query.since_ms)
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    (
        StatusCode::OK,
        Json(crate::server::dto::StatsResponse {
            actor_stats,
            leaderboard,
            model_precision,
            model_benchmarks,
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

