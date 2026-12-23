use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Utc};
use serde_json::json;

use crate::config::generate_random_hex_token;
use crate::server::auth::{authorize_and_limit_with_sessions, constant_time_eq};
use crate::server::dto::{LoginRequest, LoginResponse};
use super::{peer_hint, ServerState};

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

