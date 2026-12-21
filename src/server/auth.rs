use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::Json;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::queue::sessions::SessionValidation;
use crate::queue::QueueManager;

const WINDOW_DURATION: Duration = Duration::from_secs(60);

/// Constant-time byte comparison (XOR fold) to prevent Bearer token timing leaks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

pub struct RateLimiter {
    max_per_minute: u32,
    buckets: Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    pub fn new(max_per_minute: u32) -> Self {
        Self {
            max_per_minute: max_per_minute.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, key: &str) -> Result<(), u64> {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(key.to_string()).or_insert((now, 0));

        if now.duration_since(entry.0) >= WINDOW_DURATION {
            *entry = (now, 0);
        }

        if entry.1 >= self.max_per_minute {
            let elapsed = now.duration_since(entry.0);
            let retry_after = WINDOW_DURATION
                .saturating_sub(elapsed)
                .as_secs()
                .max(1);
            return Err(retry_after);
        }

        entry.1 += 1;
        Ok(())
    }
}

pub type AuthError = (StatusCode, HeaderMap, Json<Value>);

pub fn authorize_and_limit_with_sessions(
    expected_master: &str,
    queue: &QueueManager,
    limiter: &RateLimiter,
    headers: &HeaderMap,
    client_ip: &str,
) -> Result<String, AuthError> {
    let Some(token) = extract_bearer_token(headers) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            HeaderMap::new(),
            Json(json!({
                "error": "Missing or invalid Bearer token. Run `crux login <SERVER_URL>` first."
            })),
        ));
    };

    // Hash token prefix so raw tokens are never kept as rate-limit map keys.
    let digest = Sha256::digest(token.as_bytes());
    let key = format!("{:02x}{:02x}:{client_ip}", digest[0], digest[1]);

    if let Err(retry_after) = limiter.check(&key) {
        let mut resp_headers = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp_headers.insert(header::RETRY_AFTER, val);
        }
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            resp_headers,
            Json(json!({
                "error": "Rate limit exceeded",
                "retry_after_sec": retry_after
            })),
        ));
    }

    if constant_time_eq(token.as_bytes(), expected_master.as_bytes()) {
        return Ok(token.to_string());
    }

    match queue.validate_session(token) {
        Ok(SessionValidation::Valid { .. }) => Ok(token.to_string()),
        Ok(SessionValidation::Expired) => Err((
            StatusCode::UNAUTHORIZED,
            HeaderMap::new(),
            Json(json!({
                "error": "Session expired — run `crux login <SERVER_URL>` to renew."
            })),
        )),
        Ok(SessionValidation::Invalid) | Err(_) => Err((
            StatusCode::UNAUTHORIZED,
            HeaderMap::new(),
            Json(json!({
                "error": "Invalid or revoked Bearer token. Run `crux login <SERVER_URL>` to reconnect."
            })),
        )),
    }
}
