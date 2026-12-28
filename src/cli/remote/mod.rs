mod admin;
mod jobs;

pub use admin::{delete_remote_feedback, fetch_remote_feedback_list, fetch_remote_stats, submit_remote_feedback};
pub use jobs::{
    cancel_remote_job, clear_last_remote_job, fetch_job_status, fetch_job_status_with_report,
    fetch_queue, load_last_remote_job, save_last_remote_job, submit_and_wait, submit_job_detached,
};

use std::time::Duration;

use reqwest::Client;

const POLL_INTERVAL: Duration = Duration::from_millis(2500);

#[derive(Debug, Clone, Copy)]
pub struct RemoteLimits {
    pub max_chunks_per_job: usize,
    pub max_request_mb: usize,
    pub context_budget_tokens: Option<usize>,
}

impl Default for RemoteLimits {
    fn default() -> Self {
        Self {
            max_chunks_per_job: 12,
            max_request_mb: 2,
            context_budget_tokens: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RemoteHealth {
    pub version: Option<String>,
    pub active_model: Option<String>,
    pub max_chunks_per_job: usize,
    pub max_request_mb: usize,
    pub context_budget_tokens: Option<usize>,
    pub provider_timeout_sec: Option<u64>,
    pub job_timeout_sec: Option<u64>,
    pub num_ctx: Option<usize>,
    pub think: Option<String>,
    pub structured_output: Option<bool>,
    pub max_output_tokens: Option<usize>,
}

/// Fetches server health metadata (version, active model, limits, context budget) from `GET /api/health`.
pub async fn fetch_server_health(server_url: &str) -> Option<RemoteHealth> {
    let base = server_url.trim_end_matches('/');
    let client = Client::builder().timeout(Duration::from_secs(3)).build().ok()?;
    let resp = client.get(format!("{base}/api/health")).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.json::<serde_json::Value>().await.ok()?;
    Some(RemoteHealth {
        version: body.get("version").and_then(|v| v.as_str()).map(str::to_string),
        active_model: body
            .get("active_model")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string),
        max_chunks_per_job: body
            .get("max_chunks_per_job")
            .and_then(|v| v.as_u64())
            .map(|v| (v as usize).max(1))
            .unwrap_or(12),
        max_request_mb: body
            .get("max_request_mb")
            .and_then(|v| v.as_u64())
            .map(|v| (v as usize).max(1))
            .unwrap_or(2),
        context_budget_tokens: body
            .get("context_budget_tokens")
            .and_then(|v| v.as_u64())
            .map(|v| (v as usize).max(2048)),
        provider_timeout_sec: body
            .get("provider_timeout_sec")
            .and_then(|v| v.as_u64())
            .filter(|&v| v > 0),
        job_timeout_sec: body
            .get("job_timeout_sec")
            .and_then(|v| v.as_u64())
            .filter(|&v| v > 0),
        num_ctx: body
            .get("num_ctx")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize),
        think: body
            .get("think")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        structured_output: body.get("structured_output").and_then(|v| v.as_bool()),
        max_output_tokens: body
            .get("max_output_tokens")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize),
    })
}

/// Fetches server chunk/payload limits from `GET /api/health` (safe fallback for older Hosts).
pub async fn fetch_server_limits(server_url: &str) -> RemoteLimits {
    fetch_server_health(server_url)
        .await
        .map(|h| RemoteLimits {
            max_chunks_per_job: h.max_chunks_per_job,
            max_request_mb: h.max_request_mb,
            context_budget_tokens: h.context_budget_tokens,
        })
        .unwrap_or_default()
}

