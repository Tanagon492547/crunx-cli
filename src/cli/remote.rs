use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use reqwest::Client;

use crate::reporters::model::ScanReport;
use crate::server::dto::{
    JobStatusResponse, QueueEntry, QueueListResponse, SubmitJobRequest, SubmitJobResponse,
};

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

/// Submits a redacted job to `POST /api/jobs` and returns the queue ticket immediately (detached mode).
pub async fn submit_job_detached(
    server_url: &str,
    token: &str,
    req: &SubmitJobRequest,
) -> Result<SubmitJobResponse> {
    let base = server_url.trim_end_matches('/');
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("Failed to initialize HTTP client for remote CRUX server")?;

    let resp = client
        .post(format!("{base}/api/jobs"))
        .bearer_auth(token)
        .json(req)
        .send()
        .await
        .with_context(|| format!("Failed to reach CRUX server at {base}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("CRUX server rejected job (HTTP {status}): {body}");
    }

    resp.json()
        .await
        .context("Failed to parse remote job ticket")
}

pub async fn submit_and_wait(
    server_url: &str,
    token: &str,
    req: &SubmitJobRequest,
    timeout_sec: u64,
    quiet: bool,
) -> Result<ScanReport> {
    let base = server_url.trim_end_matches('/');
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("Failed to initialize HTTP client for remote CRUX server")?;

    if !quiet {
        eprintln!("[crux remote] Submitting redacted context to {base}...");
    }

    let resp = client
        .post(format!("{base}/api/jobs"))
        .bearer_auth(token)
        .json(req)
        .send()
        .await
        .with_context(|| format!("Failed to reach CRUX server at {base}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("CRUX server rejected job (HTTP {status}): {body}");
    }

    let ticket: SubmitJobResponse = resp
        .json()
        .await
        .context("Failed to parse remote job ticket")?;

    if !quiet {
        eprintln!(
            "[crux remote] Ticket `{}` ({}): position #{} | ahead: [{}] | ETA ~{}s | {} micro-tasks",
            ticket.job_id,
            ticket.status,
            ticket.position,
            if ticket.ahead_actors.is_empty() {
                "none".to_string()
            } else {
                ticket.ahead_actors.join(", ")
            },
            ticket.estimated_wait_sec,
            ticket.micro_tasks
        );
    }

    let started = Instant::now();
    let inactivity_limit = Duration::from_secs(timeout_sec.max(30));
    let mut last_progress = Instant::now();
    let mut last_status_kind = String::new();
    let mut last_completed_chunks = 0usize;
    let poll_url = format!("{base}/api/jobs/{}", ticket.job_id);
    let mut last_state = String::new();
    let mut last_heartbeat = Instant::now();
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        if last_progress.elapsed() >= inactivity_limit {
            bail!(
                "Timed out waiting for remote job '{}' (no progress for {}s)",
                ticket.job_id,
                inactivity_limit.as_secs()
            );
        }

        let send_fut = client
            .get(&poll_url)
            .query(&[("project_id", &req.project_id), ("actor", &req.actor)])
            .bearer_auth(token)
            .send();
        let status_resp = tokio::select! {
            res = send_fut => res.with_context(|| format!("Failed polling job '{}' on {base}", ticket.job_id))?,
            _ = &mut ctrl_c => {
                return Err(handle_ctrl_c_cancel(base, token, &ticket.job_id, &req.project_id, &req.actor, quiet).await);
            }
        };

        if status_resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let wait_sec = status_resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(5)
                .clamp(1, 60);
            let remaining = inactivity_limit.saturating_sub(last_progress.elapsed());
            if remaining.is_zero() {
                continue;
            }
            if !quiet {
                eprintln!("[crux remote] Rate limited (HTTP 429) — retrying in {wait_sec}s...");
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(wait_sec).min(remaining)) => {}
                _ = &mut ctrl_c => {
                    return Err(handle_ctrl_c_cancel(base, token, &ticket.job_id, &req.project_id, &req.actor, quiet).await);
                }
            }
            continue;
        }

        if status_resp.status() == reqwest::StatusCode::GONE {
            bail!(
                "Report was already retrieved by another client (HTTP 410 Gone). Run `crux report latest` to read the saved report, or `crux queue --all` to check active jobs."
            );
        }

        if !status_resp.status().is_success() {
            let status = status_resp.status();
            let body = status_resp.text().await.unwrap_or_default();
            bail!("CRUX server status error (HTTP {status}): {body}");
        }

        let state: JobStatusResponse = status_resp
            .json()
            .await
            .context("Failed to parse remote job status")?;

        if state.status != last_status_kind || state.completed_chunks > last_completed_chunks {
            last_status_kind = state.status.clone();
            last_completed_chunks = state.completed_chunks;
            last_progress = Instant::now();
        }

        match state.status.as_str() {
            "completed" => {
                if !quiet {
                    eprintln!(
                        "[crux remote] Job `{}` completed on server ({}s).",
                        state.job_id,
                        started.elapsed().as_secs()
                    );
                }
                return state.report.context(
                    "Remote job completed, but server returned no report payload (ephemeral report may already be retrieved).",
                );
            }
            "failed" | "cancelled" => {
                bail!(
                    "Remote job '{}' ended with status '{}' ({})",
                    state.job_id,
                    state.status,
                    state.current_step
                );
            }
            _ => {
                if !quiet {
                    let sig = format!(
                        "{}|{}|{}/{}",
                        state.status, state.current_step, state.completed_chunks, state.total_chunks
                    );
                    if sig != last_state || last_heartbeat.elapsed() >= Duration::from_secs(5) {
                        eprintln!(
                            "[crux remote] Status: {} — {} ({}/{} chunks, {}s elapsed)...",
                            state.status,
                            state.current_step,
                            state.completed_chunks,
                            state.total_chunks,
                            started.elapsed().as_secs()
                        );
                        last_state = sig;
                        last_heartbeat = Instant::now();
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(POLL_INTERVAL) => {}
                    _ = &mut ctrl_c => {
                        return Err(handle_ctrl_c_cancel(base, token, &ticket.job_id, &req.project_id, &req.actor, quiet).await);
                    }
                }
            }
        }
    }
}

async fn handle_ctrl_c_cancel(
    server_url: &str,
    token: &str,
    job_id: &str,
    project_id: &str,
    actor: &str,
    quiet: bool,
) -> anyhow::Error {
    if !quiet {
        eprintln!(
            "\n[crux remote] Interrupted (Ctrl+C) — cancelling remote job '{job_id}'..."
        );
    }
    let res = tokio::time::timeout(
        Duration::from_secs(3),
        cancel_remote_job(server_url, token, job_id, project_id, actor),
    )
    .await;
    if !quiet {
        match res {
            Ok(Ok(_)) => eprintln!("[crux remote] Cancelled remote job '{job_id}' on Host."),
            _ => eprintln!(
                "[crux remote] Warning: could not confirm cancel for '{job_id}'. Run `crux cancel {job_id}` if still active."
            ),
        }
    }
    anyhow::anyhow!("Remote scan '{job_id}' cancelled by user (Ctrl+C).")
}

pub async fn fetch_queue(
    server_url: &str,
    token: &str,
    project_id: Option<&str>,
    actor: &str,
) -> Result<Vec<QueueEntry>> {
    let base = server_url.trim_end_matches('/');
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .context("Failed to initialize HTTP client for remote queue")?;

    let mut req = client
        .get(format!("{base}/api/queue"))
        .bearer_auth(token)
        .query(&[("actor", actor)]);
    if let Some(pid) = project_id {
        req = req.query(&[("project_id", pid)]);
    }

    let resp = req
        .send()
        .await
        .with_context(|| format!("Failed to reach CRUX server at {base}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("CRUX server queue error (HTTP {status}): {body}");
    }

    let body: QueueListResponse = resp
        .json()
        .await
        .context("Failed to parse remote queue response")?;
    Ok(body.jobs)
}

pub async fn fetch_job_status(
    server_url: &str,
    token: &str,
    job_id: &str,
    project_id: &str,
    actor: &str,
) -> Result<JobStatusResponse> {
    fetch_job_status_with_report(server_url, token, job_id, project_id, actor, false).await
}

pub async fn fetch_job_status_with_report(
    server_url: &str,
    token: &str,
    job_id: &str,
    project_id: &str,
    actor: &str,
    include_report: bool,
) -> Result<JobStatusResponse> {
    let base = server_url.trim_end_matches('/');
    let client = Client::builder().timeout(Duration::from_secs(10)).build()?;
    let resp = client
        .get(format!("{base}/api/jobs/{job_id}"))
        .bearer_auth(token)
        .query(&[
            ("project_id", project_id),
            ("actor", actor),
            ("include_report", if include_report { "true" } else { "false" }),
        ])
        .send()
        .await
        .with_context(|| format!("Failed to reach CRUX server at {base}"))?;
    if resp.status() == reqwest::StatusCode::GONE {
        bail!(
            "Report was already retrieved by another client (HTTP 410 Gone). Run `crux report latest` to read the saved report."
        );
    }
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("CRUX server status error (HTTP {status}): {body}");
    }
    resp.json().await.context("Failed to parse remote job status")
}

fn last_remote_job_path(project_id: &str) -> Option<std::path::PathBuf> {
    let cfg_path = crate::config::default_machine_config_path().ok()?;
    let home = cfg_path.parent()?;
    let safe_id: String = project_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    Some(home.join("state").join(format!("last_job_{safe_id}.txt")))
}

pub fn save_last_remote_job(project_id: &str, job_id: &str) {
    if let Some(path) = last_remote_job_path(project_id) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
            crate::fs_perm::enforce_owner_only_dir(parent);
        }
        if std::fs::write(&path, job_id.trim().as_bytes()).is_ok() {
            crate::fs_perm::enforce_owner_only_file(&path);
        }
    }
}

pub fn load_last_remote_job(project_id: &str) -> Option<String> {
    let path = last_remote_job_path(project_id)?;
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn clear_last_remote_job(project_id: &str) {
    if let Some(path) = last_remote_job_path(project_id) {
        let _ = std::fs::remove_file(path);
    }
}

pub async fn cancel_remote_job(
    server_url: &str,
    token: &str,
    job_id: &str,
    project_id: &str,
    actor: &str,
) -> Result<crate::server::dto::CancelJobResponse> {
    let base = server_url.trim_end_matches('/');
    let client = Client::builder().timeout(Duration::from_secs(10)).build()?;
    let resp = client
        .post(format!("{base}/api/jobs/{job_id}/cancel"))
        .bearer_auth(token)
        .query(&[("project_id", project_id), ("actor", actor)])
        .send()
        .await
        .with_context(|| format!("Failed to reach CRUX server at {base}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("CRUX server cancel error (HTTP {status}): {body}");
    }
    resp.json().await.context("Failed to parse remote cancel response")
}

pub async fn fetch_remote_stats(
    server_url: &str,
    token: &str,
    project_id: Option<&str>,
    actor: &str,
    since_ms: Option<i64>,
    leaderboard: bool,
    all: bool,
) -> Result<crate::server::dto::StatsResponse> {
    let base = server_url.trim_end_matches('/');
    let client = Client::builder().timeout(Duration::from_secs(10)).build()?;
    let mut req = client
        .get(format!("{base}/api/stats"))
        .bearer_auth(token)
        .query(&[
            ("actor", actor),
            ("leaderboard", if leaderboard { "true" } else { "false" }),
            ("all", if all { "true" } else { "false" }),
        ]);
    if let Some(pid) = project_id {
        req = req.query(&[("project_id", pid)]);
    }
    if let Some(ms) = since_ms {
        req = req.query(&[("since_ms", ms.to_string())]);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("Failed to reach CRUX server at {base}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("CRUX server stats error (HTTP {status}): {body}");
    }
    resp.json().await.context("Failed to parse remote stats response")
}

pub async fn submit_remote_feedback(
    server_url: &str,
    token: &str,
    payload: &crate::server::dto::FeedbackRequest,
) -> Result<crate::server::dto::FeedbackResponse> {
    let base = server_url.trim_end_matches('/');
    let client = Client::builder().timeout(Duration::from_secs(10)).build()?;
    let resp = client
        .post(format!("{base}/api/feedback"))
        .bearer_auth(token)
        .json(payload)
        .send()
        .await
        .with_context(|| format!("Failed to reach CRUX server at {base}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("CRUX server feedback error (HTTP {status}): {body}");
    }
    resp.json().await.context("Failed to parse remote feedback response")
}

pub async fn fetch_remote_feedback_list(
    server_url: &str,
    token: &str,
    project_id: Option<&str>,
    all: bool,
    limit: usize,
) -> Result<Vec<crate::queue::feedback::FeedbackEntry>> {
    let base = server_url.trim_end_matches('/');
    let client = Client::builder().timeout(Duration::from_secs(10)).build()?;
    let mut req = client
        .get(format!("{base}/api/feedback"))
        .bearer_auth(token)
        .query(&[
            ("all", if all { "true" } else { "false" }),
            ("limit", &limit.to_string()),
        ]);
    if let Some(pid) = project_id {
        req = req.query(&[("project_id", pid)]);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("Failed to reach CRUX server at {base}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("CRUX server feedback list error (HTTP {status}): {body}");
    }
    let body: crate::server::dto::FeedbackListResponse = resp
        .json()
        .await
        .context("Failed to parse remote feedback list response")?;
    Ok(body.entries)
}

pub async fn delete_remote_feedback(
    server_url: &str,
    token: &str,
    id: i64,
    project_id: &str,
    actor: &str,
) -> Result<crate::server::dto::DeleteFeedbackResponse> {
    let base = server_url.trim_end_matches('/');
    let client = Client::builder().timeout(Duration::from_secs(10)).build()?;
    let resp = client
        .delete(format!("{base}/api/feedback/{id}"))
        .bearer_auth(token)
        .query(&[("project_id", project_id), ("actor", actor)])
        .send()
        .await
        .with_context(|| format!("Failed to reach CRUX server at {base}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("CRUX server feedback delete error (HTTP {status}): {body}");
    }
    resp.json()
        .await
        .context("Failed to parse remote feedback delete response")
}
