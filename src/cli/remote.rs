use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use reqwest::Client;

use crate::reporters::model::ScanReport;
use crate::server::dto::{
    JobStatusResponse, QueueEntry, QueueListResponse, SubmitJobRequest, SubmitJobResponse,
};

const POLL_INTERVAL: Duration = Duration::from_millis(2500);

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

    loop {
        if last_progress.elapsed() >= inactivity_limit {
            bail!(
                "Timed out waiting for remote job '{}' (no progress for {}s)",
                ticket.job_id,
                inactivity_limit.as_secs()
            );
        }

        let status_resp = client
            .get(&poll_url)
            .query(&[("project_id", &req.project_id), ("actor", &req.actor)])
            .bearer_auth(token)
            .send()
            .await
            .with_context(|| format!("Failed polling job '{}' on {base}", ticket.job_id))?;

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
            tokio::time::sleep(Duration::from_secs(wait_sec).min(remaining)).await;
            continue;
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
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        }
    }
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
