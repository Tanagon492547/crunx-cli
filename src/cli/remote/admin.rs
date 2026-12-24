use std::time::Duration;

use anyhow::{bail, Context, Result};
use reqwest::Client;

pub async fn fetch_remote_stats(
    server_url: &str,
    token: &str,
    project_id: Option<&str>,
    actor: &str,
    since_ms: Option<i64>,
    leaderboard: bool,
    models: bool,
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
            ("models", if models { "true" } else { "false" }),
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
