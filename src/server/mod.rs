pub mod auth;
pub mod dto;
pub mod routes;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post};
use axum::Router;
use tokio::net::TcpListener;

use crate::config::machine::resolve_server_token_detailed;
use crate::config::{default_machine_config_path, load_machine_config, merge_configs, project::ProjectConfig};
use crate::hardware::ollama_parallel_advisory;
use crate::hardware::scanner::scan_hardware;
use crate::queue::QueueManager;
use auth::RateLimiter;
use routes::ServerState;

/// Builds the Axum router (axum 0.8 `{id}` path syntax; exposed for in-process tests).
pub fn build_router(state: Arc<ServerState>) -> Router {
    let max_bytes = state.effective.machine.server.max_request_mb.max(1) * 1024 * 1024;
    Router::new()
        .route("/api/health", get(routes::health))
        .route("/api/auth/login", post(routes::auth_login))
        .route("/api/auth/logout", post(routes::auth_logout))
        .route("/api/jobs", post(routes::submit_job))
        .route("/api/jobs/{id}", get(routes::get_job_status))
        .route("/api/jobs/{id}/cancel", post(routes::cancel_job))
        .route("/api/queue", get(routes::get_queue))
        .route("/api/stats", get(routes::get_stats))
        .route("/api/feedback", get(routes::list_feedback).post(routes::submit_feedback))
        .route("/api/feedback/{id}", delete(routes::delete_feedback))
        .layer(DefaultBodyLimit::max(max_bytes))
        .with_state(state)
}

pub async fn serve(host: String, port: u16, ephemeral: bool, quiet: bool) -> Result<()> {
    let config_path = default_machine_config_path()?;
    let machine_cfg = load_machine_config(&config_path)?;
    let hw = scan_hardware(
        machine_cfg.hardware.vram_headroom_mb,
        machine_cfg.hardware.ram_headroom_percent,
    );
    let effective = merge_configs(machine_cfg, ProjectConfig::default(), &hw)?;

    // D6: Always require Bearer token from environment variable or ~/.crux/server.token even on loopback.
    let resolved_token = resolve_server_token_detailed(&effective.machine.server)?;
    let expected_token = resolved_token.token;
    let auth_source = resolved_token.source_label;
    let overrides_file_mismatch = resolved_token.overrides_file_mismatch;

    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if !is_loopback {
        eprintln!(
            "[crux serve] WARNING: binding to non-loopback address '{host}'. Place behind SSH Tunnel or Tailscale for TLS/transport security."
        );
    }

    let qm = Arc::new(QueueManager::open(
        &effective.db_path,
        effective.machine.queue.clone(),
    )?);
    let cleared = qm.fail_all_active("server_restarted").unwrap_or(0);
    if cleared > 0 && !quiet {
        eprintln!("[crux serve] Cleared {cleared} stranded active job(s) from previous run.");
    }

    let rate_limiter = Arc::new(RateLimiter::new(
        effective.machine.server.rate_limit_per_minute,
    ));
    let poll_limit = effective
        .machine
        .server
        .rate_limit_per_minute
        .saturating_mul(4)
        .max(120);
    let poll_rate_limiter = Arc::new(RateLimiter::new(poll_limit));
    let resolved_concurrency = effective.resolved_concurrency;
    let parallel_advisory = ollama_parallel_advisory(resolved_concurrency, &effective.machine);
    let state = Arc::new(ServerState {
        expected_token,
        effective,
        config_path: Some(config_path),
        queue: qm,
        rate_limiter,
        poll_rate_limiter,
        server_ephemeral: ephemeral,
        ephemeral_reports: Arc::new(Mutex::new(HashMap::new())),
        running_tasks: Arc::new(Mutex::new(HashMap::new())),
    });

    let app = build_router(state);
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("Failed to bind CRUX server on {bind_addr}"))?;

    if !quiet {
        eprintln!(
            "[crux serve] Listening on http://{bind_addr} (ephemeral={ephemeral}, concurrency={resolved_concurrency}, auth=Bearer via {auth_source})"
        );
        if overrides_file_mismatch {
            let env_name = &auth_source
                .strip_prefix("env:")
                .unwrap_or("CRUX_SERVER_TOKEN");
            eprintln!(
                "[crux serve] WARNING: Environment variable '{env_name}' is overriding ~/.crux/server.token with a DIFFERENT value. Clients using ~/.crux/server.token will get HTTP 401. Clear {env_name} (and restart in a fresh terminal) to use the file token."
            );
        }
        if let Some(msg) = parallel_advisory {
            eprintln!("[crux serve] ADVISORY: {msg}");
        }
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("CRUX HTTP server terminated unexpectedly")?;

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    eprintln!("[crux serve] Shutdown signal received; exiting cleanly.");
}
