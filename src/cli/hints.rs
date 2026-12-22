/// Shared actionable recovery hints (Reuse >= 2: `main.rs` CLI and `mcp/tools.rs`).
pub fn recovery_hint(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("not logged in")
        || lower.contains("expired")
        || lower.contains("401")
        || lower.contains("not_logged_in_remote")
    {
        "Run `crux login http://<HOST_IP>:4815` to sign in, or `crux help` for all commands."
    } else if lower.contains("server auth token missing") {
        "Run `crux init` to auto-generate ~/.crux/server.token, or `crux help` for all commands."
    } else if lower.contains("provider_timeout") || lower.contains("timed out") || lower.contains("timeout") {
        "Local LLM timed out on a chunk. Raise `timeout_sec` in Host ~/.crux/config.toml, use `--focus security`, or switch to a smaller GPU-resident model."
    } else if lower.contains("provider_unreachable")
        || lower.contains("failed to connect")
        || lower.contains("failed to reach")
        || lower.contains("connection refused")
    {
        "Cannot reach Ollama or CRUX Host. Ensure `ollama serve` (Host) or `crux serve` is running, then run `crux doctor`."
    } else if lower.contains("waiting_resources") {
        "Host paused queue for RAM/VRAM safety. Close heavy apps, lower `ram_headroom_percent` in Host ~/.crux/config.toml, or run `crux init --rescan-hardware`."
    } else if lower.contains("max_chunks_per_job") || lower.contains("fairness") {
        "Target exceeds chunk limit. Narrow scope (e.g. `crux scan src/app --focus security`), use `--diff`, or raise `max_chunks_per_job` in Host ~/.crux/config.toml."
    } else if lower.contains("no supported source files") {
        "No uncommitted code changes found for `--diff` (or unsupported extensions). Run `crux scan --dry-run` to inspect files, or `crux scan src --focus security`."
    } else if lower.contains("target path not found") || lower.contains("os error 3") {
        "Check that the target file exists in your current project directory, or run `crux scan --diff`. See `crux help`."
    } else if lower.contains("410") || lower.contains("already retrieved") {
        "Report was already retrieved in ephemeral mode. Run `crux report latest` locally, or avoid duplicate concurrent scans."
    } else if lower.contains("ue-06") {
        "Reports must stay outside the Git repo (default ~/.crux/reports). Run `crux doctor` or `crux help`."
    } else {
        "Run `crux doctor` to check setup, or `crux help` to see all commands."
    }
}

/// Classifies provider errors into concise, user-friendly status tags.
pub fn classify_provider_error(err: &anyhow::Error) -> &'static str {
    let lower = format!("{err:#}").to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        "provider_timeout"
    } else if lower.contains("connect")
        || lower.contains("connection refused")
        || lower.contains("dns")
        || lower.contains("unreachable")
    {
        "provider_unreachable"
    } else {
        "provider_error"
    }
}
