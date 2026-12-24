fn is_max_output_tokens_error(lower: &str) -> bool {
    if lower.contains("max_output_tokens_exceeded") {
        return true;
    }
    let mentions_output_limit = lower.contains("max_tokens")
        || lower.contains("max_output_tokens")
        || lower.contains("max_completion_tokens")
        || lower.contains("output token");
    let mentions_violation = lower.contains("exceed")
        || lower.contains("limit")
        || lower.contains("maximum")
        || lower.contains("too large")
        || lower.contains("invalid")
        || lower.contains("must be")
        || lower.contains("range")
        || lower.contains("greater than")
        || lower.contains("at most")
        || lower.contains("cannot be");
    mentions_output_limit && mentions_violation
}

fn is_context_length_error(lower: &str) -> bool {
    lower.contains("context_length_exceeded")
        || lower.contains("maximum context length")
        || lower.contains("context window")
        || lower.contains("prompt is too long")
        || lower.contains("too many tokens")
        || lower.contains("exceeds the model")
        || lower.contains("reduce the length")
        || (lower.contains("input token")
            && (lower.contains("limit")
                || lower.contains("exceed")
                || lower.contains("maximum")
                || lower.contains("too")))
}

/// Shared actionable recovery hints (Reuse >= 2: `main.rs` CLI and `mcp/tools.rs`).
pub fn recovery_hint(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("exhausted max_output_tokens") {
        "Reasoning model exhausted [budget].max_output_tokens during thinking. Raise `max_output_tokens` (e.g. 8192) or set `think = false` on the provider in ~/.crux/config.toml."
    } else if is_max_output_tokens_error(&lower) {
        "Requested [budget].max_output_tokens exceeds this model's output limit. Lower `max_output_tokens` in ~/.crux/config.toml (e.g. 4096 or 8192)."
    } else if is_context_length_error(&lower) {
        "Prompt exceeded the model's context window. Lower `[budget].default_context_tokens` in ~/.crux/config.toml (e.g. 8192 or 16384), or narrow your target path."
    } else if lower.contains("not logged in")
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
    if is_max_output_tokens_error(&lower) {
        "max_output_tokens_exceeded"
    } else if is_context_length_error(&lower) {
        "context_length_exceeded"
    } else if lower.contains("timed out") || lower.contains("timeout") {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_and_hints_context_and_output_token_errors() {
        let out_err = anyhow::anyhow!(
            "Provider returned HTTP 400: max_tokens (65536) exceeds the maximum allowed limit of 16384"
        );
        assert_eq!(classify_provider_error(&out_err), "max_output_tokens_exceeded");
        assert!(recovery_hint(&format!("{out_err}")).contains("max_output_tokens"));

        let ctx_err = anyhow::anyhow!(
            "Provider returned HTTP 400: This model's maximum context length is 32768 tokens (context_length_exceeded)"
        );
        assert_eq!(classify_provider_error(&ctx_err), "context_length_exceeded");
        assert!(recovery_hint(&format!("{ctx_err}")).contains("default_context_tokens"));

        let think_err = anyhow::anyhow!(
            "Ollama reasoning model 'qwen4:35b-a3b' exhausted max_output_tokens (2048) during thinking before producing JSON output (max_output_tokens_exceeded)"
        );
        assert_eq!(classify_provider_error(&think_err), "max_output_tokens_exceeded");
        assert!(recovery_hint(&format!("{think_err}")).contains("think = false"));
    }
}
