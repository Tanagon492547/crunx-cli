use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::providers::LlmResponse;

const MIN_THINKING_CAP_TOKENS: usize = 1_500;
const MAX_THINKING_CAP_TOKENS: usize = 2_000;
const STREAM_CHUNK_IDLE_TIMEOUT_SECS: u64 = 90;
const STREAM_FIRST_TOKEN_MAX_SECS: u64 = 300;
const LOOP_CHECK_INTERVAL_BYTES: usize = 160;
const LOOP_TAIL_WINDOW_BYTES: usize = 1_200;
const MIN_LOOP_BLOCK_LEN: usize = 40;
const MAX_LOOP_BLOCK_LEN: usize = 240;

#[derive(Deserialize)]
struct OllamaStreamChunk {
    model: Option<String>,
    message: Option<OllamaStreamReply>,
    prompt_eval_count: Option<usize>,
    eval_count: Option<usize>,
    done_reason: Option<String>,
    #[serde(default)]
    done: bool,
}

#[derive(Deserialize)]
struct OllamaStreamReply {
    content: Option<String>,
    thinking: Option<String>,
}

/// Detects repetition loops inside reasoning text (either >= 3 consecutive identical suffix
/// blocks of 40..=240 bytes, or any trimmed line >= 40 chars repeated >= 3 times in the tail).
pub fn detect_thinking_loop(thinking: &str) -> bool {
    if thinking.len() < 180 {
        return false;
    }
    let mut start = thinking.len().saturating_sub(LOOP_TAIL_WINDOW_BYTES);
    while start < thinking.len() && !thinking.is_char_boundary(start) {
        start += 1;
    }
    let tail = &thinking[start..];
    let bytes = tail.as_bytes();

    // 1. Check consecutive repeated suffix blocks (catches single-line loops without newlines).
    let max_len = (bytes.len() / 3).min(MAX_LOOP_BLOCK_LEN);
    for len in MIN_LOOP_BLOCK_LEN..=max_len {
        let end = bytes.len();
        let a = &bytes[end - len..end];
        if a.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let b = &bytes[end - 2 * len..end - len];
        let c = &bytes[end - 3 * len..end - 2 * len];
        if a == b && b == c {
            return true;
        }
    }

    // 2. Check repeated trimmed lines inside the tail window.
    let mut counts = std::collections::HashMap::<&str, usize>::new();
    for line in tail.lines() {
        let t = line.trim();
        if t.chars().count() >= MIN_LOOP_BLOCK_LEN {
            let entry = counts.entry(t).or_insert(0);
            *entry += 1;
            if *entry >= 3 {
                return true;
            }
        }
    }
    false
}

/// Accumulates Ollama NDJSON stream chunks and aborts early on thinking loops or budget exhaustion.
pub struct OllamaStreamAccumulator {
    content: String,
    thinking: String,
    has_thinking: bool,
    model: String,
    prompt_tokens: Option<usize>,
    completion_tokens: Option<usize>,
    done_reason: Option<String>,
    last_loop_check_len: usize,
    started_at: Instant,
    thinking_time_cap: Duration,
}

impl OllamaStreamAccumulator {
    pub fn new(fallback_model: &str) -> Self {
        Self::new_with_timeout(fallback_model, 600)
    }

    pub fn new_with_timeout(fallback_model: &str, request_timeout_secs: u64) -> Self {
        let cap_secs = ((request_timeout_secs.saturating_mul(45)) / 100).max(60);
        Self {
            content: String::new(),
            thinking: String::new(),
            has_thinking: false,
            model: fallback_model.to_string(),
            prompt_tokens: None,
            completion_tokens: None,
            done_reason: None,
            last_loop_check_len: 0,
            started_at: Instant::now(),
            thinking_time_cap: Duration::from_secs(cap_secs),
        }
    }

    /// Processes one NDJSON line. Returns `Ok(true)` when `done: true` is received.
    pub fn push_line(
        &mut self,
        line: &str,
        provider_name: &str,
        max_output_tokens: usize,
    ) -> Result<bool> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let chunk: OllamaStreamChunk = serde_json::from_str(trimmed)
            .context("Failed to parse Ollama /api/chat JSON response")?;

        if let Some(m) = chunk.model {
            if !m.trim().is_empty() {
                self.model = m;
            }
        }
        if let Some(msg) = chunk.message {
            if let Some(t) = msg.thinking {
                if !t.is_empty() {
                    self.has_thinking = true;
                    self.thinking.push_str(&t);
                }
            }
            if let Some(c) = msg.content {
                self.content.push_str(&c);
            }
        }
        if chunk.prompt_eval_count.is_some() {
            self.prompt_tokens = chunk.prompt_eval_count;
        }
        if chunk.eval_count.is_some() {
            self.completion_tokens = chunk.eval_count;
        }
        if chunk.done_reason.is_some() {
            self.done_reason = chunk.done_reason;
        }

        if self.content.trim().is_empty() && self.has_thinking {
            if self.thinking.len() >= self.last_loop_check_len + LOOP_CHECK_INTERVAL_BYTES {
                self.last_loop_check_len = self.thinking.len();
                if detect_thinking_loop(&self.thinking) {
                    bail!(
                        "Ollama reasoning model '{}' entered a repetition loop during thinking (max_output_tokens_exceeded) — aborting stream early for think=false retry on provider '{}'",
                        self.model,
                        provider_name
                    );
                }
            }
            if self.started_at.elapsed() >= self.thinking_time_cap {
                bail!(
                    "Ollama reasoning model '{}' exceeded thinking time cap ({}s) during thinking before producing JSON output (max_output_tokens_exceeded) — aborting stream early for think=false retry on provider '{}'",
                    self.model,
                    self.thinking_time_cap.as_secs(),
                    provider_name
                );
            }
            let thinking_cap_tokens =
                (max_output_tokens / 2).clamp(MIN_THINKING_CAP_TOKENS, MAX_THINKING_CAP_TOKENS);
            let est_thinking_tokens = crate::core::estimate_tokens(&self.thinking);
            if est_thinking_tokens >= thinking_cap_tokens {
                bail!(
                    "Ollama reasoning model '{}' exceeded thinking cap ({}/{} tokens) during thinking before producing JSON output (max_output_tokens_exceeded) — aborting stream early for think=false retry on provider '{}'",
                    self.model,
                    est_thinking_tokens,
                    max_output_tokens,
                    provider_name
                );
            }
        }

        Ok(chunk.done)
    }

    pub fn finish(self) -> (LlmResponse, bool) {
        let truncated = self.done_reason.as_deref() == Some("length");
        (
            LlmResponse {
                content: self.content,
                prompt_tokens: self.prompt_tokens,
                completion_tokens: self.completion_tokens,
                model: self.model,
                truncated,
            },
            self.has_thinking,
        )
    }
}

/// Streams Ollama `/api/chat` NDJSON lines (and seamlessly accepts single-object JSON replies).
pub async fn read_ollama_ndjson_stream(
    mut resp: reqwest::Response,
    fallback_model: &str,
    provider_name: &str,
    max_output_tokens: usize,
    request_timeout_secs: u64,
) -> Result<(LlmResponse, bool)> {
    let mut acc = OllamaStreamAccumulator::new_with_timeout(fallback_model, request_timeout_secs);
    let mut buf: Vec<u8> = Vec::new();
    let mut done = false;
    let mut received_any_chunk = false;
    let stream_started = Instant::now();
    let wall_ceiling = Duration::from_secs(((request_timeout_secs.saturating_mul(3)) / 2).max(60));
    let first_chunk_timeout =
        Duration::from_secs(request_timeout_secs.clamp(30, STREAM_FIRST_TOKEN_MAX_SECS));

    loop {
        if stream_started.elapsed() >= wall_ceiling {
            bail!(
                "Ollama stream timed out after {}s wall-clock ceiling on provider '{}'",
                wall_ceiling.as_secs(),
                provider_name
            );
        }
        let idle_timeout = if received_any_chunk {
            Duration::from_secs(STREAM_CHUNK_IDLE_TIMEOUT_SECS)
        } else {
            first_chunk_timeout
        };
        let chunk_opt = tokio::time::timeout(idle_timeout, resp.chunk())
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "Ollama stream timed out (no chunk for {}s) on provider '{}'",
                    idle_timeout.as_secs(),
                    provider_name
                )
            })?
            .context("Failed to read Ollama stream chunk")?;
        let Some(chunk) = chunk_opt else {
            break;
        };
        received_any_chunk = true;
        buf.extend_from_slice(&chunk);
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&line_bytes);
            if acc.push_line(&line, provider_name, max_output_tokens)? {
                done = true;
                break;
            }
        }
        if done {
            break;
        }
    }

    if !done && !buf.is_empty() {
        let tail = String::from_utf8_lossy(&buf);
        let _ = acc.push_line(&tail, provider_name, max_output_tokens)?;
    }

    Ok(acc.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ndjson_stream_and_single_json_object() {
        let mut acc = OllamaStreamAccumulator::new("fallback");
        assert!(!acc
            .push_line(r#"{"model":"qwen4","message":{"thinking":"step 1"},"done":false}"#, "local", 4096)
            .unwrap());
        assert!(!acc
            .push_line(r#"{"model":"qwen4","message":{"content":"{\"find"},"done":false}"#, "local", 4096)
            .unwrap());
        assert!(acc
            .push_line(
                r#"{"model":"qwen4","message":{"content":"ings\":[]}"},"done":true,"done_reason":"stop","prompt_eval_count":100,"eval_count":20}"#,
                "local",
                4096
            )
            .unwrap());
        let (resp, has_thinking) = acc.finish();
        assert!(has_thinking);
        assert_eq!(resp.content, "{\"findings\":[]}");
        assert_eq!(resp.prompt_tokens, Some(100));
        assert_eq!(resp.completion_tokens, Some(20));

        // Backward-compat single JSON object without done field
        let mut single = OllamaStreamAccumulator::new("fallback");
        assert!(!single
            .push_line(r#"{"model":"m","message":{"content":"ok"},"done_reason":"stop"}"#, "local", 4096)
            .unwrap());
        let (s_resp, s_think) = single.finish();
        assert!(!s_think);
        assert_eq!(s_resp.content, "ok");
    }

    #[test]
    fn aborts_when_thinking_exceeds_half_output_budget() {
        let mut acc = OllamaStreamAccumulator::new("mimo-9b");
        let long_thought = "a".repeat(6_200); // ~1,550 tokens >= max(1500, 3000/2)
        let line = serde_json::json!({
            "model": "mimo-9b",
            "message": { "thinking": long_thought },
            "done": false
        })
        .to_string();
        let err = acc.push_line(&line, "local_qwen4", 3000).unwrap_err().to_string();
        assert!(err.contains("during thinking"));
        assert!(err.contains("max_output_tokens_exceeded"));
    }

    #[test]
    fn aborts_immediately_on_thinking_repetition_loop() {
        let phrase = "Let me carefully re-check whether this route validates the session cookie properly. ";
        let looped = phrase.repeat(3);
        assert!(detect_thinking_loop(&looped));

        let mut acc = OllamaStreamAccumulator::new("mimo-9b");
        let line = serde_json::json!({
            "model": "mimo-9b",
            "message": { "thinking": looped },
            "done": false
        })
        .to_string();
        let err = acc.push_line(&line, "local_qwen4", 8192).unwrap_err().to_string();
        assert!(err.contains("during thinking"));
        assert!(err.contains("max_output_tokens_exceeded"));
    }

    #[test]
    fn caps_thinking_tokens_at_2000_even_for_8192_output_budget() {
        let mut acc = OllamaStreamAccumulator::new("mimo-9b");
        // ~2,100 tokens (> 2000 cap, well below 8192/2 = 4096) with non-repeating chars.
        let non_repeating: String = (0..8_400)
            .map(|i| char::from_u32(('a' as u32) + ((i * 7 + i / 13) % 26) as u32).unwrap())
            .collect();
        let line = serde_json::json!({
            "model": "mimo-9b",
            "message": { "thinking": non_repeating },
            "done": false
        })
        .to_string();
        let err = acc.push_line(&line, "local_main", 8192).unwrap_err().to_string();
        assert!(err.contains("during thinking"));
        assert!(err.contains("max_output_tokens_exceeded"));
    }

    #[test]
    fn aborts_when_thinking_wall_clock_exceeds_cap() {
        let mut acc = OllamaStreamAccumulator::new_with_timeout("mimo-9b", 600);
        acc.thinking_time_cap = Duration::from_millis(0);
        let line = serde_json::json!({
            "model": "mimo-9b",
            "message": { "thinking": "hmm" },
            "done": false
        })
        .to_string();
        let err = acc.push_line(&line, "local_main", 8192).unwrap_err().to_string();
        assert!(err.contains("during thinking"));
        assert!(err.contains("max_output_tokens_exceeded"));
    }
}
