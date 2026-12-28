use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::config::machine::{ProviderConfig, ThinkSetting};
use crate::providers::ollama::{
    derive_ollama_root, is_likely_ollama_url, DEFAULT_OLLAMA_NUM_CTX,
};
use crate::providers::{resolve_api_key, BoxFuture, LlmProvider, LlmRequest, LlmResponse};

const DEFAULT_TIMEOUT_SECS: u64 = 600;
const THINK_MODE_CONFIGURED: u8 = 0;
const THINK_MODE_BOOL_ONLY: u8 = 1;
const THINK_MODE_OMIT: u8 = 2;

fn classify_think_rejection(err: &anyhow::Error) -> Option<u8> {
    let msg = err.to_string();
    if !msg.contains("HTTP 400") && !msg.contains("HTTP 422") {
        return None;
    }
    let lower = msg.to_ascii_lowercase();
    if !lower.contains("think") {
        return None;
    }
    if lower.contains("does not support thinking")
        || lower.contains("doesn't support thinking")
        || lower.contains("thinking is not supported")
    {
        Some(THINK_MODE_OMIT)
    } else {
        Some(THINK_MODE_BOOL_ONLY)
    }
}

pub struct OpenAiCompatProvider {
    name: String,
    base_url: String,
    model: String,
    api_key: Option<String>,
    num_ctx: Option<usize>,
    think: Option<ThinkSetting>,
    timeout_sec: u64,
    client: Client,
    ollama_client: Client,
    structured_output_supported: AtomicBool,
    think_fallback: AtomicU8,
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: Vec<ChatMessage<'a>>,
    max_tokens: usize,
    temperature: f32,
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Deserialize)]
struct ChatResponse {
    model: Option<String>,
    choices: Vec<ChatChoice>,
    usage: Option<ChatUsage>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: ChatReply,
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct ChatReply {
    content: Option<String>,
}

#[derive(Deserialize)]
struct ChatUsage {
    prompt_tokens: Option<usize>,
    completion_tokens: Option<usize>,
}

#[derive(Serialize)]
struct OllamaChatRequest<'a> {
    model: &'a str,
    messages: Vec<ChatMessage<'a>>,
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    think: Option<serde_json::Value>,
    options: OllamaOptions,
}

#[derive(Serialize)]
struct OllamaOptions {
    num_ctx: usize,
    num_predict: usize,
    temperature: f32,
}

impl OpenAiCompatProvider {
    pub fn from_config(name: &str, cfg: &ProviderConfig) -> Result<Self> {
        let base_url = cfg
            .base_url
            .clone()
            .unwrap_or_else(|| "http://127.0.0.1:11434/v1".to_string());
        let api_key = resolve_api_key(cfg)?;
        let timeout_sec = cfg.timeout_sec.unwrap_or(DEFAULT_TIMEOUT_SECS).max(10);
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_sec))
            .build()
            .context("Failed to initialize HTTP client")?;
        let ollama_client = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .build()
            .context("Failed to initialize Ollama streaming HTTP client")?;

        Ok(Self {
            name: name.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            model: cfg.model.clone(),
            api_key,
            num_ctx: cfg.num_ctx,
            think: cfg.think.clone(),
            timeout_sec,
            client,
            ollama_client,
            structured_output_supported: AtomicBool::new(cfg.structured_output.unwrap_or(true)),
            think_fallback: AtomicU8::new(THINK_MODE_CONFIGURED),
        })
    }

    fn resolve_ollama_think_value(&self, req: &LlmRequest) -> Option<serde_json::Value> {
        let raw = req.think_override.as_ref().or(self.think.as_ref())?;
        match self.think_fallback.load(Ordering::Relaxed) {
            THINK_MODE_OMIT => None,
            THINK_MODE_BOOL_ONLY => {
                let enabled = match raw {
                    ThinkSetting::Enabled(b) => *b,
                    ThinkSetting::Level(lvl) => {
                        !matches!(lvl.trim().to_ascii_lowercase().as_str(), "false" | "off")
                    }
                };
                Some(serde_json::Value::Bool(enabled))
            }
            _ => Some(raw.to_ollama_json()),
        }
    }

    async fn send_ollama_chat_with_think_fallback(
        &self,
        req: &LlmRequest,
        format: Option<&serde_json::Value>,
    ) -> Result<(LlmResponse, bool)> {
        for _ in 0..3 {
            let cur_mode = self.think_fallback.load(Ordering::Relaxed);
            let sent_think = self.resolve_ollama_think_value(req);
            match self.send_ollama_chat_with_format(req, format).await {
                Ok(res) => return Ok(res),
                Err(err) if sent_think.is_some() => {
                    let Some(suggested) = classify_think_rejection(&err) else {
                        return Err(err);
                    };
                    let raw_is_level = matches!(
                        req.think_override.as_ref().or(self.think.as_ref()),
                        Some(ThinkSetting::Level(_))
                    );
                    let next_mode = if suggested == THINK_MODE_OMIT {
                        THINK_MODE_OMIT
                    } else if cur_mode == THINK_MODE_CONFIGURED && raw_is_level {
                        THINK_MODE_BOOL_ONLY
                    } else {
                        THINK_MODE_OMIT
                    };
                    if next_mode <= cur_mode {
                        return Err(err);
                    }
                    self.think_fallback.store(next_mode, Ordering::Relaxed);
                }
                Err(err) => return Err(err),
            }
        }
        self.send_ollama_chat_with_format(req, format).await
    }

    async fn send_request(&self, req: &LlmRequest) -> Result<LlmResponse> {
        let use_ollama_chat =
            self.api_key.is_none() && (self.num_ctx.is_some() || is_likely_ollama_url(&self.base_url));
        if use_ollama_chat {
            match self.send_ollama_chat(req).await {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    let msg = err.to_string();
                    let lower = msg.to_ascii_lowercase();
                    if msg.contains("HTTP 404")
                        && lower.contains("model")
                        && lower.contains("not found")
                    {
                        bail!(
                            "Ollama model '{}' not found on {} (check OLLAMA_MODELS path or run `ollama pull {}`): {}",
                            self.model,
                            self.base_url,
                            self.model,
                            msg
                        );
                    }
                    if msg.contains("HTTP 404") || msg.contains("HTTP 405") {
                        // Non-Ollama OpenAI-compatible server listening on port 11434 -> fall back seamlessly.
                        return self.send_openai_chat(req).await;
                    }
                    return Err(err);
                }
            }
        }
        self.send_openai_chat(req).await
    }

    async fn send_ollama_chat(&self, req: &LlmRequest) -> Result<LlmResponse> {
        let initial_format = if self.structured_output_supported.load(Ordering::Relaxed) {
            req.json_schema.as_ref()
        } else {
            None
        };

        let (resp, has_thinking) = match self
            .send_ollama_chat_with_think_fallback(req, initial_format)
            .await
        {
            Ok((resp, has_thinking)) => {
                if initial_format.is_some() && resp.content.trim().is_empty() && has_thinking {
                    let retry = self.send_ollama_chat_with_think_fallback(req, None).await?;
                    self.structured_output_supported.store(false, Ordering::Relaxed);
                    retry
                } else {
                    (resp, has_thinking)
                }
            }
            Err(err)
                if initial_format.is_some()
                    && (err.to_string().contains("HTTP 400")
                        || err.to_string().contains("HTTP 422")) =>
            {
                let retry = self.send_ollama_chat_with_think_fallback(req, None).await?;
                self.structured_output_supported.store(false, Ordering::Relaxed);
                retry
            }
            Err(err) => return Err(err),
        };

        if resp.content.trim().is_empty() && resp.truncated && has_thinking {
            bail!(
                "Ollama reasoning model '{}' exhausted max_output_tokens ({}) during thinking before producing JSON output (max_output_tokens_exceeded) — raise `[budget].max_output_tokens` (e.g. 8192) or set `think = false` on provider '{}'",
                self.model,
                req.max_output_tokens,
                self.name
            );
        }

        Ok(resp)
    }

    async fn send_ollama_chat_with_format(
        &self,
        req: &LlmRequest,
        format: Option<&serde_json::Value>,
    ) -> Result<(LlmResponse, bool)> {
        let url = format!("{}/api/chat", derive_ollama_root(&self.base_url));
        let effective_num_ctx = match self.num_ctx {
            Some(pinned) => pinned.max(2048),
            None => {
                let est_prompt = crate::core::estimate_tokens(&req.system_prompt)
                    .saturating_add(crate::core::estimate_tokens(&req.user_prompt));
                est_prompt
                    .saturating_add(req.max_output_tokens)
                    .saturating_add(512)
                    .max(DEFAULT_OLLAMA_NUM_CTX)
                    .min(65_536)
            }
        };
        let effective_think = self.resolve_ollama_think_value(req);
        let payload = OllamaChatRequest {
            model: &self.model,
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: &req.system_prompt,
                },
                ChatMessage {
                    role: "user",
                    content: &req.user_prompt,
                },
            ],
            stream: true,
            format,
            think: effective_think,
            options: OllamaOptions {
                num_ctx: effective_num_ctx,
                num_predict: req.max_output_tokens,
                temperature: req.temperature,
            },
        };

        let resp = self
            .ollama_client
            .post(&url)
            .json(&payload)
            .send()
            .await
            .with_context(|| {
                format!(
                    "Failed to connect to Ollama provider '{}' at {} (is Ollama running?)",
                    self.name, self.base_url
                )
            })?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!(
                "Provider '{}' returned HTTP {}: {}",
                self.name,
                status,
                body.chars().take(240).collect::<String>()
            );
        }

        crate::providers::ollama_stream::read_ollama_ndjson_stream(
            resp,
            &self.model,
            &self.name,
            req.max_output_tokens,
            self.timeout_sec,
        )
        .await
    }

    async fn send_openai_chat(&self, req: &LlmRequest) -> Result<LlmResponse> {
        let structured_format = if self.structured_output_supported.load(Ordering::Relaxed) {
            req.json_schema.as_ref().map(|schema| {
                serde_json::json!({
                    "type": "json_schema",
                    "json_schema": {
                        "name": "crux_scan_result",
                        "strict": true,
                        "schema": schema
                    }
                })
            })
        } else {
            None
        };
        match self.send_with_format(req, structured_format.clone()).await {
            Ok(resp) => Ok(resp),
            Err(err)
                if structured_format.is_some()
                    && (err.to_string().contains("HTTP 400")
                        || err.to_string().contains("HTTP 422")
                        || err
                            .to_string()
                            .contains("Failed to parse OpenAI-compatible JSON response")) =>
            {
                let resp = self.send_with_format(req, None).await?;
                self.structured_output_supported.store(false, Ordering::Relaxed);
                Ok(resp)
            }
            Err(err) => Err(err),
        }
    }

    async fn send_with_format(
        &self,
        req: &LlmRequest,
        response_format: Option<serde_json::Value>,
    ) -> Result<LlmResponse> {
        let url = format!("{}/chat/completions", self.base_url);
        let payload = ChatRequest {
            model: &self.model,
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: &req.system_prompt,
                },
                ChatMessage {
                    role: "user",
                    content: &req.user_prompt,
                },
            ],
            max_tokens: req.max_output_tokens,
            temperature: req.temperature,
            stream: false,
            response_format,
        };

        let mut builder = self.client.post(&url).json(&payload);
        if let Some(ref key) = self.api_key {
            builder = builder.bearer_auth(key);
        }

        let resp = builder.send().await.with_context(|| {
            format!(
                "Failed to connect to provider '{}' at {} (is your local LLM server running?)",
                self.name, self.base_url
            )
        })?;

        let status = resp.status();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("unknown")
            .to_string();
        let raw_body = resp
            .text()
            .await
            .context("Failed to read OpenAI-compatible response body")?;

        if !status.is_success() {
            bail!(
                "Provider '{}' returned HTTP {}: {}",
                self.name,
                status,
                raw_body.chars().take(240).collect::<String>()
            );
        }

        let cleaned = strip_sse_keepalive_lines(&raw_body);
        let parsed: ChatResponse = serde_json::from_str(&cleaned).map_err(|err| {
            let preview = if cleaned.is_empty() {
                "<empty body>".to_string()
            } else {
                cleaned.chars().take(160).collect::<String>()
            };
            anyhow::anyhow!(
                "Failed to parse OpenAI-compatible JSON response (HTTP {status}, Content-Type: {content_type}, body: {preview}): {err}"
            )
        })?;

        let first_choice = parsed.choices.into_iter().next();
        let truncated = first_choice
            .as_ref()
            .and_then(|c| c.finish_reason.as_deref())
            == Some("length");
        let content = first_choice
            .and_then(|c| c.message.content)
            .unwrap_or_default();

        Ok(LlmResponse {
            content,
            prompt_tokens: parsed.usage.as_ref().and_then(|u| u.prompt_tokens),
            completion_tokens: parsed.usage.as_ref().and_then(|u| u.completion_tokens),
            model: parsed.model.unwrap_or_else(|| self.model.clone()),
            truncated,
        })
    }
}

/// Strips OpenRouter-style SSE keep-alive comment lines (e.g. `: OPENROUTER PROCESSING`)
/// emitted before the JSON completion payload when reasoning models run longer.
pub(crate) fn strip_sse_keepalive_lines(raw: &str) -> String {
    let lines: Vec<&str> = raw
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !(trimmed.is_empty() || trimmed.starts_with(':'))
        })
        .collect();
    lines.join("\n")
}

impl LlmProvider for OpenAiCompatProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn model(&self) -> &str {
        &self.model
    }

    fn complete<'a>(&'a self, req: &'a LlmRequest) -> BoxFuture<'a, Result<LlmResponse>> {
        Box::pin(self.send_request(req))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::machine::ProviderType;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn completes_against_mock_openai_compat_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;

            let body = r#"{"model":"mock-local:7b","choices":[{"message":{"content":"{\"findings\":[],\"test_cases\":[]}"}}],"usage":{"prompt_tokens":120,"completion_tokens":24}}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "mock-local:7b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };

        let provider = OpenAiCompatProvider::from_config("local_main", &cfg).unwrap();
        let req = LlmRequest {
            system_prompt: "You are CRUX.".to_string(),
            user_prompt: "Scan code.".to_string(),
            max_output_tokens: 256,
            temperature: 0.1,
            json_schema: None,
            think_override: None,
        };

        let resp = provider.complete(&req).await.unwrap();
        server.await.unwrap();

        assert_eq!(resp.model, "mock-local:7b");
        assert_eq!(resp.prompt_tokens, Some(120));
        assert_eq!(resp.completion_tokens, Some(24));
        assert!(resp.content.contains("findings"));
    }

    #[tokio::test]
    async fn uses_ollama_native_chat_with_num_ctx_and_structured_format() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();

            let body = r#"{"model":"qwen3:4b","message":{"content":"{\"findings\":[],\"test_cases\":[]}"},"prompt_eval_count":99,"eval_count":17}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
            raw
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "qwen3:4b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: Some(8192),
            think: None,
            structured_output: None,
            api_key: None,
        };

        let provider = OpenAiCompatProvider::from_config("local_main", &cfg).unwrap();
        let req = LlmRequest {
            system_prompt: "You are CRUX.".to_string(),
            user_prompt: "Scan code.".to_string(),
            max_output_tokens: 256,
            temperature: 0.1,
            json_schema: Some(serde_json::json!({ "type": "object" })),
            think_override: None,
        };

        let resp = provider.complete(&req).await.unwrap();
        let captured = server.await.unwrap();

        assert!(captured.starts_with("POST /api/chat "));
        assert!(captured.contains("\"stream\":true"));
        assert!(captured.contains("\"num_ctx\":8192"));
        assert!(captured.contains("\"format\":"));
        assert!(!captured.contains("\"think\":"));
        assert_eq!(resp.model, "qwen3:4b");
        assert_eq!(resp.prompt_tokens, Some(99));
        assert_eq!(resp.completion_tokens, Some(17));
    }

    #[tokio::test]
    async fn falls_back_to_openai_compat_when_ollama_chat_returns_404() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. POST /api/chat -> 404 Not Found
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n1 = s1.read(&mut buf).await.unwrap_or(0);
            let req1 = String::from_utf8_lossy(&buf[..n1]).to_string();
            let r1 = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
            s1.write_all(r1.as_bytes()).await.unwrap();

            // 2. POST /v1/chat/completions -> 200 OK
            let (mut s2, _) = listener.accept().await.unwrap();
            let n2 = s2.read(&mut buf).await.unwrap_or(0);
            let req2 = String::from_utf8_lossy(&buf[..n2]).to_string();
            let body = r#"{"model":"compat:7b","choices":[{"message":{"content":"{\"findings\":[],\"test_cases\":[]}"}}],"usage":{"prompt_tokens":40,"completion_tokens":8}}"#;
            let r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s2.write_all(r2.as_bytes()).await.unwrap();
            (req1, req2)
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "compat:7b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: Some(8192),
            think: None,
            structured_output: None,
            api_key: None,
        };

        let provider = OpenAiCompatProvider::from_config("local_main", &cfg).unwrap();
        let req = LlmRequest {
            system_prompt: "You are CRUX.".to_string(),
            user_prompt: "Scan code.".to_string(),
            max_output_tokens: 256,
            temperature: 0.1,
            json_schema: None,
            think_override: None,
        };

        let resp = provider.complete(&req).await.unwrap();
        let (req1, req2) = server.await.unwrap();
        assert!(req1.starts_with("POST /api/chat "));
        assert!(req2.starts_with("POST /v1/chat/completions "));
        assert_eq!(resp.model, "compat:7b");
    }

    #[test]
    fn strips_openrouter_keepalive_comments_and_parses_chat_response() {
        let raw = "\n: OPENROUTER PROCESSING\n\n: keepalive\n{\"model\":\"qwen/qwen4-35b-a3b\",\"choices\":[{\"message\":{\"content\":\"{\\\"findings\\\":[]}\"}}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20}}\n";
        let cleaned = strip_sse_keepalive_lines(raw);
        let parsed: ChatResponse = serde_json::from_str(&cleaned).unwrap();
        assert_eq!(parsed.model.as_deref(), Some("qwen/qwen4-35b-a3b"));
        assert_eq!(
            parsed.choices[0].message.content.as_deref(),
            Some("{\"findings\":[]}")
        );
    }

    #[tokio::test]
    async fn falls_back_to_plain_chat_when_structured_response_fails_to_decode() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            // 1. Structured json_schema attempt returns empty 200 OK body.
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = s1.read(&mut buf).await;
            let r1 = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            s1.write_all(r1.as_bytes()).await.unwrap();

            // 2. Fallback attempt without response_format returns OpenRouter keep-alive + valid JSON.
            let (mut s2, _) = listener.accept().await.unwrap();
            let n2 = s2.read(&mut buf).await.unwrap_or(0);
            let req2 = String::from_utf8_lossy(&buf[..n2]).to_string();
            let body = ": OPENROUTER PROCESSING\n{\"model\":\"qwen/qwen4-35b-a3b\",\"choices\":[{\"message\":{\"content\":\"{\\\"findings\\\":[]}\"}}],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":12}}";
            let r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s2.write_all(r2.as_bytes()).await.unwrap();
            req2
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "qwen/qwen4-35b-a3b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };

        let provider = OpenAiCompatProvider::from_config("psu_ai", &cfg).unwrap();
        let req = LlmRequest {
            system_prompt: "You are CRUX.".to_string(),
            user_prompt: "Scan code.".to_string(),
            max_output_tokens: 256,
            temperature: 0.1,
            json_schema: Some(serde_json::json!({"type": "object"})),
            think_override: None,
        };

        let resp = provider.complete(&req).await.unwrap();
        let req2 = server.await.unwrap();
        assert!(req2.contains("\"stream\":false"));
        assert!(!req2.contains("response_format"));
        assert_eq!(resp.model, "qwen/qwen4-35b-a3b");
    }

    #[tokio::test]
    async fn detects_finish_reason_length_as_truncated() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;

            let body = r#"{"model":"qwen/qwen4-35b-a3b","choices":[{"finish_reason":"length","message":{"content":"{\"findings\":["}}],"usage":{"prompt_tokens":100,"completion_tokens":2048}}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "qwen/qwen4-35b-a3b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("psu_ai", &cfg).unwrap();
        let resp = provider
            .complete(&LlmRequest {
                system_prompt: "You are CRUX.".to_string(),
                user_prompt: "Scan code.".to_string(),
                max_output_tokens: 2048,
                temperature: 0.1,
                json_schema: None,
                think_override: None,
            })
            .await
            .unwrap();
        server.await.unwrap();
        assert!(resp.truncated);
    }

    #[tokio::test]
    async fn caches_structured_output_fallback_across_chunks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            // Chunk 1 attempt 1 (with response_format) -> empty 200 OK triggers fallback.
            let (mut s1, _) = listener.accept().await.unwrap();
            let n1 = s1.read(&mut buf).await.unwrap_or(0);
            let r1_body = String::from_utf8_lossy(&buf[..n1]).to_string();
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();

            // Chunk 1 attempt 2 (without response_format) -> succeeds & caches false.
            let (mut s2, _) = listener.accept().await.unwrap();
            let n2 = s2.read(&mut buf).await.unwrap_or(0);
            let r2_body = String::from_utf8_lossy(&buf[..n2]).to_string();
            let body = r#"{"model":"qwen/qwen4-35b-a3b","choices":[{"finish_reason":"stop","message":{"content":"{\"findings\":[]}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s2.write_all(reply.as_bytes()).await.unwrap();

            // Chunk 2 (must send ONLY 1 request without response_format).
            let (mut s3, _) = listener.accept().await.unwrap();
            let n3 = s3.read(&mut buf).await.unwrap_or(0);
            let r3_body = String::from_utf8_lossy(&buf[..n3]).to_string();
            s3.write_all(reply.as_bytes()).await.unwrap();

            (r1_body, r2_body, r3_body)
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "qwen/qwen4-35b-a3b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("psu_ai", &cfg).unwrap();
        let req = LlmRequest {
            system_prompt: "You are CRUX.".to_string(),
            user_prompt: "Scan code.".to_string(),
            max_output_tokens: 256,
            temperature: 0.1,
            json_schema: Some(serde_json::json!({"type": "object"})),
            think_override: None,
        };
        let resp1 = provider.complete(&req).await.unwrap();
        let resp2 = provider.complete(&req).await.unwrap();
        let (r1, r2, r3) = server.await.unwrap();
        assert!(r1.contains("response_format"));
        assert!(!r2.contains("response_format"));
        assert!(!r3.contains("response_format"));
        assert!(!resp1.truncated);
        assert!(!resp2.truncated);
    }

    #[tokio::test]
    async fn ollama_serializes_think_false_and_retries_without_format_on_empty_thinking_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            // 1. With format + think:false -> empty content, non-empty thinking triggers retry.
            let (mut s1, _) = listener.accept().await.unwrap();
            let n1 = s1.read(&mut buf).await.unwrap_or(0);
            let req1 = String::from_utf8_lossy(&buf[..n1]).to_string();
            let b1 = r#"{"model":"qwen4:35b-a3b","message":{"content":"","thinking":"Let me analyze..."},"done_reason":"stop"}"#;
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b1.len(),
                b1
            );
            s1.write_all(r1.as_bytes()).await.unwrap();

            // 2. Retry without format -> returns valid JSON content & caches false.
            let (mut s2, _) = listener.accept().await.unwrap();
            let n2 = s2.read(&mut buf).await.unwrap_or(0);
            let req2 = String::from_utf8_lossy(&buf[..n2]).to_string();
            let b2 = r#"{"model":"qwen4:35b-a3b","message":{"content":"{\"findings\":[]}","thinking":"done"},"done_reason":"stop","prompt_eval_count":50,"eval_count":15}"#;
            let r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b2.len(),
                b2
            );
            s2.write_all(r2.as_bytes()).await.unwrap();

            // 3. Subsequent chunk omits format directly.
            let (mut s3, _) = listener.accept().await.unwrap();
            let n3 = s3.read(&mut buf).await.unwrap_or(0);
            let req3 = String::from_utf8_lossy(&buf[..n3]).to_string();
            s3.write_all(r2.as_bytes()).await.unwrap();

            (req1, req2, req3)
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "qwen4:35b-a3b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: Some(16384),
            think: Some(ThinkSetting::Enabled(false)),
            structured_output: None,
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("local_qwen4", &cfg).unwrap();
        let req = LlmRequest {
            system_prompt: "You are CRUX.".to_string(),
            user_prompt: "Scan code.".to_string(),
            max_output_tokens: 8192,
            temperature: 0.1,
            json_schema: Some(serde_json::json!({"type": "object"})),
            think_override: None,
        };
        let resp1 = provider.complete(&req).await.unwrap();
        let resp2 = provider.complete(&req).await.unwrap();
        let (req1, req2, req3) = server.await.unwrap();

        assert!(req1.contains("\"think\":false"));
        assert!(req1.contains("\"format\":"));
        assert!(!req2.contains("\"format\":"));
        assert!(!req3.contains("\"format\":"));
        assert_eq!(resp1.content, "{\"findings\":[]}");
        assert_eq!(resp2.content, "{\"findings\":[]}");
    }

    #[tokio::test]
    async fn ollama_reports_thinking_exhausted_max_output_tokens() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = s.read(&mut buf).await;
                let body = r#"{"model":"qwen4:35b-a3b","message":{"content":"","thinking":"still reasoning..."},"done_reason":"length","eval_count":2048}"#;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s.write_all(reply.as_bytes()).await.unwrap();
            }
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "qwen4:35b-a3b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: Some(16384),
            think: Some(ThinkSetting::Enabled(true)),
            structured_output: None,
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("local_qwen4", &cfg).unwrap();
        let err = provider
            .complete(&LlmRequest {
                system_prompt: "You are CRUX.".to_string(),
                user_prompt: "Scan code.".to_string(),
                max_output_tokens: 2048,
                temperature: 0.1,
                json_schema: Some(serde_json::json!({"type": "object"})),
                think_override: None,
            })
            .await
            .expect_err("expected thinking-exhausted error");
        server.await.unwrap();

        assert_eq!(
            crate::cli::hints::classify_provider_error(&err),
            "max_output_tokens_exceeded"
        );
        assert!(crate::cli::hints::recovery_hint(&format!("{err}")).contains("think = false"));
    }

    #[tokio::test]
    async fn ollama_auto_sizes_num_ctx_when_unpinned() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"model":"qwen4:35b-a3b","message":{"content":"{\"findings\":[]}"},"done_reason":"stop"}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(reply.as_bytes()).await.unwrap();
            req_text
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "qwen4:35b-a3b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("local_qwen4", &cfg).unwrap();
        let long_prompt = "x".repeat(4000);
        let _ = provider
            .send_ollama_chat(&LlmRequest {
                system_prompt: "You are CRUX.".to_string(),
                user_prompt: long_prompt,
                max_output_tokens: 8192,
                temperature: 0.1,
                json_schema: None,
                think_override: None,
            })
            .await
            .unwrap();
        let raw = server.await.unwrap();
        let body_start = raw.find("\r\n\r\n").unwrap() + 4;
        let parsed: serde_json::Value = serde_json::from_str(&raw[body_start..]).unwrap();
        let sent_num_ctx = parsed["options"]["num_ctx"].as_u64().unwrap();
        assert!(
            sent_num_ctx > 8192,
            "expected auto num_ctx > 8192, got {sent_num_ctx}"
        );
    }

    #[tokio::test]
    async fn ollama_respects_structured_output_false_from_first_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"model":"qwen4:35b-a3b","message":{"content":"{\"findings\":[]}"},"done_reason":"stop"}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(reply.as_bytes()).await.unwrap();
            req_text
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "qwen4:35b-a3b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: Some(24576),
            think: None,
            structured_output: Some(false),
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("local_qwen4", &cfg).unwrap();
        let resp = provider
            .complete(&LlmRequest {
                system_prompt: "You are CRUX.".to_string(),
                user_prompt: "Scan code.".to_string(),
                max_output_tokens: 8192,
                temperature: 0.1,
                json_schema: Some(serde_json::json!({"type": "object"})),
                think_override: None,
            })
            .await
            .unwrap();
        let raw = server.await.unwrap();
        assert!(!raw.contains("\"format\":"));
        assert_eq!(resp.content, "{\"findings\":[]}");
    }

    #[tokio::test]
    async fn ollama_serializes_think_low_and_allows_request_think_override_false() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            let body = r#"{"model":"qwen4:35b-a3b","message":{"content":"{\"findings\":[]}"},"done_reason":"stop"}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let (mut s1, _) = listener.accept().await.unwrap();
            let n1 = s1.read(&mut buf).await.unwrap_or(0);
            let r1 = String::from_utf8_lossy(&buf[..n1]).to_string();
            s1.write_all(reply.as_bytes()).await.unwrap();

            let (mut s2, _) = listener.accept().await.unwrap();
            let n2 = s2.read(&mut buf).await.unwrap_or(0);
            let r2 = String::from_utf8_lossy(&buf[..n2]).to_string();
            s2.write_all(reply.as_bytes()).await.unwrap();
            (r1, r2)
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "qwen4:35b-a3b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: Some(24576),
            think: Some(ThinkSetting::Level("low".to_string())),
            structured_output: Some(false),
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("local_qwen4", &cfg).unwrap();
        let _ = provider
            .complete(&LlmRequest {
                system_prompt: "You are CRUX.".to_string(),
                user_prompt: "Scan.".to_string(),
                max_output_tokens: 1024,
                temperature: 0.1,
                json_schema: None,
                think_override: None,
            })
            .await
            .unwrap();
        let _ = provider
            .complete(&LlmRequest {
                system_prompt: "You are CRUX.".to_string(),
                user_prompt: "Scan.".to_string(),
                max_output_tokens: 1024,
                temperature: 0.1,
                json_schema: None,
                think_override: Some(ThinkSetting::Enabled(false)),
            })
            .await
            .unwrap();
        let (r1, r2) = server.await.unwrap();
        assert!(r1.contains("\"think\":\"low\""));
        assert!(r2.contains("\"think\":false"));
    }

    #[tokio::test]
    async fn falls_back_from_think_level_to_bool_on_400() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            let mut seen = Vec::new();
            for attempt in 1..=3 {
                let (mut s, _) = listener.accept().await.unwrap();
                let n = s.read(&mut buf).await.unwrap_or(0);
                seen.push(String::from_utf8_lossy(&buf[..n]).to_string());
                let reply = if attempt == 1 {
                    let body = r#"{"error":"invalid think level 'low'"}"#;
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    let body = r#"{"model":"gemma4:e2b-it-qat","message":{"content":"{\"findings\":[]}"},"done_reason":"stop"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                s.write_all(reply.as_bytes()).await.unwrap();
            }
            seen
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "gemma4:e2b-it-qat".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: Some(16384),
            think: Some(ThinkSetting::Level("low".to_string())),
            structured_output: Some(false),
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("local_qwen4", &cfg).unwrap();
        let req = LlmRequest {
            system_prompt: "You are CRUX.".to_string(),
            user_prompt: "Scan.".to_string(),
            max_output_tokens: 1024,
            temperature: 0.1,
            json_schema: None,
            think_override: None,
        };
        assert_eq!(provider.complete(&req).await.unwrap().content, "{\"findings\":[]}");
        assert_eq!(provider.complete(&req).await.unwrap().content, "{\"findings\":[]}");

        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen[0].contains("\"think\":\"low\""));
        assert!(seen[1].contains("\"think\":true"));
        assert!(seen[2].contains("\"think\":true"));
    }

    #[tokio::test]
    async fn omits_think_when_model_does_not_support_thinking() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            let mut seen = Vec::new();
            for attempt in 1..=3 {
                let (mut s, _) = listener.accept().await.unwrap();
                let n = s.read(&mut buf).await.unwrap_or(0);
                seen.push(String::from_utf8_lossy(&buf[..n]).to_string());
                let reply = if attempt == 1 {
                    let body = r#"{"error":"\"qwen2.5-coder:7b\" does not support thinking"}"#;
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    let body = r#"{"model":"qwen2.5-coder:7b","message":{"content":"{\"findings\":[]}"},"done_reason":"stop"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                s.write_all(reply.as_bytes()).await.unwrap();
            }
            seen
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "qwen2.5-coder:7b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: Some(16384),
            think: Some(ThinkSetting::Level("low".to_string())),
            structured_output: Some(false),
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("local_qwen4", &cfg).unwrap();
        let req = LlmRequest {
            system_prompt: "You are CRUX.".to_string(),
            user_prompt: "Scan.".to_string(),
            max_output_tokens: 1024,
            temperature: 0.1,
            json_schema: None,
            think_override: None,
        };
        assert_eq!(provider.complete(&req).await.unwrap().content, "{\"findings\":[]}");
        assert_eq!(provider.complete(&req).await.unwrap().content, "{\"findings\":[]}");

        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen[0].contains("\"think\":\"low\""));
        assert!(!seen[1].contains("\"think\":"));
        assert!(!seen[2].contains("\"think\":"));
    }

    #[tokio::test]
    async fn ollama_stream_aborts_thinking_loop_early() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let _ = s.read(&mut buf).await;
            let phrase = "Checking whether the session cookie is verified before mutating the database. ";
            let line1 = serde_json::json!({
                "model": "mimo-v2.6:9b-q4_K_M",
                "message": { "thinking": phrase },
                "done": false
            })
            .to_string();
            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = s.write_all(header.as_bytes()).await;
            for _ in 0..8 {
                let chunk = format!("{line1}\n");
                let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                if s.write_all(frame.as_bytes()).await.is_err() {
                    break;
                }
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "mimo-v2.6:9b-q4_K_M".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: Some(16384),
            think: Some(ThinkSetting::Level("low".to_string())),
            structured_output: Some(false),
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("local_qwen4", &cfg).unwrap();
        let err = provider
            .complete(&LlmRequest {
                system_prompt: "You are CRUX.".to_string(),
                user_prompt: "Scan.".to_string(),
                max_output_tokens: 8192,
                temperature: 0.1,
                json_schema: None,
                think_override: None,
            })
            .await
            .unwrap_err()
            .to_string();
        let _ = server.await;
        assert!(err.contains("during thinking"));
        assert!(err.contains("max_output_tokens_exceeded"));
    }

    #[tokio::test]
    async fn does_not_fallback_on_ollama_404_model_not_found() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let body = r#"{"error":"model 'missing-model:7b' not found"}"#;
            let reply = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(reply.as_bytes()).await;
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(format!("http://{addr}/v1")),
            model: "missing-model:7b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: Some(8192),
            think: None,
            structured_output: Some(false),
            api_key: None,
        };
        let provider = OpenAiCompatProvider::from_config("local_main", &cfg).unwrap();
        let err = provider
            .complete(&LlmRequest {
                system_prompt: "You are CRUX.".to_string(),
                user_prompt: "Scan.".to_string(),
                max_output_tokens: 256,
                temperature: 0.1,
                json_schema: None,
                think_override: None,
            })
            .await
            .unwrap_err()
            .to_string();
        let _ = server.await;
        assert!(err.contains("OLLAMA_MODELS"), "unexpected error: {err}");
        assert!(err.contains("ollama pull missing-model:7b"));
    }
}
