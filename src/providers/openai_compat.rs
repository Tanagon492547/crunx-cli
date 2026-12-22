use std::time::Duration;

use anyhow::{bail, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::config::machine::ProviderConfig;
use crate::providers::{resolve_api_key, BoxFuture, LlmProvider, LlmRequest, LlmResponse};

const DEFAULT_TIMEOUT_SECS: u64 = 600;

pub struct OpenAiCompatProvider {
    name: String,
    base_url: String,
    model: String,
    api_key: Option<String>,
    client: Client,
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: Vec<ChatMessage<'a>>,
    max_tokens: usize,
    temperature: f32,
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

        Ok(Self {
            name: name.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            model: cfg.model.clone(),
            api_key,
            client,
        })
    }

    async fn send_request(&self, req: &LlmRequest) -> Result<LlmResponse> {
        let structured_format = req.json_schema.as_ref().map(|schema| {
            serde_json::json!({
                "type": "json_schema",
                "json_schema": {
                    "name": "crux_scan_result",
                    "strict": true,
                    "schema": schema
                }
            })
        });
        match self.send_with_format(req, structured_format.clone()).await {
            Ok(resp) => Ok(resp),
            Err(err)
                if structured_format.is_some()
                    && (err.to_string().contains("HTTP 400")
                        || err.to_string().contains("HTTP 422")) =>
            {
                self.send_with_format(req, None).await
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
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!(
                "Provider '{}' returned HTTP {}: {}",
                self.name,
                status,
                body.chars().take(240).collect::<String>()
            );
        }

        let parsed: ChatResponse = resp
            .json()
            .await
            .context("Failed to parse OpenAI-compatible JSON response")?;

        let content = parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .unwrap_or_default();

        Ok(LlmResponse {
            content,
            prompt_tokens: parsed.usage.as_ref().and_then(|u| u.prompt_tokens),
            completion_tokens: parsed.usage.as_ref().and_then(|u| u.completion_tokens),
            model: parsed.model.unwrap_or_else(|| self.model.clone()),
        })
    }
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
            api_key: None,
        };

        let provider = OpenAiCompatProvider::from_config("local_main", &cfg).unwrap();
        let req = LlmRequest {
            system_prompt: "You are CRUX.".to_string(),
            user_prompt: "Scan code.".to_string(),
            max_output_tokens: 256,
            temperature: 0.1,
            json_schema: None,
        };

        let resp = provider.complete(&req).await.unwrap();
        server.await.unwrap();

        assert_eq!(resp.model, "mock-local:7b");
        assert_eq!(resp.prompt_tokens, Some(120));
        assert_eq!(resp.completion_tokens, Some(24));
        assert!(resp.content.contains("findings"));
    }
}
