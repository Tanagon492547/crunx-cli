use std::time::Duration;

use anyhow::{bail, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::config::machine::ProviderConfig;
use crate::providers::{resolve_api_key, BoxFuture, LlmProvider, LlmRequest, LlmResponse};

const DEFAULT_ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com";
const ANTHROPIC_API_VERSION: &str = "2023-06-01";
const DEFAULT_TIMEOUT_SECS: u64 = 180;

pub struct AnthropicProvider {
    name: String,
    base_url: String,
    model: String,
    api_key: String,
    client: Client,
}

#[derive(Serialize)]
struct AnthropicRequest<'a> {
    model: &'a str,
    max_tokens: usize,
    temperature: f32,
    system: &'a str,
    messages: Vec<AnthropicMessage<'a>>,
}

#[derive(Serialize)]
struct AnthropicMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Deserialize)]
struct AnthropicResponse {
    model: Option<String>,
    stop_reason: Option<String>,
    #[serde(default)]
    content: Vec<AnthropicContentBlock>,
    usage: Option<AnthropicUsage>,
}

#[derive(Deserialize)]
struct AnthropicContentBlock {
    #[serde(rename = "type")]
    block_type: String,
    text: Option<String>,
}

#[derive(Deserialize)]
struct AnthropicUsage {
    input_tokens: Option<usize>,
    output_tokens: Option<usize>,
}

impl AnthropicProvider {
    pub fn from_config(name: &str, cfg: &ProviderConfig) -> Result<Self> {
        let api_key = resolve_api_key(cfg)?.with_context(|| {
            format!("Provider '{name}' (anthropic) requires `api_key_env` in config.toml")
        })?;
        let base_url = cfg
            .base_url
            .clone()
            .unwrap_or_else(|| DEFAULT_ANTHROPIC_BASE_URL.to_string());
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
        let url = format!("{}/v1/messages", self.base_url);
        let payload = AnthropicRequest {
            model: &self.model,
            max_tokens: req.max_output_tokens,
            temperature: req.temperature,
            system: &req.system_prompt,
            messages: vec![AnthropicMessage {
                role: "user",
                content: &req.user_prompt,
            }],
        };

        let resp = self
            .client
            .post(&url)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", ANTHROPIC_API_VERSION)
            .json(&payload)
            .send()
            .await
            .with_context(|| {
                format!(
                    "Failed to connect to Anthropic provider '{}' at {}",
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

        let parsed: AnthropicResponse = resp
            .json()
            .await
            .context("Failed to parse Anthropic JSON response")?;

        let content = parsed
            .content
            .into_iter()
            .filter(|b| b.block_type == "text")
            .filter_map(|b| b.text)
            .collect::<Vec<_>>()
            .join("\n");

        let truncated = parsed.stop_reason.as_deref() == Some("max_tokens");
        Ok(LlmResponse {
            content,
            prompt_tokens: parsed.usage.as_ref().and_then(|u| u.input_tokens),
            completion_tokens: parsed.usage.as_ref().and_then(|u| u.output_tokens),
            model: parsed.model.unwrap_or_else(|| self.model.clone()),
            truncated,
        })
    }
}

impl LlmProvider for AnthropicProvider {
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
    async fn completes_against_mock_anthropic_server() {
        const ENV_NAME: &str = "CRUX_TEST_ANTHROPIC_KEY_OK";
        const MOCK_KEY: &str = "TEST_ANTHROPIC_MOCK_KEY_001";
        std::env::set_var(ENV_NAME, MOCK_KEY);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap();
            let raw_req = String::from_utf8_lossy(&buf[..n]).into_owned();

            let body = r#"{"model":"claude-sonnet-4-20250514","content":[{"type":"text","text":"{\"findings\":[],\"test_cases\":[]}"}],"usage":{"input_tokens":210,"output_tokens":45}}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
            raw_req
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::Anthropic,
            base_url: Some(format!("http://{addr}")),
            model: "claude-sonnet-4-20250514".to_string(),
            api_key_env: Some(ENV_NAME.to_string()),
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };

        let provider = AnthropicProvider::from_config("claude_deep", &cfg).unwrap();
        let resp = provider
            .complete(&LlmRequest {
                system_prompt: "You are CRUX.".to_string(),
                user_prompt: "Audit code.".to_string(),
                max_output_tokens: 512,
                temperature: 0.1,
                json_schema: None,
                think_override: None,
            })
            .await
            .unwrap();
        let raw_req = server.await.unwrap();
        let lower_req = raw_req.to_ascii_lowercase();

        assert!(raw_req.starts_with("POST /v1/messages "));
        assert!(lower_req.contains(&format!("x-api-key: {}", MOCK_KEY.to_ascii_lowercase())));
        assert!(lower_req.contains("anthropic-version: 2023-06-01"));
        assert_eq!(resp.model, "claude-sonnet-4-20250514");
        assert_eq!(resp.prompt_tokens, Some(210));
        assert_eq!(resp.completion_tokens, Some(45));
        assert!(resp.content.contains("findings"));
    }

    #[test]
    fn rejects_missing_api_key_env() {
        const UNSET_ENV: &str = "CRUX_TEST_ANTHROPIC_KEY_UNSET";
        std::env::remove_var(UNSET_ENV);

        let no_env_cfg = ProviderConfig {
            provider_type: ProviderType::Anthropic,
            base_url: None,
            model: "claude-sonnet-4-20250514".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };
        assert!(AnthropicProvider::from_config("claude_none", &no_env_cfg).is_err());

        let unset_cfg = ProviderConfig {
            provider_type: ProviderType::Anthropic,
            base_url: None,
            model: "claude-sonnet-4-20250514".to_string(),
            api_key_env: Some(UNSET_ENV.to_string()),
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };
        assert!(AnthropicProvider::from_config("claude_unset", &unset_cfg).is_err());
    }
}
