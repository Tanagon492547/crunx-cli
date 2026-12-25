use std::time::Duration;

use anyhow::{bail, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::config::machine::ProviderConfig;
use crate::providers::{resolve_api_key, BoxFuture, LlmProvider, LlmRequest, LlmResponse};

const DEFAULT_GEMINI_BASE_URL: &str = "https://generativelanguage.googleapis.com";
const DEFAULT_TIMEOUT_SECS: u64 = 180;

pub struct GeminiProvider {
    name: String,
    base_url: String,
    model: String,
    api_key: String,
    client: Client,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiRequest<'a> {
    system_instruction: GeminiContent<'a>,
    contents: Vec<GeminiContent<'a>>,
    generation_config: GeminiGenerationConfig,
}

#[derive(Serialize)]
struct GeminiContent<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<&'a str>,
    parts: Vec<GeminiPart<'a>>,
}

#[derive(Serialize)]
struct GeminiPart<'a> {
    text: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GeminiGenerationConfig {
    max_output_tokens: usize,
    temperature: f32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiResponse {
    model_version: Option<String>,
    candidates: Option<Vec<GeminiCandidate>>,
    usage_metadata: Option<GeminiUsageMetadata>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiCandidate {
    content: Option<GeminiReplyContent>,
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct GeminiReplyContent {
    #[serde(default)]
    parts: Vec<GeminiReplyPart>,
}

#[derive(Deserialize)]
struct GeminiReplyPart {
    text: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeminiUsageMetadata {
    prompt_token_count: Option<usize>,
    candidates_token_count: Option<usize>,
}

impl GeminiProvider {
    pub fn from_config(name: &str, cfg: &ProviderConfig) -> Result<Self> {
        let api_key = resolve_api_key(cfg)?.with_context(|| {
            format!("Provider '{name}' (gemini) requires `api_key_env` in config.toml")
        })?;
        let base_url = cfg
            .base_url
            .clone()
            .unwrap_or_else(|| DEFAULT_GEMINI_BASE_URL.to_string());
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
        // Secret Shield: pass API key strictly in `x-goog-api-key` header, NEVER in URL query params.
        let url = format!("{}/v1beta/models/{}:generateContent", self.base_url, self.model);
        let payload = GeminiRequest {
            system_instruction: GeminiContent {
                role: None,
                parts: vec![GeminiPart {
                    text: &req.system_prompt,
                }],
            },
            contents: vec![GeminiContent {
                role: Some("user"),
                parts: vec![GeminiPart {
                    text: &req.user_prompt,
                }],
            }],
            generation_config: GeminiGenerationConfig {
                max_output_tokens: req.max_output_tokens,
                temperature: req.temperature,
            },
        };

        let resp = self
            .client
            .post(&url)
            .header("x-goog-api-key", &self.api_key)
            .json(&payload)
            .send()
            .await
            .with_context(|| {
                format!(
                    "Failed to connect to Gemini provider '{}' at {}",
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

        let parsed: GeminiResponse = resp
            .json()
            .await
            .context("Failed to parse Gemini JSON response")?;

        let first_candidate = parsed.candidates.unwrap_or_default().into_iter().next();
        let truncated = first_candidate
            .as_ref()
            .and_then(|c| c.finish_reason.as_deref())
            == Some("MAX_TOKENS");
        let content = first_candidate
            .and_then(|c| c.content)
            .map(|c| {
                c.parts
                    .into_iter()
                    .filter_map(|p| p.text)
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();

        Ok(LlmResponse {
            content,
            prompt_tokens: parsed.usage_metadata.as_ref().and_then(|u| u.prompt_token_count),
            completion_tokens: parsed
                .usage_metadata
                .as_ref()
                .and_then(|u| u.candidates_token_count),
            model: parsed.model_version.unwrap_or_else(|| self.model.clone()),
            truncated,
        })
    }
}

impl LlmProvider for GeminiProvider {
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
    async fn completes_against_mock_gemini_server_using_header_auth() {
        const ENV_NAME: &str = "CRUX_TEST_GEMINI_KEY_OK";
        const MOCK_KEY: &str = "TEST_GEMINI_MOCK_KEY_001";
        std::env::set_var(ENV_NAME, MOCK_KEY);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap();
            let raw_req = String::from_utf8_lossy(&buf[..n]).into_owned();

            let body = r#"{"modelVersion":"gemini-2.5-pro","candidates":[{"content":{"parts":[{"text":"{\"findings\":[],\"test_cases\":[]}"}]}}],"usageMetadata":{"promptTokenCount":180,"candidatesTokenCount":32}}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
            raw_req
        });

        let cfg = ProviderConfig {
            provider_type: ProviderType::Gemini,
            base_url: Some(format!("http://{addr}")),
            model: "gemini-2.5-pro".to_string(),
            api_key_env: Some(ENV_NAME.to_string()),
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };

        let provider = GeminiProvider::from_config("gemini_deep", &cfg).unwrap();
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
        let request_line = raw_req.lines().next().unwrap_or("");
        let lower_req = raw_req.to_ascii_lowercase();

        assert!(request_line.starts_with("POST /v1beta/models/gemini-2.5-pro:generateContent "));
        assert!(!request_line.contains("key="));
        assert!(lower_req.contains(&format!("x-goog-api-key: {}", MOCK_KEY.to_ascii_lowercase())));
        assert_eq!(resp.model, "gemini-2.5-pro");
        assert_eq!(resp.prompt_tokens, Some(180));
        assert_eq!(resp.completion_tokens, Some(32));
        assert!(resp.content.contains("findings"));
    }

    #[test]
    fn rejects_missing_api_key_env() {
        const UNSET_ENV: &str = "CRUX_TEST_GEMINI_KEY_UNSET";
        std::env::remove_var(UNSET_ENV);

        let no_env_cfg = ProviderConfig {
            provider_type: ProviderType::Gemini,
            base_url: None,
            model: "gemini-2.5-pro".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };
        assert!(GeminiProvider::from_config("gemini_none", &no_env_cfg).is_err());

        let unset_cfg = ProviderConfig {
            provider_type: ProviderType::Gemini,
            base_url: None,
            model: "gemini-2.5-pro".to_string(),
            api_key_env: Some(UNSET_ENV.to_string()),
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };
        assert!(GeminiProvider::from_config("gemini_unset", &unset_cfg).is_err());
    }
}
