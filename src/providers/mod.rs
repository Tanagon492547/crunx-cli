pub mod anthropic;
pub mod gemini;
pub mod ollama;
pub mod ollama_fit;
pub mod ollama_stream;
pub mod openai_compat;
pub mod routing;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

use anyhow::{bail, Result};

use crate::config::machine::{ProviderConfig, ProviderType};
use anthropic::AnthropicProvider;
use gemini::GeminiProvider;
use openai_compat::OpenAiCompatProvider;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeySource {
    EnvVar(String),
    SecretFile(PathBuf),
}

#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub system_prompt: String,
    pub user_prompt: String,
    pub max_output_tokens: usize,
    pub temperature: f32,
    pub json_schema: Option<serde_json::Value>,
    pub think_override: Option<crate::config::machine::ThinkSetting>,
}

#[derive(Debug, Clone)]
pub struct LlmResponse {
    pub content: String,
    pub prompt_tokens: Option<usize>,
    pub completion_tokens: Option<usize>,
    pub model: String,
    pub truncated: bool,
}

/// Trait-First Extensibility:
/// Phase 1 implements `OpenAiCompatProvider` (Ollama, LM Studio, llama.cpp, vLLM, OpenRouter).
/// Phase 3 adds `AnthropicProvider` and `GeminiProvider` under the same trait.
pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;
    fn model(&self) -> &str;
    fn complete<'a>(&'a self, req: &'a LlmRequest) -> BoxFuture<'a, Result<LlmResponse>>;
}

/// Resolves an API key from the env var named in `api_key_env`, falling back to
/// `~/.crux/secrets/<ENV_NAME>.key` (owner-only file created by `crux model connect`).
pub fn resolve_api_key_with_source(cfg: &ProviderConfig) -> Result<Option<(String, ApiKeySource)>> {
    let Some(ref env_name) = cfg.api_key_env else {
        return Ok(None);
    };
    if let Ok(val) = std::env::var(env_name) {
        if !val.trim().is_empty() {
            return Ok(Some((val, ApiKeySource::EnvVar(env_name.clone()))));
        }
    }
    if let Some(val) = crate::config::secrets::read_provider_secret(env_name) {
        let path = crate::config::secrets::secret_file_path(env_name)
            .unwrap_or_else(|_| PathBuf::from(format!("~/.crux/secrets/{env_name}.key")));
        return Ok(Some((val, ApiKeySource::SecretFile(path))));
    }
    bail!(
        "API key '{}' required by provider config is not set (set env var '{}' or run `crux model connect`)",
        env_name,
        env_name
    )
}

/// Resolves an API key strictly from env var or owner-only secret file (Rule #3).
pub fn resolve_api_key(cfg: &ProviderConfig) -> Result<Option<String>> {
    Ok(resolve_api_key_with_source(cfg)?.map(|(val, _)| val))
}

pub fn build_provider(name: &str, cfg: &ProviderConfig) -> Result<Box<dyn LlmProvider>> {
    match cfg.provider_type {
        ProviderType::OpenaiCompatible => {
            let provider = OpenAiCompatProvider::from_config(name, cfg)?;
            Ok(Box::new(provider))
        }
        ProviderType::Anthropic => {
            let provider = AnthropicProvider::from_config(name, cfg)?;
            Ok(Box::new(provider))
        }
        ProviderType::Gemini => {
            let provider = GeminiProvider::from_config(name, cfg)?;
            Ok(Box::new(provider))
        }
    }
}
