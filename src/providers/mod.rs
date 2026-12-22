pub mod anthropic;
pub mod gemini;
pub mod ollama;
pub mod openai_compat;
pub mod routing;

use std::future::Future;
use std::pin::Pin;

use anyhow::{bail, Result};

use crate::config::machine::{ProviderConfig, ProviderType};
use anthropic::AnthropicProvider;
use gemini::GeminiProvider;
use openai_compat::OpenAiCompatProvider;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone)]
pub struct LlmRequest {
    pub system_prompt: String,
    pub user_prompt: String,
    pub max_output_tokens: usize,
    pub temperature: f32,
    pub json_schema: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
pub struct LlmResponse {
    pub content: String,
    pub prompt_tokens: Option<usize>,
    pub completion_tokens: Option<usize>,
    pub model: String,
}

/// Trait-First Extensibility:
/// Phase 1 implements `OpenAiCompatProvider` (Ollama, LM Studio, llama.cpp, vLLM, OpenRouter).
/// Phase 3 adds `AnthropicProvider` and `GeminiProvider` under the same trait.
pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &str;
    fn model(&self) -> &str;
    fn complete<'a>(&'a self, req: &'a LlmRequest) -> BoxFuture<'a, Result<LlmResponse>>;
}

/// Resolves an API key strictly from the environment variable named in `api_key_env` (Rule #3).
pub fn resolve_api_key(cfg: &ProviderConfig) -> Result<Option<String>> {
    let Some(ref env_name) = cfg.api_key_env else {
        return Ok(None);
    };
    match std::env::var(env_name) {
        Ok(val) if !val.trim().is_empty() => Ok(Some(val)),
        _ => bail!(
            "Environment variable '{}' required by provider config is not set or empty",
            env_name
        ),
    }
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
