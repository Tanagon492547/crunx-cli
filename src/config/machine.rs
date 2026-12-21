use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::hardware::{DEFAULT_RAM_HEADROOM_PERCENT, DEFAULT_VRAM_HEADROOM_MB};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConcurrencySetting {
    Fixed(usize),
    Auto(String),
}

impl Default for ConcurrencySetting {
    fn default() -> Self {
        Self::Auto("auto".to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HardwareConfig {
    pub max_concurrency: ConcurrencySetting,
    pub vram_headroom_mb: u64,
    pub ram_headroom_percent: u8,
}

impl Default for HardwareConfig {
    fn default() -> Self {
        Self {
            max_concurrency: ConcurrencySetting::default(),
            vram_headroom_mb: DEFAULT_VRAM_HEADROOM_MB,
            ram_headroom_percent: DEFAULT_RAM_HEADROOM_PERCENT,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueConfig {
    pub db_path: PathBuf,
    pub reports_dir: PathBuf,
    pub retention_days: u32,
    pub max_chunks_per_job: usize,
    pub job_timeout_sec: u64,
    pub show_actor_names: bool,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            db_path: PathBuf::from("~/.crux/queue.db"),
            reports_dir: PathBuf::from("~/.crux/reports"),
            retention_days: 7,
            max_chunks_per_job: 15,
            job_timeout_sec: 900,
            show_actor_names: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BudgetConfig {
    pub default_context_tokens: usize,
    pub max_output_tokens: usize,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            default_context_tokens: 6144,
            max_output_tokens: 1536,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct McpConfig {
    pub confirm_on_cloud_provider: bool,
    pub confirm_chunks_threshold: usize,
    pub stale_state_days: u32,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            confirm_on_cloud_provider: true,
            confirm_chunks_threshold: 8,
            stale_state_days: 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderType {
    OpenaiCompatible,
    Anthropic,
    Gemini,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    #[serde(rename = "type")]
    pub provider_type: ProviderType,
    pub base_url: Option<String>,
    pub model: String,
    pub api_key_env: Option<String>,
    /// Captured solely to reject raw secrets in config files (Rule #3).
    #[serde(default, skip_serializing)]
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub summarize: String,
    pub scan: String,
    pub deep_audit: String,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            summarize: "local_main".to_string(),
            scan: "local_main".to_string(),
            deep_audit: "local_main".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MachineConfig {
    pub hardware: HardwareConfig,
    pub queue: QueueConfig,
    pub budget: BudgetConfig,
    pub mcp: McpConfig,
    pub providers: BTreeMap<String, ProviderConfig>,
    pub routing: RoutingConfig,
    pub server_url: Option<String>,
}

impl Default for MachineConfig {
    fn default() -> Self {
        let mut providers = BTreeMap::new();
        providers.insert(
            "local_main".to_string(),
            ProviderConfig {
                provider_type: ProviderType::OpenaiCompatible,
                base_url: Some("http://127.0.0.1:11434/v1".to_string()),
                model: "qwen2.5-coder:7b".to_string(),
                api_key_env: None,
                api_key: None,
            },
        );

        Self {
            hardware: HardwareConfig::default(),
            queue: QueueConfig::default(),
            budget: BudgetConfig::default(),
            mcp: McpConfig::default(),
            providers,
            routing: RoutingConfig::default(),
            server_url: None,
        }
    }
}

impl MachineConfig {
    /// Enforces Non-Negotiable Rule #3 (No Raw Secrets in Config) and valid concurrency values.
    pub fn validate(&self) -> Result<()> {
        if let ConcurrencySetting::Auto(ref value) = self.hardware.max_concurrency {
            if value != "auto" {
                bail!(
                    "Invalid hardware.max_concurrency '{}': expected \"auto\" or a positive integer",
                    value
                );
            }
        } else if let ConcurrencySetting::Fixed(0) = self.hardware.max_concurrency {
            bail!("Invalid hardware.max_concurrency: must be at least 1");
        }

        for (name, provider) in &self.providers {
            if provider.api_key.is_some() {
                bail!(
                    "Security error in [providers.{}]: raw `api_key` is forbidden in config files. Use `api_key_env = \"ENV_VAR_NAME\"` instead.",
                    name
                );
            }
            if let Some(ref env_name) = provider.api_key_env {
                if !is_valid_env_var_name(env_name) {
                    bail!(
                        "Security error in [providers.{}]: `api_key_env` must be an UPPER_SNAKE_CASE environment variable name (do not paste a raw API key).",
                        name
                    );
                }
            }
        }

        Ok(())
    }
}

fn is_valid_env_var_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && value.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}
