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
            max_output_tokens: 2048,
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

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ThinkSetting {
    Enabled(bool),
    Level(String),
}

impl ThinkSetting {
    /// Allowed values match Ollama's real capability levels (`bool` + `false | off | low | high | xhigh`; no `"medium"`).
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Enabled(_) => true,
            Self::Level(s) => matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "false" | "off" | "low" | "high" | "xhigh"
            ),
        }
    }

    pub fn to_ollama_json(&self) -> serde_json::Value {
        match self {
            Self::Enabled(b) => serde_json::Value::Bool(*b),
            Self::Level(s) => {
                let lower = s.trim().to_ascii_lowercase();
                if lower == "false" {
                    serde_json::Value::Bool(false)
                } else {
                    serde_json::Value::String(lower)
                }
            }
        }
    }
}

impl std::fmt::Display for ThinkSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Enabled(b) => write!(f, "{b}"),
            Self::Level(s) => write!(f, "\"{}\"", s.trim().to_ascii_lowercase()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    #[serde(rename = "type")]
    pub provider_type: ProviderType,
    pub base_url: Option<String>,
    pub model: String,
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_sec: Option<u64>,
    /// Optional: unload local Ollama model (`keep_alive: 0`) after each scan job finishes to free VRAM immediately.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unload_after_scan: bool,
    /// Optional Ollama context window cap (`options.num_ctx`, default 8192 on Ollama).
    /// Setting this explicitly also enables Ollama native `/api/chat` on custom ports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_ctx: Option<usize>,
    /// Optional Ollama reasoning/thinking toggle (`true`, `false`, or `"off" | "low" | "high" | "xhigh"`).
    /// Omit (`None`) to use the model's default behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub think: Option<ThinkSetting>,
    /// Optional override to enable/disable provider-level structured JSON schema (`format` / `response_format`).
    /// Omit (`None`) for automatic detection + fallback; set `false` for Cloud-identical free-form + lenient parser parity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_output: Option<bool>,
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
pub struct ServerConfig {
    pub auth_token_env: String,
    pub rate_limit_per_minute: u32,
    pub max_request_mb: usize,
    pub session_ttl_days: u32,
    /// Captured solely to reject raw secrets in config files (Rule #4).
    #[serde(default, skip_serializing)]
    pub auth_token: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            auth_token_env: "CRUX_SERVER_TOKEN".to_string(),
            rate_limit_per_minute: 30,
            max_request_mb: 2,
            session_ttl_days: 30,
            auth_token: None,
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
    pub server: ServerConfig,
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
                timeout_sec: None,
                unload_after_scan: false,
                num_ctx: None,
                think: None,
                structured_output: None,
                api_key: None,
            },
        );

        Self {
            hardware: HardwareConfig::default(),
            queue: QueueConfig::default(),
            budget: BudgetConfig::default(),
            mcp: McpConfig::default(),
            server: ServerConfig::default(),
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
            if let Some(ref think) = provider.think {
                if !think.is_valid() {
                    bail!(
                        "Invalid `think` setting ({think}) in [providers.{name}]: expected bool (true/false) or one of \"false\", \"off\", \"low\", \"high\", \"xhigh\"."
                    );
                }
            }
        }

        if self.server.auth_token.is_some() {
            bail!(
                "Security error in [server]: raw `auth_token` is forbidden in config files. Use `auth_token_env = \"CRUX_SERVER_TOKEN\"` instead."
            );
        }
        if !is_valid_env_var_name(&self.server.auth_token_env) {
            bail!(
                "Security error in [server]: `auth_token_env` must be an UPPER_SNAKE_CASE environment variable name."
            );
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedServerToken {
    pub token: String,
    pub source_label: String,
    pub overrides_file_mismatch: bool,
}

/// Resolves mandatory Host Master Token with source metadata for `crux serve`.
pub fn resolve_server_token_detailed(cfg: &ServerConfig) -> Result<ResolvedServerToken> {
    let token_path = crate::config::default_server_token_path().ok();
    resolve_server_token_detailed_with_path(cfg, token_path.as_deref())
}

fn resolve_server_token_detailed_with_path(
    cfg: &ServerConfig,
    token_path: Option<&std::path::Path>,
) -> Result<ResolvedServerToken> {
    let env_name = &cfg.auth_token_env;
    if let Ok(val) = std::env::var(env_name) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            let file_tok = token_path.and_then(crate::config::read_secret_token_file);
            let overrides_file_mismatch = file_tok.as_deref().is_some_and(|ft| ft != trimmed);
            return Ok(ResolvedServerToken {
                token: trimmed.to_string(),
                source_label: format!("env:{env_name}"),
                overrides_file_mismatch,
            });
        }
    }
    if let Some(val) = token_path.and_then(crate::config::read_secret_token_file) {
        return Ok(ResolvedServerToken {
            token: val,
            source_label: "file:~/.crux/server.token".to_string(),
            overrides_file_mismatch: false,
        });
    }
    bail!(
        "Server auth token missing. Run `crux init` to auto-generate ~/.crux/server.token, or set environment variable '{env_name}'."
    )
}

/// Resolves mandatory Host Master Token for `crux serve` (env var first, then `~/.crux/server.token`).
pub fn resolve_server_token(cfg: &ServerConfig) -> Result<String> {
    resolve_server_token_detailed(cfg).map(|r| r.token)
}

/// Resolves Client Bearer token: env var -> `~/.crux/session.token` (`crux login`) -> `~/.crux/server.token`.
pub fn resolve_client_token(cfg: &ServerConfig) -> Result<String> {
    let env_name = &cfg.auth_token_env;
    if let Ok(val) = std::env::var(env_name) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Ok(session_path) = crate::config::default_session_token_path() {
        if let Some(val) = crate::config::read_secret_token_file(&session_path) {
            return Ok(val);
        }
    }
    if let Ok(server_path) = crate::config::default_server_token_path() {
        if let Some(val) = crate::config::read_secret_token_file(&server_path) {
            return Ok(val);
        }
    }
    bail!(
        "Not logged in to remote CRUX server. Run `crux login <SERVER_URL>` first (or set '{env_name}')."
    )
}

fn is_valid_env_var_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && value.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn resolve_server_token_detailed_flags_env_file_mismatch() {
        const ENV_NAME: &str = "CRUX_TEST_TOKEN_OVERRIDE_012";
        std::env::remove_var(ENV_NAME);

        let dir = tempdir().unwrap();
        let token_path = dir.path().join("server.token");
        fs::write(&token_path, "file_token_value_abc123").unwrap();

        let cfg = ServerConfig {
            auth_token_env: ENV_NAME.to_string(),
            ..ServerConfig::default()
        };

        // 1. File only -> no mismatch
        let from_file = resolve_server_token_detailed_with_path(&cfg, Some(&token_path)).unwrap();
        assert_eq!(from_file.token, "file_token_value_abc123");
        assert_eq!(from_file.source_label, "file:~/.crux/server.token");
        assert!(!from_file.overrides_file_mismatch);

        // 2. Env differs from file -> overrides_file_mismatch = true
        std::env::set_var(ENV_NAME, "different_env_token_xyz");
        let from_env_diff =
            resolve_server_token_detailed_with_path(&cfg, Some(&token_path)).unwrap();
        assert_eq!(from_env_diff.token, "different_env_token_xyz");
        assert_eq!(from_env_diff.source_label, format!("env:{ENV_NAME}"));
        assert!(from_env_diff.overrides_file_mismatch);

        // 3. Env matches file -> overrides_file_mismatch = false
        std::env::set_var(ENV_NAME, "file_token_value_abc123");
        let from_env_same =
            resolve_server_token_detailed_with_path(&cfg, Some(&token_path)).unwrap();
        assert_eq!(from_env_same.source_label, format!("env:{ENV_NAME}"));
        assert!(!from_env_same.overrides_file_mismatch);

        std::env::remove_var(ENV_NAME);
    }
}
