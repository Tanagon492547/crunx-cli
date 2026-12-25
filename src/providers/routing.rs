use anyhow::{bail, Result};
use clap::ValueEnum;

use crate::config::machine::{MachineConfig, ProviderConfig, ProviderType};
use crate::providers::{build_provider, LlmProvider};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RoutingRole {
    Scan,
    DeepAudit,
    Summarize,
}

impl RoutingRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::DeepAudit => "deep-audit",
            Self::Summarize => "summarize",
        }
    }

    pub fn parse_lenient(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("deep-audit") | Some("deep_audit") | Some("deep") => Self::DeepAudit,
            Some("summarize") | Some("summary") => Self::Summarize,
            _ => Self::Scan,
        }
    }
}

/// Returns true when a provider incurs external Cloud API usage or requires an API key env var.
pub fn is_cloud_provider(cfg: &ProviderConfig) -> bool {
    matches!(cfg.provider_type, ProviderType::Anthropic | ProviderType::Gemini)
        || cfg.api_key_env.is_some()
}

pub struct ResolvedRoute<'a> {
    pub role: RoutingRole,
    pub provider_name: &'a str,
    pub config: &'a ProviderConfig,
    pub is_cloud: bool,
}

pub fn resolve_route(machine: &MachineConfig, role: RoutingRole) -> Result<ResolvedRoute<'_>> {
    let provider_name = match role {
        RoutingRole::Summarize => machine.routing.summarize.as_str(),
        RoutingRole::Scan => machine.routing.scan.as_str(),
        RoutingRole::DeepAudit => machine.routing.deep_audit.as_str(),
    };

    let Some(config) = machine.providers.get(provider_name) else {
        bail!(
            "Routing role '{}' points to provider '{}', which is not defined in [providers]",
            role.as_str(),
            provider_name
        );
    };

    Ok(ResolvedRoute {
        role,
        provider_name,
        config,
        is_cloud: is_cloud_provider(config),
    })
}

pub fn build_provider_for_role(
    machine: &MachineConfig,
    role: RoutingRole,
) -> Result<(String, bool, Box<dyn LlmProvider>)> {
    let route = resolve_route(machine, role)?;
    let provider = build_provider(route.provider_name, route.config)?;
    Ok((route.provider_name.to_string(), route.is_cloud, provider))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_machine_config() -> MachineConfig {
        let mut cfg = MachineConfig::default();
        cfg.providers.insert(
            "claude_deep".to_string(),
            ProviderConfig {
                provider_type: ProviderType::Anthropic,
                base_url: None,
                model: "claude-sonnet-4-20250514".to_string(),
                api_key_env: Some("TEST_ANTHROPIC_ROUTE_KEY".to_string()),
                timeout_sec: None,
                unload_after_scan: false,
                num_ctx: None,
                think: None,
                structured_output: None,
                api_key: None,
            },
        );
        cfg.providers.insert(
            "gemini_sum".to_string(),
            ProviderConfig {
                provider_type: ProviderType::Gemini,
                base_url: None,
                model: "gemini-2.5-flash".to_string(),
                api_key_env: Some("TEST_GEMINI_ROUTE_KEY".to_string()),
                timeout_sec: None,
                unload_after_scan: false,
                num_ctx: None,
                think: None,
                structured_output: None,
                api_key: None,
            },
        );
        cfg.routing.summarize = "gemini_sum".to_string();
        cfg.routing.scan = "local_main".to_string();
        cfg.routing.deep_audit = "claude_deep".to_string();
        cfg
    }

    #[test]
    fn resolves_all_three_routing_roles() {
        let cfg = sample_machine_config();

        let sum = resolve_route(&cfg, RoutingRole::Summarize).unwrap();
        assert_eq!(sum.provider_name, "gemini_sum");
        assert!(sum.is_cloud);

        let scan = resolve_route(&cfg, RoutingRole::Scan).unwrap();
        assert_eq!(scan.provider_name, "local_main");
        assert!(!scan.is_cloud);

        let deep = resolve_route(&cfg, RoutingRole::DeepAudit).unwrap();
        assert_eq!(deep.provider_name, "claude_deep");
        assert!(deep.is_cloud);
    }

    #[test]
    fn errors_when_route_references_missing_provider() {
        let mut cfg = MachineConfig::default();
        cfg.routing.deep_audit = "nonexistent".to_string();
        let err = resolve_route(&cfg, RoutingRole::DeepAudit)
            .err()
            .expect("expected missing provider error");
        assert!(err.to_string().contains("nonexistent"));
    }

    #[test]
    fn classifies_cloud_providers_accurately() {
        let local = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some("http://127.0.0.1:11434/v1".to_string()),
            model: "local".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };
        let openrouter = ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some("https://openrouter.ai/api/v1".to_string()),
            model: "remote".to_string(),
            api_key_env: Some("OPENROUTER_API_KEY".to_string()),
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };
        let anthropic = ProviderConfig {
            provider_type: ProviderType::Anthropic,
            base_url: None,
            model: "claude".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };
        let gemini = ProviderConfig {
            provider_type: ProviderType::Gemini,
            base_url: None,
            model: "gemini".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        };

        assert!(!is_cloud_provider(&local));
        assert!(is_cloud_provider(&openrouter));
        assert!(is_cloud_provider(&anthropic));
        assert!(is_cloud_provider(&gemini));
    }
}
