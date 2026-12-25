use std::io::{self, BufRead, IsTerminal};

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use owo_colors::OwoColorize;

use crate::config::machine::{MachineConfig, ProviderConfig, ProviderType};
use crate::config::secrets::{delete_provider_secret, validate_secret_env_name, write_provider_secret};
use crate::config::{default_machine_config_path, load_machine_config, save_machine_config};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConnectRole {
    All,
    Scan,
    DeepAudit,
    Summarize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConnectProviderType {
    OpenaiCompatible,
    Anthropic,
    Gemini,
}

impl ConnectProviderType {
    fn to_provider_type(self) -> ProviderType {
        match self {
            Self::OpenaiCompatible => ProviderType::OpenaiCompatible,
            Self::Anthropic => ProviderType::Anthropic,
            Self::Gemini => ProviderType::Gemini,
        }
    }
}

pub struct ConnectArgs {
    pub preset: String,
    pub name: Option<String>,
    pub base_url: Option<String>,
    pub model: Option<String>,
    pub env_var: Option<String>,
    pub provider_type: Option<ConnectProviderType>,
    pub role: ConnectRole,
    pub context: Option<usize>,
    pub api_key_stdin: bool,
    pub no_key: bool,
    pub quiet: bool,
}

struct PresetSpec {
    provider_name: String,
    provider_type: ProviderType,
    base_url: Option<String>,
    model: String,
    env_var: Option<String>,
}

pub fn sanitize_provider_name(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if matches!(ch, '.' | '-' | ' ' | '/') && !out.ends_with('_') {
            out.push('_');
        }
    }
    let cleaned = out.trim_matches('_').to_string();
    if cleaned.is_empty() {
        "custom_ai".to_string()
    } else {
        cleaned
    }
}

fn resolve_preset(args: &ConnectArgs) -> Result<PresetSpec> {
    let p = args.preset.trim().to_ascii_lowercase();
    let (default_name, default_type, default_url, default_model, default_env) = match p.as_str() {
        "gemini" => (
            "gemini_fast",
            ProviderType::Gemini,
            None,
            Some("gemini-2.5-flash"),
            Some("GEMINI_API_KEY"),
        ),
        "claude" | "anthropic" => (
            "claude_deep",
            ProviderType::Anthropic,
            None,
            Some("claude-sonnet-4-20250514"),
            Some("ANTHROPIC_API_KEY"),
        ),
        "openrouter" => (
            "openrouter",
            ProviderType::OpenaiCompatible,
            Some("https://openrouter.ai/api/v1"),
            Some("qwen/qwen-2.5-coder-32b-instruct"),
            Some("OPENROUTER_API_KEY"),
        ),
        "openai" => (
            "openai",
            ProviderType::OpenaiCompatible,
            Some("https://api.openai.com/v1"),
            Some("gpt-4.1-mini"),
            Some("OPENAI_API_KEY"),
        ),
        "deepseek" => (
            "deepseek",
            ProviderType::OpenaiCompatible,
            Some("https://api.deepseek.com/v1"),
            Some("deepseek-chat"),
            Some("DEEPSEEK_API_KEY"),
        ),
        "custom" => ("custom_ai", ProviderType::OpenaiCompatible, None, None, None),
        other => bail!(
            "Unknown provider preset '{other}'. Use: gemini, claude, openrouter, openai, deepseek, or custom."
        ),
    };

    let raw_name = args.name.as_deref().unwrap_or(default_name);
    let provider_name = sanitize_provider_name(raw_name);
    let provider_type = args
        .provider_type
        .map(ConnectProviderType::to_provider_type)
        .unwrap_or(default_type);
    let base_url = args
        .base_url
        .as_deref()
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .or_else(|| default_url.map(str::to_string));
    if provider_type == ProviderType::OpenaiCompatible && base_url.is_none() {
        bail!("`--base-url` is required for `custom` OpenAI-compatible providers (e.g. https://ai.psu.blue/v1).");
    }
    if let Some(ref u) = base_url {
        if !(u.starts_with("http://") || u.starts_with("https://")) {
            bail!("Invalid `--base-url` '{u}': expected http:// or https://");
        }
    }

    let model = args
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(default_model)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("`--model` is required for `custom` providers."))?;

    let env_var = if args.no_key {
        None
    } else {
        let candidate = args
            .env_var
            .as_deref()
            .or(default_env)
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}_API_KEY", provider_name.to_ascii_uppercase()));
        Some(validate_secret_env_name(&candidate)?)
    };

    Ok(PresetSpec {
        provider_name,
        provider_type,
        base_url,
        model,
        env_var,
    })
}

fn is_insecure_remote_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
        return false;
    }
    if host.starts_with("10.") || host.starts_with("192.168.") {
        return false;
    }
    if let Some(after) = host.strip_prefix("172.") {
        if let Some(second) = after.split('.').next().and_then(|s| s.parse::<u8>().ok()) {
            if (16..=31).contains(&second) {
                return false;
            }
        }
    }
    true
}

fn read_secret_value(env_var: &str, api_key_stdin: bool) -> Result<String> {
    let raw = if api_key_stdin || !io::stdin().is_terminal() {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .context("Failed to read API key from stdin")?;
        line
    } else {
        rpassword::prompt_password(format!("Enter API key for {env_var} (hidden): "))
            .context("Failed to read API key")?
    };
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        bail!("API key for '{env_var}' cannot be empty.");
    }
    Ok(trimmed)
}

fn apply_connect_config(
    cfg: &mut MachineConfig,
    spec: &PresetSpec,
    role: ConnectRole,
    context_override: Option<usize>,
) {
    cfg.providers.insert(
        spec.provider_name.clone(),
        ProviderConfig {
            provider_type: spec.provider_type.clone(),
            base_url: spec.base_url.clone(),
            model: spec.model.clone(),
            api_key_env: spec.env_var.clone(),
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        },
    );

    match role {
        ConnectRole::All => {
            cfg.routing.summarize = spec.provider_name.clone();
            cfg.routing.scan = spec.provider_name.clone();
            cfg.routing.deep_audit = spec.provider_name.clone();
        }
        ConnectRole::Scan => cfg.routing.scan = spec.provider_name.clone(),
        ConnectRole::DeepAudit => cfg.routing.deep_audit = spec.provider_name.clone(),
        ConnectRole::Summarize => cfg.routing.summarize = spec.provider_name.clone(),
    }

    let is_cloud_connect = spec.env_var.is_some();
    if let Some(ctx) = context_override {
        cfg.budget.default_context_tokens = ctx.max(2048);
        if matches!(role, ConnectRole::All | ConnectRole::Scan)
            && is_cloud_connect
            && cfg.budget.max_output_tokens < 8192
        {
            cfg.budget.max_output_tokens = 8192;
        }
    } else if matches!(role, ConnectRole::All | ConnectRole::Scan) && is_cloud_connect {
        if cfg.budget.default_context_tokens <= 8192 {
            cfg.budget.default_context_tokens = 16_384;
        }
        if cfg.budget.max_output_tokens < 8192 {
            cfg.budget.max_output_tokens = 8192;
        }
    }
}

pub async fn execute_connect(args: ConnectArgs) -> Result<()> {
    let spec = resolve_preset(&args)?;
    if let (Some(ref url), Some(_)) = (&spec.base_url, &spec.env_var) {
        if is_insecure_remote_http(url) && !args.quiet {
            eprintln!(
                "[crux] Warning: '{url}' uses unencrypted http:// with an API key — prefer https:// for remote hosts."
            );
        }
    }

    let secret_path = if let Some(ref env_var) = spec.env_var {
        let key = read_secret_value(env_var, args.api_key_stdin)?;
        Some(write_provider_secret(env_var, &key)?)
    } else {
        None
    };

    let cfg_path = default_machine_config_path()?;
    let mut cfg = load_machine_config(&cfg_path).unwrap_or_else(|_| MachineConfig::default());
    apply_connect_config(&mut cfg, &spec, args.role, args.context);
    save_machine_config(&cfg_path, &cfg, true)?;

    if !args.quiet {
        println!(
            "{} [providers.{}]",
            "CRUX Provider Connected:".bold().green(),
            spec.provider_name.bold()
        );
        println!("  Type     : {:?}", spec.provider_type);
        if let Some(ref url) = spec.base_url {
            let endpoint = match spec.provider_type {
                ProviderType::OpenaiCompatible => format!("{url}/chat/completions"),
                ProviderType::Anthropic => format!("{url}/v1/messages"),
                ProviderType::Gemini => format!("{url}/v1beta/models/{}:generateContent", spec.model),
            };
            println!("  Endpoint : {endpoint}");
        }
        println!("  Model    : {}", spec.model);
        println!(
            "  Routing  : summarize={}, scan={}, deep_audit={}",
            cfg.routing.summarize, cfg.routing.scan, cfg.routing.deep_audit
        );
        println!("  Context  : {} tokens", cfg.budget.default_context_tokens);
        if let Some(path) = secret_path {
            println!("  Secret   : saved owner-only at {} (never in config.toml)", path.display());
        } else {
            println!("  Secret   : none (--no-key)");
        }
        println!("  Config   : {}", cfg_path.display());
        println!("  Next     : {}", "crux doctor  |  crux scan --diff --focus security".cyan());
    } else {
        println!("{}\t{}", spec.provider_name, spec.model);
    }

    Ok(())
}

pub fn apply_disconnect_config(cfg: &mut MachineConfig, provider: &str) -> Result<Option<String>> {
    if provider == "local_main" {
        bail!("Cannot disconnect built-in 'local_main' provider.");
    }
    let Some(removed) = cfg.providers.remove(provider) else {
        bail!("Provider '{provider}' not found in config.");
    };
    if cfg.routing.summarize == provider {
        cfg.routing.summarize = "local_main".to_string();
    }
    if cfg.routing.scan == provider {
        cfg.routing.scan = "local_main".to_string();
    }
    if cfg.routing.deep_audit == provider {
        cfg.routing.deep_audit = "local_main".to_string();
    }
    Ok(removed.api_key_env)
}

pub async fn execute_disconnect(provider: &str, keep_secret: bool, quiet: bool) -> Result<()> {
    let name = sanitize_provider_name(provider);
    let cfg_path = default_machine_config_path()?;
    let mut cfg = load_machine_config(&cfg_path)?;
    let env_opt = apply_disconnect_config(&mut cfg, &name)?;
    save_machine_config(&cfg_path, &cfg, true)?;

    let deleted_secret = if !keep_secret {
        if let Some(ref env_var) = env_opt {
            delete_provider_secret(env_var)?
        } else {
            false
        }
    } else {
        false
    };

    if !quiet {
        println!(
            "{} '{}' removed (routing reset to local_main where referenced).",
            "CRUX Provider Disconnected:".bold().green(),
            name
        );
        if deleted_secret {
            println!(
                "  Secret   : deleted owner-only key file for '{}'.",
                env_opt.as_deref().unwrap_or("")
            );
        }
    } else {
        println!("{name}\tdisconnected");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_dotted_provider_names_like_ai_psu_blue() {
        assert_eq!(sanitize_provider_name("ai.psu.blue"), "ai_psu_blue");
        assert_eq!(sanitize_provider_name("PSU-AI"), "psu_ai");
        assert_eq!(sanitize_provider_name("..."), "custom_ai");
    }

    #[test]
    fn applies_preset_and_custom_provider_config_and_disconnects_cleanly() {
        let mut cfg = MachineConfig::default();
        let spec = resolve_preset(&ConnectArgs {
            preset: "custom".to_string(),
            name: Some("ai.psu.blue".to_string()),
            base_url: Some("https://ai.psu.blue/v1/".to_string()),
            model: Some("qwen/qwen4-35b-a3b".to_string()),
            env_var: Some("PSU_API_KEY".to_string()),
            provider_type: None,
            role: ConnectRole::All,
            context: None,
            api_key_stdin: false,
            no_key: false,
            quiet: true,
        })
        .unwrap();
        assert_eq!(spec.provider_name, "ai_psu_blue");
        assert_eq!(spec.base_url.as_deref(), Some("https://ai.psu.blue/v1"));

        apply_connect_config(&mut cfg, &spec, ConnectRole::All, None);
        assert_eq!(cfg.routing.scan, "ai_psu_blue");
        assert_eq!(cfg.budget.default_context_tokens, 16_384);
        assert_eq!(cfg.budget.max_output_tokens, 8192);
        assert!(cfg.providers["ai_psu_blue"].api_key.is_none());

        let env = apply_disconnect_config(&mut cfg, "ai_psu_blue").unwrap();
        assert_eq!(env.as_deref(), Some("PSU_API_KEY"));
        assert_eq!(cfg.routing.scan, "local_main");
        assert!(cfg.providers.get("ai_psu_blue").is_none());
        assert!(apply_disconnect_config(&mut cfg, "local_main").is_err());
    }
}
