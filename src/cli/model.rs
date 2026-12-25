use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::Subcommand;
use owo_colors::OwoColorize;

use crate::cli::model_connect::{ConnectArgs, ConnectProviderType, ConnectRole};
use crate::cli::remote;
use crate::config::machine::{MachineConfig, ProviderType};
use crate::config::{
    default_machine_config_path, load_effective_for_root, load_machine_config, save_machine_config,
};
use crate::hardware::scanner::scan_hardware_default;
use crate::providers::ollama::{model_matches_installed, probe_ollama_model_infos, DEFAULT_OLLAMA_NUM_CTX};
use crate::providers::ollama_fit::{
    assess_model_hardware_fit, format_fit_summary, pick_best_model_for_hardware,
};
use crate::providers::routing::RoutingRole;

#[derive(Debug, Subcommand)]
pub enum ModelAction {
    /// Show configured providers, routing, installed Ollama models, and Remote Host active model
    List,

    /// Update the configured model name in ~/.crux/config.toml (verifies against local Ollama)
    Set {
        /// Model name (e.g. qwen3:4b, qwen2.5-coder:7b)
        model: String,

        /// Provider key under [providers.*] to update
        #[arg(long, default_value = "local_main")]
        provider: String,

        /// Optional routing role to also point at this provider
        #[arg(long, value_enum)]
        role: Option<RoutingRole>,
    },

    /// Securely connect a Cloud or custom OpenAI-compatible AI provider (hidden key prompt)
    Connect {
        /// Preset: gemini, claude, openrouter, openai, deepseek, or custom
        preset: String,

        /// Custom provider key under [providers.*] (auto-sanitized, e.g. ai.psu.blue -> ai_psu_blue)
        #[arg(long)]
        name: Option<String>,

        /// API base URL (required for `custom`, e.g. https://ai.psu.blue/v1)
        #[arg(long)]
        base_url: Option<String>,

        /// Model ID (required for `custom`, e.g. qwen/qwen4-35b-a3b)
        #[arg(long)]
        model: Option<String>,

        /// Secret env-var / vault name (e.g. PSU_API_KEY)
        #[arg(long)]
        env_var: Option<String>,

        /// Protocol type override for `custom` providers
        #[arg(long, value_enum)]
        provider_type: Option<ConnectProviderType>,

        /// Routing role(s) to point at this provider
        #[arg(long, value_enum, default_value_t = ConnectRole::All)]
        role: ConnectRole,

        /// Optional default_context_tokens override (auto-bumps <=8192 to 16384 for Cloud scan)
        #[arg(long)]
        context: Option<usize>,

        /// Read API key from stdin instead of interactive hidden prompt (CI/scripts)
        #[arg(long)]
        api_key_stdin: bool,

        /// Connect without an API key (e.g. local LAN vLLM / Ollama)
        #[arg(long)]
        no_key: bool,
    },

    /// Remove a connected provider, reset routing to local_main, and delete its stored secret
    Disconnect {
        /// Provider key under [providers.*] (cannot remove `local_main`)
        provider: String,

        /// Keep the stored ~/.crux/secrets/<ENV>.key file on disk
        #[arg(long)]
        keep_secret: bool,
    },
}

pub async fn execute(
    action: Option<ModelAction>,
    quiet: bool,
    root: Option<PathBuf>,
) -> Result<()> {
    match action.unwrap_or(ModelAction::List) {
        ModelAction::List => execute_list(quiet, root).await,
        ModelAction::Set {
            model,
            provider,
            role,
        } => execute_set(&model, &provider, role, quiet).await,
        ModelAction::Connect {
            preset,
            name,
            base_url,
            model,
            env_var,
            provider_type,
            role,
            context,
            api_key_stdin,
            no_key,
        } => {
            crate::cli::model_connect::execute_connect(ConnectArgs {
                preset,
                name,
                base_url,
                model,
                env_var,
                provider_type,
                role,
                context,
                api_key_stdin,
                no_key,
                quiet,
            })
            .await
        }
        ModelAction::Disconnect {
            provider,
            keep_secret,
        } => crate::cli::model_connect::execute_disconnect(&provider, keep_secret, quiet).await,
    }
}

async fn execute_list(quiet: bool, root: Option<PathBuf>) -> Result<()> {
    let (_project_root, effective) = load_effective_for_root(root)?;
    let machine = &effective.machine;
    let hw = scan_hardware_default();

    let remote_url = machine
        .server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let remote_health = if let Some(url) = remote_url {
        remote::fetch_server_health(url).await
    } else {
        None
    };

    if quiet {
        if let Some(ref h) = remote_health {
            println!(
                "REMOTE\t{}\t{}\t{}",
                h.version.as_deref().unwrap_or("unknown"),
                h.active_model.as_deref().unwrap_or("unknown"),
                h.max_chunks_per_job
            );
        }
        println!(
            "ROUTING\tsummarize={}\tscan={}\tdeep_audit={}",
            machine.routing.summarize, machine.routing.scan, machine.routing.deep_audit
        );
        for (name, p) in &machine.providers {
            println!("PROVIDER\t{name}\t{:?}\t{}\tunload={}", p.provider_type, p.model, p.unload_after_scan);
        }
        return Ok(());
    }

    println!("{}", "CRUX Model Configuration".bold().cyan());
    if let Some(url) = remote_url {
        match remote_health {
            Some(ref h) => {
                println!(
                    "  Remote Host : {} (v{}, active_model={}, max_chunks={})",
                    url.green(),
                    h.version.as_deref().unwrap_or("?"),
                    h.active_model.as_deref().unwrap_or("unknown").bold(),
                    h.max_chunks_per_job
                );
            }
            None => {
                println!("  Remote Host : {} ({})", url, "OFFLINE".red());
            }
        }
    }

    println!(
        "  Routing     : summarize={} | scan={} | deep_audit={}",
        machine.routing.summarize,
        machine.routing.scan.bold(),
        machine.routing.deep_audit
    );
    println!("  Providers   :");
    let mut local_probe_url: Option<String> = None;
    let active_scan_model = machine
        .providers
        .get(&machine.routing.scan)
        .map(|p| p.model.as_str());

    for (name, p) in &machine.providers {
        let unload_tag = if p.unload_after_scan {
            " [unload_after_scan]"
        } else {
            ""
        };
        println!("    - {name:<14} {:?} | model={}{unload_tag}", p.provider_type, p.model.bold());
        if local_probe_url.is_none()
            && name == &machine.routing.scan
            && p.provider_type == ProviderType::OpenaiCompatible
        {
            local_probe_url = Some(
                p.base_url
                    .clone()
                    .unwrap_or_else(|| "http://127.0.0.1:11434/v1".to_string()),
            );
        }
    }
    if local_probe_url.is_none() {
        local_probe_url = machine
            .providers
            .values()
            .find(|p| p.provider_type == ProviderType::OpenaiCompatible)
            .map(|p| {
                p.base_url
                    .clone()
                    .unwrap_or_else(|| "http://127.0.0.1:11434/v1".to_string())
            });
    }

    if let Some(base_url) = local_probe_url {
        let installed_infos = probe_ollama_model_infos(&base_url).await;
        if !installed_infos.is_empty() {
            let active_num_ctx = machine
                .providers
                .get(&machine.routing.scan)
                .and_then(|p| p.num_ctx)
                .unwrap_or(DEFAULT_OLLAMA_NUM_CTX);
            let recommended = pick_best_model_for_hardware(
                &installed_infos,
                hw.vram_total_mb,
                hw.total_ram_mb,
                active_num_ctx,
            );
            println!("  Local Ollama ({base_url}):");
            for info in &installed_infos {
                let mut tags = Vec::new();
                if active_scan_model
                    .is_some_and(|a| model_matches_installed(a, std::slice::from_ref(&info.name)))
                {
                    tags.push("active");
                }
                if recommended.as_deref() == Some(info.name.as_str()) {
                    tags.push("recommended for RAM/VRAM");
                }
                let fit = assess_model_hardware_fit(
                    info.size_bytes,
                    hw.vram_total_mb,
                    hw.total_ram_mb,
                    active_num_ctx,
                );
                let fit_note = format_fit_summary(info, &fit);
                let suffix = if tags.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", tags.join(", "))
                };
                println!("    - {} [{fit_note}]{}", info.name, suffix.green());
            }
        } else if remote_url.is_none() {
            println!("  Local Ollama : unreachable or no models installed at {base_url}");
        }
    }

    println!();
    println!("  Switch model : crux model set <MODEL> [--provider local_main] [--role scan]");
    Ok(())
}

async fn execute_set(
    model: &str,
    provider: &str,
    role: Option<RoutingRole>,
    quiet: bool,
) -> Result<()> {
    let config_path = default_machine_config_path()?;
    if !config_path.exists() {
        bail!(
            "Machine config not found at {}. Run `crux init` first.",
            config_path.display()
        );
    }
    let mut cfg = load_machine_config(&config_path)?;
    let (is_openai_compat, base_url) = apply_model_update(&mut cfg, model, provider, role)?;
    save_machine_config(&config_path, &cfg, true)?;

    let trimmed_model = model.trim();
    if !quiet {
        println!(
            "{} [providers.{provider}].model = {}",
            "CRUX Model Updated:".bold().green(),
            trimmed_model.bold()
        );
        if let Some(r) = role {
            println!("  Routing     : {} -> {provider}", r.as_str());
        }
        println!("  Config      : {}", config_path.display());
    } else {
        println!("{provider}\t{trimmed_model}");
    }

    if is_openai_compat {
        if trimmed_model.eq_ignore_ascii_case("auto") {
            if !quiet {
                println!(
                    "  {} CRUX will auto-select the best installed Ollama model fitting safe RAM/VRAM budget at scan time.",
                    "Auto Mode   :".cyan().bold()
                );
            }
        } else {
            let probe_url = base_url.unwrap_or_else(|| "http://127.0.0.1:11434/v1".to_string());
            let installed = probe_ollama_model_infos(&probe_url).await;
            if !quiet {
                if installed.is_empty() {
                    println!(
                        "  Note        : local LLM server is currently offline; skipped live model verification."
                    );
                } else if let Some(found) = installed
                    .iter()
                    .find(|i| model_matches_installed(trimmed_model, std::slice::from_ref(&i.name)))
                {
                    println!(
                        "  {} '{}' is installed on {probe_url}.",
                        "Verified    :".green().bold(),
                        found.name
                    );
                } else {
                    println!(
                        "  {} model '{}' was not found on {probe_url}. Run `ollama pull {}` before scanning.",
                        "Warning     :".yellow().bold(),
                        trimmed_model,
                        trimmed_model
                    );
                }
            }
        }
    }

    if !quiet {
        println!("  Reminder    : If `crux serve` is running, restart it to apply the new model.");
    }
    Ok(())
}

/// Pure helper extracted for unit testing. Returns `(is_openai_compat, base_url)`.
pub fn apply_model_update(
    cfg: &mut MachineConfig,
    model: &str,
    provider: &str,
    role: Option<RoutingRole>,
) -> Result<(bool, Option<String>)> {
    let trimmed_model = model.trim();
    if trimmed_model.is_empty() {
        bail!("Model name cannot be empty.");
    }
    let Some(entry) = cfg.providers.get_mut(provider) else {
        let avail: Vec<&str> = cfg.providers.keys().map(String::as_str).collect();
        bail!(
            "Provider '{}' not found in config. Available providers: {}",
            provider,
            avail.join(", ")
        );
    };
    entry.model = trimmed_model.to_string();
    let is_compat = entry.provider_type == ProviderType::OpenaiCompatible;
    let base_url = entry.base_url.clone();

    if let Some(r) = role {
        match r {
            RoutingRole::Summarize => cfg.routing.summarize = provider.to_string(),
            RoutingRole::Scan => cfg.routing.scan = provider.to_string(),
            RoutingRole::DeepAudit => cfg.routing.deep_audit = provider.to_string(),
        }
    }

    Ok((is_compat, base_url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::machine::ProviderConfig;
    use tempfile::tempdir;

    #[test]
    fn updates_model_and_optional_routing_preserving_other_fields() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = MachineConfig::default();
        cfg.queue.max_chunks_per_job = 15;
        cfg.providers.insert(
            "alt_local".to_string(),
            ProviderConfig {
                provider_type: ProviderType::OpenaiCompatible,
                base_url: Some("http://127.0.0.1:11434/v1".to_string()),
                model: "old:3b".to_string(),
                api_key_env: None,
                timeout_sec: Some(300),
                unload_after_scan: true,
                num_ctx: None,
                think: None,
                structured_output: None,
                api_key: None,
            },
        );
        save_machine_config(&cfg_path, &cfg, true).unwrap();

        let mut loaded = load_machine_config(&cfg_path).unwrap();
        let (is_compat, base) =
            apply_model_update(&mut loaded, "qwen3:4b", "alt_local", Some(RoutingRole::Scan))
                .unwrap();
        assert!(is_compat);
        assert_eq!(base.as_deref(), Some("http://127.0.0.1:11434/v1"));
        save_machine_config(&cfg_path, &loaded, true).unwrap();

        let reloaded = load_machine_config(&cfg_path).unwrap();
        assert_eq!(reloaded.providers["alt_local"].model, "qwen3:4b");
        assert!(reloaded.providers["alt_local"].unload_after_scan);
        assert_eq!(reloaded.providers["local_main"].model, "qwen2.5-coder:7b");
        assert_eq!(reloaded.routing.scan, "alt_local");
        assert_eq!(reloaded.queue.max_chunks_per_job, 15);

        assert!(apply_model_update(&mut loaded, "x", "missing_provider", None).is_err());
        assert!(apply_model_update(&mut loaded, "   ", "local_main", None).is_err());
    }
}
