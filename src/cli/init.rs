use anyhow::Result;
use owo_colors::OwoColorize;

use crate::config::machine::{ConcurrencySetting, MachineConfig, ProviderType};
use crate::config::{
    default_machine_config_path, default_server_token_path, generate_random_hex_token,
    load_machine_config, read_secret_token_file, save_machine_config, write_secret_token_file,
};
use crate::hardware::scanner::scan_hardware_default;
use crate::hardware::{
    compute_recommended_local_timeout_sec, compute_recommended_max_chunks_per_job,
    compute_recommended_ram_headroom_percent, ollama_parallel_advisory,
};

pub async fn execute(
    force: bool,
    rotate_token: bool,
    rescan_hardware: bool,
    quiet: bool,
) -> Result<()> {
    let profile = scan_hardware_default();
    let auto_ram_headroom = compute_recommended_ram_headroom_percent(profile.total_ram_mb);
    let auto_timeout = compute_recommended_local_timeout_sec(profile.vram_total_mb);
    let auto_max_chunks = compute_recommended_max_chunks_per_job(profile.vram_total_mb);
    let installed_models = probe_ollama_tags("http://127.0.0.1:11434").await;
    let recommended_model = pick_recommended_ollama_model(&installed_models, profile.vram_total_mb);
    let config_path = default_machine_config_path()?;
    let token_path = default_server_token_path()?;

    let mut cfg = MachineConfig::default();
    cfg.hardware.max_concurrency = ConcurrencySetting::Auto("auto".to_string());
    cfg.hardware.ram_headroom_percent = auto_ram_headroom;
    cfg.queue.max_chunks_per_job = auto_max_chunks;
    if let Some(p) = cfg.providers.get_mut("local_main") {
        if p.provider_type == ProviderType::OpenaiCompatible {
            p.timeout_sec = Some(auto_timeout);
            if let Some(ref mdl) = recommended_model {
                p.model = mdl.clone();
            }
        }
    }

    let (active_cfg, cfg_status) = if !config_path.exists() {
        save_machine_config(&config_path, &cfg, false)?;
        (cfg, "created")
    } else if force {
        save_machine_config(&config_path, &cfg, true)?;
        (cfg, "reset (--force)")
    } else if rescan_hardware {
        let mut existing = load_machine_config(&config_path)?;
        existing.hardware.max_concurrency = ConcurrencySetting::Auto("auto".to_string());
        existing.hardware.ram_headroom_percent = auto_ram_headroom;
        existing.queue.max_chunks_per_job = auto_max_chunks;
        if let Some(p) = existing.providers.get_mut("local_main") {
            if p.provider_type == ProviderType::OpenaiCompatible {
                p.timeout_sec = Some(auto_timeout);
            }
        }
        save_machine_config(&config_path, &existing, true)?;
        (existing, "updated hardware tuning (--rescan-hardware)")
    } else {
        (cfg, "kept existing (use --rescan-hardware or --force)")
    };

    let (generated_passphrase, token_existed) = if rotate_token || !token_path.exists() {
        let fresh = generate_random_hex_token()?;
        write_secret_token_file(&token_path, &fresh)?;
        (Some(fresh), false)
    } else {
        let _ = read_secret_token_file(&token_path);
        (None, true)
    };

    if !quiet {
        println!("{}", "CRUX Hardware Scan & Auto Setup".bold().cyan());
        println!("  CPU Cores : {}", profile.cpu_cores);
        println!(
            "  RAM       : {} MB total ({} MB available)",
            profile.total_ram_mb, profile.available_ram_mb
        );
        match (&profile.gpu_name, profile.vram_total_mb, profile.vram_free_mb) {
            (Some(name), Some(total), Some(free)) => {
                println!("  GPU       : {} ({} MB total / {} MB free)", name, total, free);
            }
            _ => {
                println!("  GPU       : Not detected (CPU / Unified Memory mode)");
            }
        }
        println!(
            "  Queue Cap : {} (auto-recommended concurrency)",
            profile.recommended_concurrency.to_string().bold().green()
        );
        println!("  RAM Guard : {}% headroom", auto_ram_headroom);
        println!("  Timeout   : {}s per local chunk (editable in config.toml)", auto_timeout);
        println!("  Batch Cap : {} chunks/job (editable in config.toml)", auto_max_chunks);
        if let Some(ref mdl) = recommended_model {
            println!("  Model     : {} (auto-matched from local Ollama)", mdl.green());
        } else if !installed_models.is_empty() {
            println!("  Ollama    : {} model(s) detected", installed_models.len());
        }
        if profile.vram_total_mb.is_some_and(|v| v <= 6_144) {
            println!(
                "  {} For 4-6GB VRAM, consider `ollama pull qwen3:4b` (fits GPU 100%) and `OLLAMA_CONTEXT_LENGTH=8192`.",
                "Tip       :".cyan().bold()
            );
        }
        if let Some(msg) = ollama_parallel_advisory(profile.recommended_concurrency, &active_cfg) {
            println!("  {} {}", "Advisory  :".yellow().bold(), msg);
        }
        println!("  Config    : {} ({cfg_status})", config_path.display());

        if let Some(ref fresh) = generated_passphrase {
            println!(
                "  Host Key  : {} (auto-generated, owner-only)",
                token_path.display()
            );
            println!("  Passphrase: {}", fresh.bold().yellow());
            println!("              (Share this ONLY with trusted Client PCs for `crux login`.)");
        } else if token_existed {
            println!(
                "  Host Key  : {} (kept existing — pass `--rotate-token` to regenerate)",
                token_path.display()
            );
        }

        println!();
        println!("{}", "Quick Start:".bold().cyan());
        println!("  Standalone (1 PC) : crux scan --diff");
        println!("  Host Server       : crux serve --host 0.0.0.0 --ephemeral");
        println!("  Client PC         : crux login http://<HOST_IP>:4815");
        println!("  Need help?        : crux doctor  |  crux help");
    }

    Ok(())
}

async fn probe_ollama_tags(base_url: &str) -> Vec<String> {
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(1500))
        .build()
    else {
        return Vec::new();
    };
    let Ok(resp) = client
        .get(format!("{}/api/tags", base_url.trim_end_matches('/')))
        .send()
        .await
    else {
        return Vec::new();
    };
    let Ok(body) = resp.json::<serde_json::Value>().await else {
        return Vec::new();
    };
    body.get("models")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Picks the best installed Ollama model that fits cleanly within detected VRAM.
pub fn pick_recommended_ollama_model(
    installed_models: &[String],
    vram_total_mb: Option<u64>,
) -> Option<String> {
    if installed_models.is_empty() {
        return None;
    }
    let preferences: &[&str] = match vram_total_mb {
        Some(v) if v <= 6_144 => &[
            "qwen3:4b",
            "qwen2.5-coder:3b",
            "gemma4:e2b",
            "llama3.2:3b",
            "qwen2.5-coder:7b",
        ],
        Some(v) if v >= 12_288 => &[
            "qwen2.5-coder:14b",
            "qwen3:14b",
            "qwen2.5-coder:7b",
            "qwen3:8b",
            "qwen3:4b",
        ],
        _ => &[
            "qwen2.5-coder:7b",
            "qwen3:8b",
            "qwen3:4b",
            "qwen2.5-coder:3b",
        ],
    };
    for pref in preferences {
        if let Some(found) = installed_models
            .iter()
            .find(|m| m.to_ascii_lowercase().starts_with(pref))
        {
            return Some(found.clone());
        }
    }
    installed_models.first().cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_vram_appropriate_ollama_model() {
        let models = vec![
            "qwen2.5-coder:7b".to_string(),
            "qwen3:4b".to_string(),
            "qwen2.5-coder:14b".to_string(),
        ];
        assert_eq!(
            pick_recommended_ollama_model(&models, Some(4_096)).as_deref(),
            Some("qwen3:4b")
        );
        assert_eq!(
            pick_recommended_ollama_model(&models, Some(8_192)).as_deref(),
            Some("qwen2.5-coder:7b")
        );
        assert_eq!(
            pick_recommended_ollama_model(&models, Some(16_384)).as_deref(),
            Some("qwen2.5-coder:14b")
        );
        assert!(pick_recommended_ollama_model(&[], Some(4_096)).is_none());
    }
}
