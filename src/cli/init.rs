use anyhow::Result;
use owo_colors::OwoColorize;

use crate::config::machine::{ConcurrencySetting, MachineConfig};
use crate::config::{
    default_machine_config_path, default_server_token_path, generate_random_hex_token,
    read_secret_token_file, save_machine_config, write_secret_token_file,
};
use crate::hardware::ollama_parallel_advisory;
use crate::hardware::scanner::scan_hardware_default;

pub fn execute(force: bool, rotate_token: bool, quiet: bool) -> Result<()> {
    let profile = scan_hardware_default();
    let config_path = default_machine_config_path()?;
    let token_path = default_server_token_path()?;

    let mut cfg = MachineConfig::default();
    cfg.hardware.max_concurrency = ConcurrencySetting::Auto("auto".to_string());

    let wrote_config = if !config_path.exists() || force {
        save_machine_config(&config_path, &cfg, force)?;
        true
    } else {
        false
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
        if let Some(msg) = ollama_parallel_advisory(profile.recommended_concurrency, &cfg) {
            println!("  {} {}", "Advisory  :".yellow().bold(), msg);
        }
        let cfg_status = if wrote_config { "created" } else { "kept existing (use --force to reset)" };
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
