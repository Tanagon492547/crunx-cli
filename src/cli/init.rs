use anyhow::Result;
use owo_colors::OwoColorize;

use crate::config::machine::{ConcurrencySetting, MachineConfig};
use crate::config::{default_machine_config_path, save_machine_config};
use crate::hardware::ollama_parallel_advisory;
use crate::hardware::scanner::scan_hardware_default;

pub fn execute(force: bool, quiet: bool) -> Result<()> {
    let profile = scan_hardware_default();
    let config_path = default_machine_config_path()?;

    let mut cfg = MachineConfig::default();
    cfg.hardware.max_concurrency = ConcurrencySetting::Auto("auto".to_string());

    save_machine_config(&config_path, &cfg, force)?;

    if !quiet {
        println!("{}", "CRUX Hardware Scan & Init".bold().cyan());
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
        println!("  Config    : {}", config_path.display());
    }

    Ok(())
}
