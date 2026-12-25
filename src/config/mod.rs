pub mod machine;
pub mod project;
pub mod secrets;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use directories::BaseDirs;

use crate::fs_perm::{enforce_owner_only_dir, enforce_owner_only_file};
use crate::hardware::{DynamicResourceGuard, HardwareProfile};
use machine::{ConcurrencySetting, MachineConfig};
use project::ProjectConfig;

pub const PROJECT_CONFIG_FILENAME: &str = ".crux.toml";

#[derive(Debug, Clone)]
pub struct EffectiveConfig {
    pub machine: MachineConfig,
    pub project: ProjectConfig,
    pub db_path: PathBuf,
    pub reports_dir: PathBuf,
    pub resolved_concurrency: usize,
}

impl EffectiveConfig {
    pub fn build_resource_guard(&self) -> DynamicResourceGuard {
        DynamicResourceGuard::new(
            self.resolved_concurrency,
            self.machine.hardware.vram_headroom_mb,
            self.machine.hardware.ram_headroom_percent,
        )
    }
}

pub fn crux_home_dir() -> Result<PathBuf> {
    if let Ok(override_dir) = std::env::var("CRUX_HOME") {
        if !override_dir.trim().is_empty() {
            return Ok(PathBuf::from(override_dir));
        }
    }
    let base = BaseDirs::new().context("Unable to determine user home directory")?;
    Ok(base.home_dir().join(".crux"))
}

pub fn default_machine_config_path() -> Result<PathBuf> {
    Ok(crux_home_dir()?.join("config.toml"))
}

pub fn default_server_token_path() -> Result<PathBuf> {
    Ok(crux_home_dir()?.join("server.token"))
}

pub fn default_session_token_path() -> Result<PathBuf> {
    Ok(crux_home_dir()?.join("session.token"))
}

pub fn generate_random_hex_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| anyhow::anyhow!("OS CSPRNG error while generating token: {e}"))?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

pub fn write_secret_token_file(path: &Path, token: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory {}", parent.display()))?;
        enforce_owner_only_dir(parent);
    }
    fs::write(path, token.trim())
        .with_context(|| format!("Failed to write token file {}", path.display()))?;
    enforce_owner_only_file(path);
    Ok(())
}

pub fn read_secret_token_file(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn expand_tilde(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(base) = BaseDirs::new() {
            return base.home_dir().join(rest);
        }
    }
    path.to_path_buf()
}

pub fn load_machine_config(path: &Path) -> Result<MachineConfig> {
    if !path.exists() {
        return Ok(MachineConfig::default());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read machine config at {}", path.display()))?;
    let cfg: MachineConfig = toml::from_str(&raw)
        .with_context(|| format!("Failed to parse machine config at {}", path.display()))?;
    cfg.validate()?;
    Ok(cfg)
}

pub fn load_project_config(project_root: &Path) -> Result<ProjectConfig> {
    let path = project_root.join(PROJECT_CONFIG_FILENAME);
    if !path.exists() {
        return Ok(ProjectConfig::default());
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read project config at {}", path.display()))?;
    let cfg: ProjectConfig = toml::from_str(&raw)
        .with_context(|| format!("Failed to parse project config at {}", path.display()))?;
    Ok(cfg)
}

pub fn merge_configs(
    machine: MachineConfig,
    project: ProjectConfig,
    hardware: &HardwareProfile,
) -> Result<EffectiveConfig> {
    machine.validate()?;

    let db_path = expand_tilde(&machine.queue.db_path);
    let reports_dir = project
        .project
        .reports_dir
        .as_deref()
        .unwrap_or(&machine.queue.reports_dir);
    let reports_dir = expand_tilde(reports_dir);

    let resolved_concurrency = match &machine.hardware.max_concurrency {
        ConcurrencySetting::Fixed(n) => (*n).max(1),
        ConcurrencySetting::Auto(_) => hardware.recommended_concurrency.max(1),
    };

    Ok(EffectiveConfig {
        machine,
        project,
        db_path,
        reports_dir,
        resolved_concurrency,
    })
}

/// Shared loader (Reuse >= 2: `cli/doctor`, `cli/queue`, `cli/report`, `cli/scan`).
pub fn load_effective_for_root(root: Option<PathBuf>) -> Result<(PathBuf, EffectiveConfig)> {
    let project_root = match root {
        Some(path) => path,
        None => std::env::current_dir().context("Unable to determine current directory")?,
    };
    let machine_cfg = load_machine_config(&default_machine_config_path()?)?;
    let project_cfg = load_project_config(&project_root)?;
    let hw = crate::hardware::scanner::scan_hardware(
        machine_cfg.hardware.vram_headroom_mb,
        machine_cfg.hardware.ram_headroom_percent,
    );
    let effective = merge_configs(machine_cfg, project_cfg, &hw)?;
    Ok((project_root, effective))
}

pub fn save_machine_config(path: &Path, cfg: &MachineConfig, force: bool) -> Result<()> {
    cfg.validate()?;

    if path.exists() && !force {
        bail!(
            "Config already exists at {}. Pass `--force` to overwrite.",
            path.display()
        );
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory {}", parent.display()))?;
        enforce_owner_only_dir(parent);
    }

    let serialized = toml::to_string_pretty(cfg).context("Failed to serialize MachineConfig")?;
    let header = "# CRUX Machine Config — LOCAL ONLY (never commit to Git)\n# Keep API keys in environment variables via `api_key_env`.\n# Optional: set `server_url` via `crux login http://<HOST_IP>:4815` or uncomment below.\n# server_url = \"http://127.0.0.1:4815\"\n\n";
    fs::write(path, format!("{header}{serialized}"))
        .with_context(|| format!("Failed to write config to {}", path.display()))?;
    enforce_owner_only_file(path);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardware::ResourceGuard;
    use tempfile::tempdir;

    fn sample_laptop_hw() -> HardwareProfile {
        HardwareProfile {
            cpu_cores: 16,
            total_ram_mb: 32_768,
            available_ram_mb: 20_000,
            gpu_name: Some("RTX 3050 Ti".to_string()),
            vram_total_mb: Some(4096),
            vram_free_mb: Some(3600),
            recommended_concurrency: 1,
        }
    }

    #[test]
    fn rejects_raw_api_key_in_machine_config() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            r#"
[providers.cloud]
type = "anthropic"
model = "claude-sonnet"
api_key = "sk-ant-secret"
"#,
        )
        .unwrap();

        let err = load_machine_config(&path).expect_err("must reject raw api_key");
        assert!(err.to_string().contains("raw `api_key` is forbidden"));
    }

    #[test]
    fn rejects_raw_token_placed_inside_api_key_env() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            r#"
[providers.cloud]
type = "openai-compatible"
model = "gpt-4o-mini"
api_key_env = "sk-live-123456"
"#,
        )
        .unwrap();

        let err = load_machine_config(&path).expect_err("must reject token in api_key_env");
        assert!(err.to_string().contains("UPPER_SNAKE_CASE"));
    }

    #[test]
    fn validates_think_setting_and_rejects_medium() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            r#"
[providers.local_main]
type = "openai-compatible"
model = "auto"
think = "low"
"#,
        )
        .unwrap();
        let cfg = load_machine_config(&path).expect("should allow think = low and model = auto");
        assert_eq!(
            cfg.providers["local_main"].think,
            Some(crate::config::machine::ThinkSetting::Level("low".to_string()))
        );

        fs::write(
            &path,
            r#"
[providers.local_main]
type = "openai-compatible"
model = "qwen4:35b-a3b"
think = false
"#,
        )
        .unwrap();
        let cfg_bool = load_machine_config(&path).expect("should allow think = false");
        assert_eq!(
            cfg_bool.providers["local_main"].think,
            Some(crate::config::machine::ThinkSetting::Enabled(false))
        );

        fs::write(
            &path,
            r#"
[providers.local_main]
type = "openai-compatible"
model = "qwen4:35b-a3b"
think = "medium"
"#,
        )
        .unwrap();
        let err = load_machine_config(&path).expect_err("must reject unsupported think = medium");
        assert!(err.to_string().contains("Invalid `think` setting"));
    }

    #[test]
    fn merges_machine_and_project_configs_and_saves_cleanly() {
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.toml");
        let project_root = dir.path().join("repo");
        fs::create_dir_all(&project_root).unwrap();

        let mut machine_cfg = MachineConfig::default();
        machine_cfg.hardware.ram_headroom_percent = 0;
        save_machine_config(&machine_path, &machine_cfg, false).unwrap();

        // Refuses overwrite without --force
        assert!(save_machine_config(&machine_path, &machine_cfg, false).is_err());

        fs::write(
            project_root.join(PROJECT_CONFIG_FILENAME),
            r#"
[project]
name = "demo-app"
reports_dir = "/tmp/custom-crux-reports"
"#,
        )
        .unwrap();

        let loaded_machine = load_machine_config(&machine_path).unwrap();
        let loaded_project = load_project_config(&project_root).unwrap();
        let effective = merge_configs(loaded_machine, loaded_project, &sample_laptop_hw()).unwrap();

        assert_eq!(effective.project.project.name.as_deref(), Some("demo-app"));
        assert_eq!(effective.reports_dir, PathBuf::from("/tmp/custom-crux-reports"));
        assert_eq!(effective.resolved_concurrency, 1);
        assert!(effective.build_resource_guard().can_accept(0));
        assert!(!effective.build_resource_guard().can_accept(1));
    }
}
