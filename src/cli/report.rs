use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::cli::ReportFormat;
use crate::config::{
    default_machine_config_path, load_machine_config, load_project_config, merge_configs,
};
use crate::hardware::scanner::scan_hardware_default;
use crate::identity::{compute_project_id, resolve_actor};
use crate::reporters::fs_guard::resolve_report_path;

pub struct ReportOptions {
    pub target: String,
    pub all: bool,
    pub format: Option<ReportFormat>,
    pub actor: Option<String>,
    pub root: Option<PathBuf>,
}

pub fn execute(opts: ReportOptions) -> Result<()> {
    let project_root = match opts.root {
        Some(path) => path,
        None => std::env::current_dir().context("Unable to determine current directory")?,
    };

    let machine_cfg = load_machine_config(&default_machine_config_path()?)?;
    let project_cfg = load_project_config(&project_root)?;
    let hw = scan_hardware_default();
    let effective = merge_configs(machine_cfg, project_cfg, &hw)?;

    if opts.all {
        println!("Isolated reports root: {}", effective.reports_dir.display());
        if let Ok(entries) = fs::read_dir(&effective.reports_dir) {
            for entry in entries.flatten() {
                println!("  - {}", entry.file_name().to_string_lossy());
            }
        }
        return Ok(());
    }

    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(opts.actor.as_deref(), &project_root, &effective.project);
    let ext = match opts.format.unwrap_or(ReportFormat::Md) {
        ReportFormat::Md => "md",
        ReportFormat::Json => "json",
        ReportFormat::Html => "html",
    };

    let path = resolve_report_path(&effective.reports_dir, &project_id, &actor.name, &opts.target, ext)?;
    let content = fs::read_to_string(&path)
        .with_context(|| format!("No report found at {}", path.display()))?;
    print!("{content}");
    Ok(())
}
