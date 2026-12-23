use std::path::PathBuf;

use anyhow::Result;
use chrono::Utc;
use owo_colors::OwoColorize;

use crate::cli::ReportFormat;
use super::ScanOptions;

pub(super) fn spawn_detached_self(
    opts: &ScanOptions,
    project_root: &std::path::Path,
    effective: &crate::config::EffectiveConfig,
) -> Result<()> {
    use std::process::{Command, Stdio};

    let exe = std::env::current_exe()?;
    let log_dir = effective
        .db_path
        .parent()
        .map(|p| p.join("logs"))
        .unwrap_or_else(|| PathBuf::from(".crux/logs"));
    std::fs::create_dir_all(&log_dir)?;
    crate::fs_perm::enforce_owner_only_dir(&log_dir);
    let log_path = log_dir.join(format!("scan-{}.log", Utc::now().format("%Y%m%d-%H%M%S")));
    let log_file = std::fs::File::create(&log_path)?;
    crate::fs_perm::enforce_owner_only_file(&log_path);
    let log_err = log_file.try_clone()?;

    let mut cmd = Command::new(exe);
    cmd.arg("--root").arg(project_root);
    if let Some(ref actor) = opts.actor {
        cmd.arg("--actor").arg(actor);
    }
    if opts.quiet {
        cmd.arg("--quiet");
    }
    cmd.arg("scan");
    if let Some(ref target) = opts.target {
        cmd.arg(target);
    }
    if opts.diff {
        cmd.arg("--diff");
    }
    if let Some(ref base) = opts.diff_base {
        cmd.arg("--base").arg(base);
    }
    cmd.arg("--focus").arg(opts.focus.as_str());
    cmd.arg("--route").arg(opts.route.as_str());
    cmd.arg("--format").arg(match opts.format {
        ReportFormat::Md => "md",
        ReportFormat::Json => "json",
    });
    if opts.ephemeral {
        cmd.arg("--ephemeral");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS
        cmd.creation_flags(0x0000_0200 | 0x0000_0008);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let child = cmd.spawn()?;
    if opts.quiet {
        println!("{}\t{}", child.id(), log_path.display());
    } else {
        println!(
            "{} (PID {}, log: {})",
            "[crux] Detached scan started".bold().cyan(),
            child.id().to_string().bold().green(),
            log_path.display()
        );
        println!("  View queue   : crux ps -a");
        println!("  Follow logs  : crux logs -f");
        println!("  Fetch report : crux report latest");
    }
    Ok(())
}
