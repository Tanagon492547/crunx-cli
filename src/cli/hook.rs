use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use owo_colors::OwoColorize;

use crate::config::load_effective_for_root;

const CRUX_HOOK_BEGIN: &str = "# >>> CRUX PRE-PUSH HOOK (managed by crux hook) >>>";
const CRUX_HOOK_END: &str = "# <<< CRUX PRE-PUSH HOOK <<<";

#[derive(Debug, Subcommand)]
pub enum HookAction {
    /// Install a non-destructive Git pre-push hook running `crux scan --diff --focus security --fail-on p0`
    Install {
        /// Replace an existing CRUX block or append to an existing custom pre-push hook
        #[arg(long)]
        force: bool,
    },
    /// Remove only the CRUX-managed block from .git/hooks/pre-push
    Uninstall,
    /// Show whether the CRUX pre-push hook is installed
    Status,
}

pub async fn execute(action: HookAction, quiet: bool, root: Option<PathBuf>) -> Result<()> {
    let (project_root, _) = load_effective_for_root(root)?;
    let hook_path = resolve_pre_push_hook_path(&project_root)?;

    match action {
        HookAction::Install { force } => {
            let outcome = install_hook_at(&hook_path, force)?;
            if quiet {
                println!("{outcome}");
            } else {
                println!(
                    "{} {} ({})\n  Opt-out once with: CRUX_SKIP_HOOK=1 git push",
                    "CRUX Git Hook:".bold().green(),
                    outcome,
                    hook_path.display()
                );
            }
        }
        HookAction::Uninstall => {
            let outcome = uninstall_hook_at(&hook_path)?;
            if quiet {
                println!("{outcome}");
            } else {
                println!("{} {} ({})", "CRUX Git Hook:".bold().green(), outcome, hook_path.display());
            }
        }
        HookAction::Status => {
            let installed = is_hook_installed(&hook_path);
            if quiet {
                println!("{}", if installed { "installed" } else { "not_installed" });
            } else if installed {
                println!(
                    "{} installed at {}",
                    "CRUX Git Hook:".bold().green(),
                    hook_path.display()
                );
            } else {
                println!(
                    "{} not installed (run `crux hook install`)",
                    "CRUX Git Hook:".bold().yellow()
                );
            }
        }
    }
    Ok(())
}

fn resolve_pre_push_hook_path(project_root: &Path) -> Result<PathBuf> {
    let git_entry = project_root.join(".git");
    if git_entry.is_dir() {
        return Ok(git_entry.join("hooks").join("pre-push"));
    }
    if git_entry.is_file() {
        let raw = fs::read_to_string(&git_entry)
            .with_context(|| format!("Failed to read {}", git_entry.display()))?;
        if let Some(rest) = raw.trim().strip_prefix("gitdir:") {
            let dir = PathBuf::from(rest.trim());
            let resolved = if dir.is_absolute() { dir } else { project_root.join(dir) };
            return Ok(resolved.join("hooks").join("pre-push"));
        }
    }
    bail!(
        "No Git repository found at {} (expected .git directory).",
        project_root.display()
    );
}

fn managed_block() -> String {
    format!(
        "{CRUX_HOOK_BEGIN}\n\
if [ \"${{CRUX_SKIP_HOOK:-0}}\" = \"1\" ]; then\n\
  exit 0\n\
fi\n\
if command -v crux >/dev/null 2>&1; then\n\
  crux scan --diff --focus security --fail-on p0 || exit $?\n\
fi\n\
{CRUX_HOOK_END}\n"
    )
}

fn is_hook_installed(hook_path: &Path) -> bool {
    fs::read_to_string(hook_path)
        .map(|s| s.contains(CRUX_HOOK_BEGIN))
        .unwrap_or(false)
}

fn strip_managed_block(content: &str) -> String {
    let Some(start) = content.find(CRUX_HOOK_BEGIN) else {
        return content.to_string();
    };
    let Some(end_rel) = content[start..].find(CRUX_HOOK_END) else {
        return content.to_string();
    };
    let mut end = start + end_rel + CRUX_HOOK_END.len();
    if content[end..].starts_with('\n') {
        end += 1;
    } else if content[end..].starts_with("\r\n") {
        end += 2;
    }
    format!("{}{}", &content[..start], &content[end..])
}

fn set_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub(crate) fn install_hook_at(hook_path: &Path, force: bool) -> Result<&'static str> {
    if let Some(parent) = hook_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create {}", parent.display()))?;
    }

    if !hook_path.exists() {
        let script = format!("#!/bin/sh\n\n{}", managed_block());
        fs::write(hook_path, script)
            .with_context(|| format!("Failed to write {}", hook_path.display()))?;
        set_executable(hook_path);
        return Ok("installed");
    }

    let existing = fs::read_to_string(hook_path)
        .with_context(|| format!("Failed to read {}", hook_path.display()))?;
    if existing.contains(CRUX_HOOK_BEGIN) {
        if !force {
            return Ok("already_installed");
        }
        let cleaned = strip_managed_block(&existing);
        let sep = if cleaned.ends_with('\n') || cleaned.is_empty() { "" } else { "\n" };
        let updated = format!("{cleaned}{sep}{}", managed_block());
        fs::write(hook_path, updated)?;
        set_executable(hook_path);
        return Ok("updated");
    }

    if !force {
        bail!(
            "Existing pre-push hook found at {}. Re-run `crux hook install --force` to append the CRUX block without overwriting your existing commands.",
            hook_path.display()
        );
    }

    let sep = if existing.ends_with('\n') || existing.is_empty() { "\n" } else { "\n\n" };
    let appended = format!("{existing}{sep}{}", managed_block());
    fs::write(hook_path, appended)?;
    set_executable(hook_path);
    Ok("appended")
}

pub(crate) fn uninstall_hook_at(hook_path: &Path) -> Result<&'static str> {
    if !hook_path.exists() {
        return Ok("not_installed");
    }
    let existing = fs::read_to_string(hook_path)
        .with_context(|| format!("Failed to read {}", hook_path.display()))?;
    if !existing.contains(CRUX_HOOK_BEGIN) {
        return Ok("not_managed");
    }
    let remaining = strip_managed_block(&existing);
    let non_header = remaining
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != "#!/bin/sh")
        .count();
    if non_header == 0 {
        fs::remove_file(hook_path)?;
        Ok("removed")
    } else {
        fs::write(hook_path, remaining)?;
        set_executable(hook_path);
        Ok("uninstalled_preserved_custom")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn installs_reinstalls_preserves_custom_and_uninstalls_hook() {
        let dir = tempdir().unwrap();
        let hook = dir.path().join(".git/hooks/pre-push");

        assert_eq!(install_hook_at(&hook, false).unwrap(), "installed");
        assert!(is_hook_installed(&hook));
        assert_eq!(install_hook_at(&hook, false).unwrap(), "already_installed");
        assert_eq!(uninstall_hook_at(&hook).unwrap(), "removed");
        assert!(!hook.exists());

        // Existing custom hook must be preserved non-destructively.
        fs::create_dir_all(hook.parent().unwrap()).unwrap();
        fs::write(&hook, "#!/bin/sh\necho custom-check\n").unwrap();
        assert!(install_hook_at(&hook, false).is_err());
        assert_eq!(install_hook_at(&hook, true).unwrap(), "appended");
        let after_install = fs::read_to_string(&hook).unwrap();
        assert!(after_install.contains("echo custom-check"));
        assert!(after_install.contains(CRUX_HOOK_BEGIN));

        assert_eq!(uninstall_hook_at(&hook).unwrap(), "uninstalled_preserved_custom");
        let after_uninstall = fs::read_to_string(&hook).unwrap();
        assert!(after_uninstall.contains("echo custom-check"));
        assert!(!after_uninstall.contains(CRUX_HOOK_BEGIN));
    }
}
