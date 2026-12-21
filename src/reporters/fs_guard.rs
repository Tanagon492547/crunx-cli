use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use chrono::Local;
use ignore::WalkBuilder;

use crate::fs_perm::{enforce_owner_only_dir, enforce_owner_only_file};
use crate::reporters::model::ScanReport;

#[derive(Debug, Clone)]
pub struct SavedReportPaths {
    pub actor_dir: PathBuf,
    pub markdown_path: PathBuf,
    pub json_path: PathBuf,
    pub html_path: Option<PathBuf>,
    pub latest_md_path: PathBuf,
    pub latest_json_path: PathBuf,
    pub latest_html_path: Option<PathBuf>,
}

/// Enforces Zero-Leak Rule #1 & UE-06:
/// Refuses writing reports inside a Git working tree unless explicitly ignored by `.gitignore`.
pub fn ensure_safe_reports_dir(reports_dir: &Path, project_root: &Path) -> Result<()> {
    let candidate = normalize_for_check(reports_dir, project_root);

    if let Some(git_root) = find_enclosing_git_root(&candidate) {
        if !is_path_git_ignored(&git_root, &candidate) {
            bail!(
                "UE-06 Zero-Leak Guard: reports_dir '{}' is inside Git repository '{}' and is NOT ignored by .gitignore. Move reports_dir outside the repo (default: ~/.crux/reports) or add it to .gitignore first.",
                candidate.display(),
                git_root.display()
            );
        }
    }

    Ok(())
}

/// Writes JSON + Markdown (+ optional HTML) into `<reports_dir>/<project_id>/<actor>/`
/// with `0700`/`0600` permissions and prunes expired reports older than `retention_days`.
/// Skips disk writes when `ephemeral == true`.
pub fn write_isolated_report(
    reports_dir: &Path,
    project_root: &Path,
    report: &ScanReport,
    markdown: &str,
    html: Option<&str>,
    ephemeral: bool,
    retention_days: u32,
) -> Result<Option<SavedReportPaths>> {
    if ephemeral {
        return Ok(None);
    }

    ensure_safe_reports_dir(reports_dir, project_root)?;

    let project_dir = reports_dir.join(&report.project_id);
    let actor_dir = project_dir.join(&report.actor);

    fs::create_dir_all(&actor_dir)
        .with_context(|| format!("Failed to create report directory {}", actor_dir.display()))?;
    enforce_owner_only_dir(reports_dir);
    enforce_owner_only_dir(&project_dir);
    enforce_owner_only_dir(&actor_dir);

    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    let short_id: String = report.job_id.chars().take(6).collect();
    let stem = format!("{stamp}-{short_id}");

    let json_path = actor_dir.join(format!("{stem}.json"));
    let markdown_path = actor_dir.join(format!("{stem}.md"));
    let latest_json_path = actor_dir.join("latest.json");
    let latest_md_path = actor_dir.join("latest.md");

    let json_pretty =
        serde_json::to_string_pretty(report).context("Failed to serialize ScanReport JSON")?;

    write_secure_file(&json_path, &json_pretty)?;
    write_secure_file(&markdown_path, markdown)?;
    write_secure_file(&latest_json_path, &json_pretty)?;
    write_secure_file(&latest_md_path, markdown)?;

    let (html_path, latest_html_path) = if let Some(html_body) = html {
        let hp = actor_dir.join(format!("{stem}.html"));
        let lhp = actor_dir.join("latest.html");
        write_secure_file(&hp, html_body)?;
        write_secure_file(&lhp, html_body)?;
        (Some(hp), Some(lhp))
    } else {
        (None, None)
    };

    if retention_days > 0 {
        let _ = prune_expired_reports(&actor_dir, retention_days);
    }

    Ok(Some(SavedReportPaths {
        actor_dir,
        markdown_path,
        json_path,
        html_path,
        latest_md_path,
        latest_json_path,
        latest_html_path,
    }))
}

pub fn resolve_report_path(
    reports_dir: &Path,
    project_id: &str,
    actor: &str,
    target: &str,
    ext: &str,
) -> Result<PathBuf> {
    let actor_dir = reports_dir.join(project_id).join(actor);
    if target == "latest" {
        return Ok(actor_dir.join(format!("latest.{ext}")));
    }

    if let Ok(entries) = fs::read_dir(&actor_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains(target) && name.ends_with(&format!(".{ext}")) {
                return Ok(entry.path());
            }
        }
    }

    bail!(
        "Report '{}' (.{}) not found in isolated directory '{}'",
        target,
        ext,
        actor_dir.display()
    )
}

/// Scans the repository working tree for stray CRUX report files (UE-06 hygiene check).
pub fn find_stray_reports_in_repo(project_root: &Path) -> Vec<PathBuf> {
    let mut stray = Vec::new();
    let walker = WalkBuilder::new(project_root)
        .standard_filters(true)
        .max_depth(Some(5))
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        let is_crux_suffix = name.ends_with(".crux-report.md")
            || name.ends_with(".crux-report.json")
            || name.ends_with(".crux-report.html");
        let is_latest_under_reports =
            (name == "latest.md" || name == "latest.json" || name == "latest.html")
                && path
                    .parent()
                    .and_then(|p| p.file_name())
                    .is_some_and(|p| p.to_string_lossy().eq_ignore_ascii_case("reports"));

        if is_crux_suffix || is_latest_under_reports {
            stray.push(path.to_path_buf());
        }
    }

    stray.sort();
    stray
}

fn write_secure_file(path: &Path, content: &str) -> Result<()> {
    fs::write(path, content).with_context(|| format!("Failed to write {}", path.display()))?;
    enforce_owner_only_file(path);
    Ok(())
}

fn prune_expired_reports(actor_dir: &Path, retention_days: u32) -> Result<()> {
    let ttl = Duration::from_secs(u64::from(retention_days) * 86_400);
    let now = SystemTime::now();

    for entry in fs::read_dir(actor_dir)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "latest.md" || name == "latest.json" || name == "latest.html" {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if now.duration_since(modified).is_ok_and(|age| age > ttl) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
    Ok(())
}

fn normalize_for_check(reports_dir: &Path, project_root: &Path) -> PathBuf {
    if reports_dir.is_absolute() {
        reports_dir.to_path_buf()
    } else {
        project_root.join(reports_dir)
    }
}

fn find_enclosing_git_root(path: &Path) -> Option<PathBuf> {
    let mut current = if path.exists() {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };

    loop {
        if current.join(".git").exists() {
            return Some(current);
        }
        if !current.pop() {
            return None;
        }
    }
}

fn is_path_git_ignored(git_root: &Path, path: &Path) -> bool {
    let target = path.strip_prefix(git_root).unwrap_or(path);
    Command::new("git")
        .arg("-C")
        .arg(git_root)
        .args(["check-ignore", "-q"])
        .arg(target)
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporters::model::TokenStats;
    use tempfile::tempdir;

    fn sample_report() -> ScanReport {
        ScanReport {
            job_id: "abcdef12".to_string(),
            project_id: "demo-11223344".to_string(),
            actor: "athen".to_string(),
            project_name: "demo".to_string(),
            target_scope: "src/main.rs".to_string(),
            model: "local:7b".to_string(),
            created_at: "2026-12-19T01:55:00Z".to_string(),
            duration_ms: 100,
            token_stats: TokenStats {
                raw_context_tokens: 900,
                prompt_tokens: 500,
                completion_tokens: 100,
                distill_saved_tokens: 400,
                provider_mode: "local".to_string(),
                estimated_cloud_tokens_saved: 1000,
            },
            findings: Vec::new(),
            test_cases: Vec::new(),
        }
    }

    #[test]
    fn refuses_unignored_reports_dir_inside_git_repo_ue06() {
        let dir = tempdir().unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        let unsafe_dir = repo.join("scan-output");

        let err = ensure_safe_reports_dir(&unsafe_dir, &repo)
            .expect_err("UE-06 must block unignored report dir inside git repo");
        assert!(err.to_string().contains("UE-06"));
    }

    #[test]
    fn writes_isolated_reports_and_honors_ephemeral_mode() {
        let dir = tempdir().unwrap();
        let repo = dir.path().join("repo");
        let safe_reports = dir.path().join("outside-reports");
        fs::create_dir_all(&repo).unwrap();

        // Ephemeral writes nothing
        let none = write_isolated_report(
            &safe_reports,
            &repo,
            &sample_report(),
            "# MD",
            Some("<html>ok</html>"),
            true,
            7,
        )
        .unwrap();
        assert!(none.is_none());
        assert!(!safe_reports.exists());

        // Normal writes isolated <project_id>/<actor>/ files including optional HTML
        let saved = write_isolated_report(
            &safe_reports,
            &repo,
            &sample_report(),
            "# MD",
            Some("<html>ok</html>"),
            false,
            7,
        )
        .unwrap()
        .expect("should save report");
        assert!(saved.markdown_path.exists());
        assert!(saved.json_path.exists());
        assert!(saved.latest_md_path.exists());
        assert!(saved.html_path.as_ref().is_some_and(|p| p.exists()));
        assert!(saved.latest_html_path.as_ref().is_some_and(|p| p.exists()));
        assert!(saved
            .actor_dir
            .ends_with(Path::new("demo-11223344").join("athen")));
    }

    #[test]
    fn detects_stray_crux_reports_inside_repo() {
        let dir = tempdir().unwrap();
        let stray_md = dir.path().join("leak.crux-report.md");
        let stray_html = dir.path().join("leak.crux-report.html");
        fs::write(&stray_md, "# leaked report").unwrap();
        fs::write(&stray_html, "<html>leaked</html>").unwrap();

        let found = find_stray_reports_in_repo(dir.path());
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|p| p.ends_with("leak.crux-report.md")));
        assert!(found.iter().any(|p| p.ends_with("leak.crux-report.html")));
    }
}
