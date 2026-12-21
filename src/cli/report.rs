use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::cli::ReportFormat;
use crate::config::load_effective_for_root;
use crate::identity::{compute_project_id, resolve_actor};
use crate::reporters::fs_guard::resolve_report_path;
use crate::reporters::html::HtmlReporter;
use crate::reporters::model::ScanReport;
use crate::reporters::Reporter;

pub struct ReportOptions {
    pub target: String,
    pub all: bool,
    pub format: Option<ReportFormat>,
    pub actor: Option<String>,
    pub root: Option<PathBuf>,
}

pub fn execute(opts: ReportOptions) -> Result<()> {
    let (project_root, effective) = load_effective_for_root(opts.root)?;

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
    let format = opts.format.unwrap_or(ReportFormat::Md);

    let content = load_rendered_report(&effective.reports_dir, &project_id, &actor.name, &opts.target, format)?;
    print!("{content}");
    Ok(())
}

/// Loads a saved report, or converts `.json` -> `.html` on the fly (0 Token) when `.html` is missing.
pub(crate) fn load_rendered_report(
    reports_dir: &Path,
    project_id: &str,
    actor: &str,
    target: &str,
    format: ReportFormat,
) -> Result<String> {
    if format == ReportFormat::Html {
        if let Ok(html_path) = resolve_report_path(reports_dir, project_id, actor, target, "html") {
            if let Ok(existing_html) = fs::read_to_string(&html_path) {
                return Ok(existing_html);
            }
        }

        let json_path = resolve_report_path(reports_dir, project_id, actor, target, "json")?;
        let raw_json = fs::read_to_string(&json_path)
            .with_context(|| format!("No JSON report found at {} to render HTML", json_path.display()))?;
        let parsed: ScanReport = serde_json::from_str(&raw_json)
            .with_context(|| format!("Failed to parse ScanReport JSON at {}", json_path.display()))?;
        return Ok(HtmlReporter.render(&parsed));
    }

    let ext = match format {
        ReportFormat::Md => "md",
        ReportFormat::Json => "json",
        ReportFormat::Html => unreachable!(),
    };
    let path = resolve_report_path(reports_dir, project_id, actor, target, ext)?;
    fs::read_to_string(&path).with_context(|| format!("No report found at {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporters::fs_guard::write_isolated_report;
    use crate::reporters::model::TokenStats;
    use tempfile::tempdir;

    #[test]
    fn renders_html_on_demand_from_saved_json_report() {
        let dir = tempdir().unwrap();
        let repo = dir.path().join("repo");
        let reports_dir = dir.path().join("reports");
        fs::create_dir_all(&repo).unwrap();

        let report = ScanReport {
            job_id: "rep12345".to_string(),
            project_id: "demo-11223344".to_string(),
            actor: "athen".to_string(),
            project_name: "demo-proj".to_string(),
            target_scope: "src/lib.rs".to_string(),
            model: "local:7b".to_string(),
            created_at: "2026-12-21T20:00:00Z".to_string(),
            duration_ms: 210,
            token_stats: TokenStats {
                raw_context_tokens: 1500,
                prompt_tokens: 600,
                completion_tokens: 100,
                distill_saved_tokens: 900,
                provider_mode: "local".to_string(),
                estimated_cloud_tokens_saved: 1600,
            },
            findings: Vec::new(),
            test_cases: Vec::new(),
        };

        // Write ONLY .json and .md (no .html file on disk)
        write_isolated_report(&reports_dir, &repo, &report, "# MD", None, false, 7).unwrap();

        let html = load_rendered_report(
            &reports_dir,
            "demo-11223344",
            "athen",
            "latest",
            ReportFormat::Html,
        )
        .unwrap();
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("demo-proj"));
        assert!(html.contains("1600"));
        assert!(!html.contains("http://") && !html.contains("https://"));
    }
}
