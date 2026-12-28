use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::cli::remote;
use crate::cli::ReportFormat;
use crate::config::load_effective_for_root;
use crate::config::machine::resolve_client_token;
use crate::core::stack::{detect_stack_manifest, post_filter_findings};
use crate::core::verifier::verify_receipts;
use crate::identity::{compute_project_id, resolve_actor};
use crate::reporters::fs_guard::{resolve_report_path, write_isolated_report};
use crate::reporters::markdown::MarkdownReporter;
use crate::reporters::model::ScanReport;
use crate::reporters::Reporter;

pub struct ReportOptions {
    pub target: String,
    pub all: bool,
    pub format: Option<ReportFormat>,
    pub actor: Option<String>,
    pub root: Option<PathBuf>,
}

pub async fn execute(opts: ReportOptions) -> Result<()> {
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
    let remote_url = effective
        .machine
        .server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Remote detached workflow: auto-fetch completed report from Host, verify locally, and save.
    if let Some(server_url) = remote_url {
        let token = resolve_client_token(&effective.machine.server).ok();
        let last_job = remote::load_last_remote_job(&project_id);

        if opts.target == "latest" {
            if let (Some(ref tok), Some(ref pending_id)) = (&token, &last_job) {
                if resolve_report_path(&effective.reports_dir, &project_id, &actor.name, pending_id, "json").is_err()
                    && resolve_report_path(&effective.reports_dir, &project_id, &actor.name, pending_id, "md").is_err()
                {
                    if let Some(rendered) = try_fetch_remote_report(
                        server_url,
                        tok,
                        pending_id,
                        &project_id,
                        &actor.name,
                        &project_root,
                        &effective,
                        format,
                    )
                    .await?
                    {
                        print!("{rendered}");
                        return Ok(());
                    }
                }
            }
        } else {
            if let Ok(local) = load_rendered_report(
                &effective.reports_dir,
                &project_id,
                &actor.name,
                &opts.target,
                format,
            ) {
                print!("{local}");
                return Ok(());
            }
            if let Some(ref tok) = token {
                if let Some(rendered) = try_fetch_remote_report(
                    server_url,
                    tok,
                    &opts.target,
                    &project_id,
                    &actor.name,
                    &project_root,
                    &effective,
                    format,
                )
                .await?
                {
                    print!("{rendered}");
                    return Ok(());
                }
            }
        }
    }

    let content = match load_rendered_report(
        &effective.reports_dir,
        &project_id,
        &actor.name,
        &opts.target,
        format,
    ) {
        Ok(rendered) => rendered,
        Err(orig_err) => {
            if opts.target != "latest" {
                if let Some(partial) = load_partial_report_from_checkpoints(
                    &effective.db_path,
                    &effective.machine.queue,
                    &project_id,
                    &opts.target,
                    &project_root,
                    format,
                )? {
                    print!("{partial}");
                    return Ok(());
                }
            }
            return Err(orig_err);
        }
    };
    print!("{content}");
    Ok(())
}

/// Fallback when a report file does not exist on disk (e.g. cancelled or in-progress job):
/// assembles a verified partial report directly from SQLite checkpoints (UE-02 project-scoped).
pub(crate) fn load_partial_report_from_checkpoints(
    db_path: &Path,
    queue_cfg: &crate::config::machine::QueueConfig,
    project_id: &str,
    job_id: &str,
    project_root: &Path,
    format: ReportFormat,
) -> Result<Option<String>> {
    if !db_path.is_file() {
        return Ok(None);
    }
    let qm = crate::queue::QueueManager::open(db_path, queue_cfg.clone())?;
    let Some(job) = qm.get_job(job_id)? else {
        return Ok(None);
    };
    if job.project_id != project_id {
        return Ok(None);
    }
    let checkpoints = qm.load_checkpoints(&job.id)?;
    if checkpoints.is_empty() {
        return Ok(None);
    }
    let report = crate::core::partial_report::assemble_partial_report(
        &job,
        &checkpoints,
        &[],
        None,
        Some(project_root),
    );
    if format == ReportFormat::Json {
        Ok(Some(serde_json::to_string_pretty(&report)?))
    } else {
        Ok(Some(MarkdownReporter.render(&report)))
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_fetch_remote_report(
    server_url: &str,
    token: &str,
    job_id: &str,
    project_id: &str,
    actor: &str,
    project_root: &Path,
    effective: &crate::config::EffectiveConfig,
    format: ReportFormat,
) -> Result<Option<String>> {
    let st = match remote::fetch_job_status_with_report(
        server_url, token, job_id, project_id, actor, true,
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            let msg = err.to_string();
            if msg.contains("404") || msg.contains("410") {
                return Ok(None);
            }
            return Err(err);
        }
    };

    match st.status.as_str() {
        "queued" | "running" => {
            println!(
                "Job '{}' is still {} ({}/{} chunks, {}). Try `crux logs -f {}` or run `crux report {}` again shortly.",
                st.job_id, st.status, st.completed_chunks, st.total_chunks, st.current_step, st.job_id, st.job_id
            );
            Ok(Some(String::new()))
        }
        "failed" | "cancelled" => {
            if let Some(mut partial) = st.report {
                let stack_manifest = detect_stack_manifest(project_root);
                post_filter_findings(&mut partial.findings, &stack_manifest);
                verify_receipts(project_root, &mut partial.findings, &mut partial.test_cases);
                crate::core::orchestrator::finalize_findings(&mut partial.findings);

                let markdown = MarkdownReporter.render(&partial);
                let _ = write_isolated_report(
                    &effective.reports_dir,
                    project_root,
                    &partial,
                    &markdown,
                    false,
                    effective.machine.queue.retention_days,
                )?;
                if remote::load_last_remote_job(project_id).as_deref() == Some(job_id) {
                    remote::clear_last_remote_job(project_id);
                }
                return if format == ReportFormat::Json {
                    Ok(Some(serde_json::to_string_pretty(&partial)?))
                } else {
                    Ok(Some(markdown))
                };
            }
            if remote::load_last_remote_job(project_id).as_deref() == Some(job_id) {
                remote::clear_last_remote_job(project_id);
            }
            bail!(
                "Remote job '{}' ended with status '{}' ({}).",
                st.job_id,
                st.status,
                st.current_step
            );
        }
        "completed" => {
            let Some(mut report) = st.report else {
                return Ok(None);
            };
            let stack_manifest = detect_stack_manifest(project_root);
            post_filter_findings(&mut report.findings, &stack_manifest);
            verify_receipts(project_root, &mut report.findings, &mut report.test_cases);
            crate::core::orchestrator::finalize_findings(&mut report.findings);

            let markdown = MarkdownReporter.render(&report);
            let _ = write_isolated_report(
                &effective.reports_dir,
                project_root,
                &report,
                &markdown,
                false,
                effective.machine.queue.retention_days,
            )?;
            if remote::load_last_remote_job(project_id).as_deref() == Some(job_id) {
                remote::clear_last_remote_job(project_id);
            }
            if format == ReportFormat::Json {
                Ok(Some(serde_json::to_string_pretty(&report)?))
            } else {
                Ok(Some(markdown))
            }
        }
        _ => Ok(None),
    }
}

/// Loads a saved report, or converts `.json` -> `.md` on the fly (0 Token) when `.md` is missing.
pub(crate) fn load_rendered_report(
    reports_dir: &Path,
    project_id: &str,
    actor: &str,
    target: &str,
    format: ReportFormat,
) -> Result<String> {
    if format == ReportFormat::Md {
        if let Ok(md_path) = resolve_report_path(reports_dir, project_id, actor, target, "md") {
            if let Ok(existing_md) = fs::read_to_string(&md_path) {
                return Ok(existing_md);
            }
        }

        let json_path = resolve_report_path(reports_dir, project_id, actor, target, "json")?;
        let raw_json = fs::read_to_string(&json_path).with_context(|| {
            format!(
                "No JSON report found at {} to render Markdown",
                json_path.display()
            )
        })?;
        let parsed: ScanReport = serde_json::from_str(&raw_json).with_context(|| {
            format!(
                "Failed to parse ScanReport JSON at {}",
                json_path.display()
            )
        })?;
        return Ok(MarkdownReporter.render(&parsed));
    }

    let path = resolve_report_path(reports_dir, project_id, actor, target, "json")?;
    fs::read_to_string(&path).with_context(|| format!("No report found at {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporters::fs_guard::write_isolated_report;
    use crate::reporters::model::TokenStats;
    use tempfile::tempdir;

    #[test]
    fn renders_markdown_on_demand_from_saved_json_report() {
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

        let saved = write_isolated_report(&reports_dir, &repo, &report, "# MD", false, 7)
            .unwrap()
            .unwrap();
        // Remove .md files to simulate JSON-only archive
        fs::remove_file(&saved.markdown_path).unwrap();
        fs::remove_file(&saved.latest_md_path).unwrap();

        let md = load_rendered_report(
            &reports_dir,
            "demo-11223344",
            "athen",
            "latest",
            ReportFormat::Md,
        )
        .unwrap();
        assert!(md.starts_with("# CRUX Scan Report"));
        assert!(md.contains("demo-proj"));
        assert!(md.contains("1600"));
    }

    #[test]
    fn renders_partial_report_from_sqlite_checkpoints_when_report_file_missing() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("queue.db");
        let repo = dir.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join("auth.rs"), "pub fn check() {}\n").unwrap();

        let queue_cfg = crate::config::machine::QueueConfig::default();
        let qm = crate::queue::QueueManager::open(&db_path, queue_cfg.clone()).unwrap();
        let enq = qm
            .enqueue(&crate::queue::model::NewJobRequest {
                project_id: "proj-partial".to_string(),
                actor: "athen".to_string(),
                project_name: "demo".to_string(),
                target: "auth.rs".to_string(),
                total_chunks: 3,
            })
            .unwrap();
        let jid = enq.ticket().job_id.clone();
        let payload = crate::reporters::model::LlmScanPayload {
            findings: vec![crate::reporters::model::Finding {
                id: "SEC-1".to_string(),
                severity: crate::reporters::model::Severity::P1,
                source: crate::reporters::model::FindingSource::Ai,
                category: crate::reporters::model::FindingCategory::Security,
                file: "auth.rs".to_string(),
                line: Some(1),
                title: "Auth issue".to_string(),
                description: "Missing check".to_string(),
                fix_suggestion: "Add check".to_string(),
                evidence: None,
            }],
            test_cases: Vec::new(),
        };
        qm.save_checkpoint(&jid, 0, &serde_json::to_string(&payload).unwrap(), "security (1/3)")
            .unwrap();
        qm.cancel_job(&jid, Some("proj-partial")).unwrap();

        // Wrong project is rejected (UE-02 isolation)
        assert!(load_partial_report_from_checkpoints(&db_path, &queue_cfg, "other-proj", &jid, &repo, ReportFormat::Md)
            .unwrap()
            .is_none());

        let md = load_partial_report_from_checkpoints(&db_path, &queue_cfg, "proj-partial", &jid, &repo, ReportFormat::Md)
            .unwrap()
            .unwrap();
        assert!(md.contains("CRUX-PARTIAL"));
        assert!(md.contains("1/3 chunk(s) completed (cancelled)"));
        assert!(md.contains("Auth issue"));
    }
}
