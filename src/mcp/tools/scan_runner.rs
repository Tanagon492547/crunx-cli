use std::path::PathBuf;

use crate::cli::ScanFocus;
use crate::config::EffectiveConfig;
use crate::core::distiller::DistilledBrief;
use crate::core::graph::DependencyGraph;
use crate::core::scan_job::{execute_scan_job, ScanJobSpec};
use crate::providers::routing::RoutingRole;
use crate::queue::QueueManager;
use crate::scanners::run_enabled_scanners_async;

pub(super) struct BackgroundScanJob {
    pub(super) job_id: String,
    pub(super) project_root: PathBuf,
    pub(super) project_id: String,
    pub(super) project_name: String,
    pub(super) actor: String,
    pub(super) target_scope: String,
    pub(super) target_path: Option<PathBuf>,
    pub(super) diff: bool,
    pub(super) focus: ScanFocus,
    pub(super) route: RoutingRole,
    pub(super) ephemeral: bool,
    pub(super) effective: EffectiveConfig,
    pub(super) brief: DistilledBrief,
    pub(super) graph: DependencyGraph,
}

pub(super) fn spawn_background_scan(job: BackgroundScanJob) {
    tokio::spawn(async move {
        let Ok(qm) = QueueManager::open(&job.effective.db_path, job.effective.machine.queue.clone())
        else {
            return;
        };

        let static_target = job
            .target_path
            .as_ref()
            .map(|p| if p.is_absolute() { p.clone() } else { job.project_root.join(p) })
            .unwrap_or_else(|| job.project_root.clone());
        let raw_static = run_enabled_scanners_async(
            &static_target,
            &job.effective.project.scanners,
            &job.effective.project.graph.ignore,
        )
        .await
        .all_findings();
        let diff_hop0_set: Option<std::collections::HashSet<String>> = if job.diff {
            Some(
                job.graph
                    .nodes
                    .iter()
                    .filter(|n| n.hop == 0)
                    .map(|n| n.rel_path.to_ascii_lowercase())
                    .collect(),
            )
        } else {
            None
        };
        let static_fp_rules = qm.load_static_fp_rules(&job.project_id).unwrap_or_default();
        let static_findings = crate::scanners::filter_static_findings_with_options(
            &job.project_root,
            raw_static,
            &crate::scanners::StaticFilterOptions {
                diff_hop0_files: diff_hop0_set.as_ref(),
                fp_ignore_paths: &job.effective.project.scanners.fp_ignore_paths,
                static_fp_rules: &static_fp_rules,
            },
        );

        let remote_url = job
            .effective
            .machine
            .server_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if let Some(server_url) = remote_url {
            let token = match crate::config::machine::resolve_client_token(&job.effective.machine.server) {
                Ok(t) => t,
                Err(_) => {
                    let _ = qm.mark_failed(&job.job_id, "not_logged_in_remote");
                    return;
                }
            };
            let _ = qm.mark_running_step(&job.job_id, "remote_submitted");
            let stack_manifest = crate::core::stack::detect_stack_manifest(&job.project_root);
            let stack_block = crate::core::stack::format_stack_block(&stack_manifest);
            let overflow_block =
                crate::core::graph::format_enclosing_overflow_block(&job.graph.enclosing_overflow);
            let mut brief_content = String::new();
            if !stack_block.is_empty() {
                brief_content.push_str(&stack_block);
                brief_content.push('\n');
            }
            if !overflow_block.is_empty() {
                brief_content.push_str(&overflow_block);
                brief_content.push('\n');
            }
            brief_content.push_str(&job.brief.content);

            let remote_req = crate::server::dto::SubmitJobRequest {
                project_id: job.project_id.clone(),
                actor: job.actor.clone(),
                project_name: job.project_name.clone(),
                target_scope: job.target_scope.clone(),
                focus: job.focus.as_str().to_string(),
                route: Some(job.route.as_str().to_string()),
                ephemeral: job.ephemeral,
                brief_content,
                brief_raw_tokens: job.brief.raw_tokens,
                brief_tokens: job.brief.estimated_tokens,
                graph_raw_code_tokens: job.graph.raw_code_tokens,
                nodes: job
                    .graph
                    .nodes
                    .into_iter()
                    .map(|n| crate::server::dto::RemoteCodeNode {
                        rel_path: n.rel_path,
                        hop: n.hop,
                        is_skeleton: n.is_skeleton,
                        content: n.content,
                        estimated_tokens: n.estimated_tokens,
                    })
                    .collect(),
                static_findings,
            };

            match crate::cli::remote::submit_and_wait(
                &server_url,
                &token,
                &remote_req,
                job.effective.machine.queue.job_timeout_sec,
                true,
            )
            .await
            {
                Ok(mut report) => {
                    crate::core::stack::post_filter_findings(&mut report.findings, &stack_manifest);
                    crate::core::verifier::verify_receipts(
                        &job.project_root,
                        &mut report.findings,
                        &mut report.test_cases,
                    );
                    crate::core::orchestrator::finalize_findings(&mut report.findings);
                    let markdown = crate::reporters::Reporter::render(
                        &crate::reporters::markdown::MarkdownReporter,
                        &report,
                    );
                    match crate::reporters::fs_guard::write_isolated_report(
                        &job.effective.reports_dir,
                        &job.project_root,
                        &report,
                        &markdown,
                        job.ephemeral,
                        job.effective.machine.queue.retention_days,
                    ) {
                        Ok(saved) => {
                            let _ = qm.record_token_usage(&job.job_id, &report.token_stats);
                            let saved_path = saved
                                .as_ref()
                                .map(|s| s.markdown_path.to_string_lossy().to_string());
                            let _ = qm.mark_completed(&job.job_id, saved_path.as_deref());
                        }
                        Err(_) => {
                            let _ = qm.mark_failed(&job.job_id, "report_write_failed");
                        }
                    }
                }
                Err(err) => {
                    let reason = crate::cli::hints::classify_provider_error(&err);
                    let _ = qm.mark_failed(&job.job_id, reason);
                }
            }
            return;
        }

        let _ = execute_scan_job(
            ScanJobSpec {
                job_id: job.job_id,
                project_id: job.project_id,
                project_name: job.project_name,
                actor: job.actor,
                target_scope: job.target_scope,
                focus: job.focus,
                route: job.route,
                ephemeral: job.ephemeral,
                quiet: true,
                brief: job.brief,
                graph: job.graph,
                static_findings,
                verify_root: Some(job.project_root.clone()),
                report_root: job.project_root,
                cancel_on_ctrl_c: false,
            },
            &job.effective,
            Some(&qm),
        )
        .await;
    });
}
