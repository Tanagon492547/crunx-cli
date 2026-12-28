mod detached;
mod dry_run;

use detached::spawn_detached_self;
use dry_run::print_dry_run_summary;

use std::path::PathBuf;

use anyhow::{bail, Result};
use chrono::Utc;
use owo_colors::OwoColorize;
use sha2::{Digest, Sha256};

use crate::cli::batch::{merge_batch_reports, split_nodes_into_batches};
use crate::cli::remote;
use crate::cli::ui::print_neofetch_summary;
use crate::cli::{FailOnSeverity, ReportFormat, ScanFocus};
use crate::config::load_effective_for_root;
use crate::config::machine::resolve_client_token;
use crate::core::distiller::distill_state_files_with_extras;
use crate::core::drift::check_state_drift;
use crate::core::graph::{build_dependency_graph_with_budget, DependencyGraph};
use crate::core::invariants::{extract_invariants, DEFAULT_INVARIANT_BUDGET_TOKENS};
use crate::core::orchestrator::{focus_to_tasks, plan_micro_tasks};
use crate::core::scan_job::{execute_scan_job, ScanJobSpec};
use crate::core::stack::{detect_stack_manifest, format_stack_block};
use crate::core::verifier::verify_receipts;
use crate::identity::{compute_project_id, resolve_actor};
use crate::providers::routing::{resolve_route, RoutingRole};
use crate::queue::model::NewJobRequest;
use crate::queue::QueueManager;
use crate::reporters::fs_guard::{ensure_safe_reports_dir, write_isolated_report};
use crate::reporters::markdown::MarkdownReporter;
use crate::reporters::model::{Finding, FindingCategory, FindingSource, Severity};
use crate::reporters::Reporter;
use crate::scanners::{
    filter_static_findings_with_options, run_enabled_scanners_async, StaticFilterOptions,
};
use crate::server::dto::{RemoteCodeNode, SubmitJobRequest};

pub struct ScanOptions {
    pub target: Option<PathBuf>,
    pub diff: bool,
    pub diff_base: Option<String>,
    pub dry_run: bool,
    pub focus: ScanFocus,
    pub route: RoutingRole,
    pub format: ReportFormat,
    pub ephemeral: bool,
    pub fail_on: Option<FailOnSeverity>,
    pub detach: bool,
    pub static_only: bool,
    pub spec_files: Vec<PathBuf>,
    pub quiet: bool,
    pub actor: Option<String>,
    pub root: Option<PathBuf>,
}

pub async fn execute(opts: ScanOptions) -> Result<()> {
    if opts.detach && (opts.dry_run || opts.fail_on.is_some()) {
        bail!("`--detach` (`-d`) cannot be combined with `--dry-run` or `--fail-on`.");
    }
    if opts.static_only && (opts.dry_run || opts.detach) {
        bail!("`--static-only` cannot be combined with `--dry-run` or `--detach`.");
    }

    let (project_root, effective) = load_effective_for_root(opts.root.clone())?;

    if !opts.dry_run && !opts.ephemeral {
        ensure_safe_reports_dir(&effective.reports_dir, &project_root)?;
    }

    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(opts.actor.as_deref(), &project_root, &effective.project);
    let brief = distill_state_files_with_extras(&project_root, &effective.project, &opts.spec_files)?;
    let stack_manifest = detect_stack_manifest(&project_root);
    let stack_block = format_stack_block(&stack_manifest);
    let invariants = extract_invariants(&brief.content, DEFAULT_INVARIANT_BUDGET_TOKENS);
    let drift = check_state_drift(
        &project_root,
        &effective.project.project.state_files,
        effective.machine.mcp.stale_state_days,
    );
    if !opts.quiet && !opts.dry_run && brief.sources_used.is_empty() {
        eprintln!(
            "[crux] Tip: No project spec/flow docs found in state_files — CRUX will test only what is visible in code (add spec/flow docs in .crux.toml for higher accuracy)."
        );
    }
    let remote_health = if let Some(ref server_url) = effective.machine.server_url {
        remote::fetch_server_health(server_url).await
    } else {
        None
    };
    let remote_limits = remote_health.as_ref().map(|h| remote::RemoteLimits {
        max_chunks_per_job: h.max_chunks_per_job,
        max_request_mb: h.max_request_mb,
        context_budget_tokens: h.context_budget_tokens,
    });
    let budget = remote_limits
        .and_then(|l| l.context_budget_tokens)
        .unwrap_or(effective.machine.budget.default_context_tokens);
    let graph = build_dependency_graph_with_budget(
        &project_root,
        opts.target.as_deref(),
        opts.diff,
        opts.diff_base.as_deref(),
        &effective.project,
        budget,
    )?;

    if !opts.quiet && !opts.dry_run {
        if let Some(ref src) = graph.diff_source {
            eprintln!("[crux] Smart --diff ({src}): {} file(s)", graph.nodes.len());
        }
    }

    let plan = plan_micro_tasks(&brief, &invariants, &[], &graph, opts.focus, budget);
    let tasks_per_group = focus_to_tasks(opts.focus).len().max(1);
    let (batch_chunk_cap, batch_byte_cap) = if let Some(lim) = remote_limits {
        (lim.max_chunks_per_job, (lim.max_request_mb * 1024 * 1024 * 3) / 4)
    } else {
        (effective.machine.queue.max_chunks_per_job, 8 * 1024 * 1024)
    };
    let batches = split_nodes_into_batches(
        &graph.nodes,
        &plan,
        tasks_per_group,
        batch_chunk_cap,
        batch_byte_cap,
    );

    if opts.dry_run {
        let route_summary = match resolve_route(&effective.machine, opts.route) {
            Ok(r) => format!(
                "{} -> {} ({}, {})",
                r.role.as_str(),
                r.provider_name,
                r.config.model,
                if r.is_cloud { "Cloud" } else { "Local" }
            ),
            Err(err) => format!("{} -> ERROR: {err}", opts.route.as_str()),
        };
        print_dry_run_summary(
            &opts,
            &project_id,
            &actor.name,
            &format!("{:?}", actor.source),
            &route_summary,
            &brief,
            invariants.len(),
            &drift.status,
            drift.advisory.as_deref(),
            &graph,
            &plan,
            batches.len(),
            batch_chunk_cap,
            budget,
            effective.machine.mcp.confirm_chunks_threshold,
        );
        return Ok(());
    }

    if graph.nodes.is_empty() {
        bail!("No supported source files matched the scan scope.");
    }

    // Detached background mode: Standalone or Remote multi-batch spawns a detached OS child process.
    if opts.detach && (effective.machine.server_url.is_none() || batches.len() > 1) {
        return spawn_detached_self(&opts, &project_root, &effective);
    }

    if !opts.quiet {
        let route_label = match resolve_route(&effective.machine, opts.route) {
            Ok(r) => {
                if !r.is_cloud
                    && crate::providers::ollama_fit::provider_model_is_auto(r.config)
                {
                    let snap = crate::hardware::scanner::probe_live_resources();
                    match crate::providers::ollama::resolve_auto_model_for_provider(
                        r.config,
                        snap.vram_total_mb,
                        snap.total_ram_mb,
                    )
                    .await
                    {
                        Ok(resolved) => format!(
                            "{} -> {} (Local, auto -> {})",
                            r.role.as_str(),
                            r.provider_name,
                            resolved.model
                        ),
                        Err(_) => format!("{} -> {} (Local, auto)", r.role.as_str(), r.provider_name),
                    }
                } else {
                    format!(
                        "{} -> {} ({})",
                        r.role.as_str(),
                        r.provider_name,
                        if r.is_cloud { "Cloud" } else { "Local" }
                    )
                }
            }
            Err(_) => opts.route.as_str().to_string(),
        };
        let total_est = brief.estimated_tokens + graph.total_code_tokens;
        eprintln!(
            "[crux] Preparing context: {} file(s) (~{} tokens) | route: {}",
            graph.nodes.len(),
            total_est,
            route_label
        );
        eprintln!("[crux] Running 0-token static & CVE scanners...");
    }

    // 1. 0-Token Static & CVE Scanners First (always runs locally on client machine)
    let static_target = opts
        .target
        .as_ref()
        .map(|p| if p.is_absolute() { p.clone() } else { project_root.join(p) })
        .unwrap_or_else(|| project_root.clone());
    let static_batch = run_enabled_scanners_async(
        &static_target,
        &effective.project.scanners,
        &effective.project.graph.ignore,
    )
    .await;
    if !opts.quiet {
        for res in &static_batch.results {
            if let Some(ref note) = res.note {
                if note.starts_with("OSV.dev fallback skipped:") {
                    eprintln!("[crux] Warning: {note}");
                }
            }
        }
    }
    let diff_hop0_set: Option<std::collections::HashSet<String>> = if opts.diff {
        Some(
            graph
                .nodes
                .iter()
                .filter(|n| n.hop == 0)
                .map(|n| n.rel_path.to_ascii_lowercase())
                .collect(),
        )
    } else {
        None
    };
    let raw_static = static_batch.all_findings();
    let raw_static_len = raw_static.len();
    let static_fp_rules = if effective.machine.server_url.is_none() {
        QueueManager::open(&effective.db_path, effective.machine.queue.clone())
            .ok()
            .and_then(|qm| qm.load_static_fp_rules(&project_id).ok())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let static_findings = filter_static_findings_with_options(
        &project_root,
        raw_static,
        &StaticFilterOptions {
            diff_hop0_files: diff_hop0_set.as_ref(),
            fp_ignore_paths: &effective.project.scanners.fp_ignore_paths,
            static_fp_rules: &static_fp_rules,
        },
    );
    if !opts.quiet && raw_static_len > static_findings.len() {
        eprintln!(
            "[crux] Precision Guard: filtered {} out-of-scope/ignored static noise finding(s).",
            raw_static_len - static_findings.len()
        );
    }

    if opts.static_only {
        let target_scope = opts
            .target
            .as_ref()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| if opts.diff { "--diff".to_string() } else { ".".to_string() });
        let mut findings = static_findings;
        let mut test_cases = Vec::new();
        verify_receipts(&project_root, &mut findings, &mut test_cases);
        let report = crate::reporters::model::ScanReport {
            job_id: generate_ephemeral_id(&project_id, &target_scope),
            project_id,
            actor: actor.name,
            project_name: effective
                .project
                .project
                .name
                .clone()
                .unwrap_or_else(|| "static-scan".to_string()),
            target_scope,
            model: "static-only (0-token)".to_string(),
            created_at: Utc::now().to_rfc3339(),
            duration_ms: 0,
            token_stats: crate::reporters::model::TokenStats {
                raw_context_tokens: 0,
                prompt_tokens: 0,
                completion_tokens: 0,
                distill_saved_tokens: 0,
                provider_mode: "static".to_string(),
                estimated_cloud_tokens_saved: 0,
            },
            findings,
            test_cases,
        };
        let markdown = MarkdownReporter.render(&report);
        let saved = write_isolated_report(
            &effective.reports_dir,
            &project_root,
            &report,
            &markdown,
            opts.ephemeral,
            effective.machine.queue.retention_days,
        )?;
        let primary_saved_path = saved.as_ref().map(|s| match opts.format {
            ReportFormat::Json => s.json_path.as_path(),
            ReportFormat::Md => s.markdown_path.as_path(),
        });
        if opts.ephemeral {
            let rendered = match opts.format {
                ReportFormat::Json => serde_json::to_string_pretty(&report)?,
                ReportFormat::Md => markdown,
            };
            if opts.quiet {
                print!("{rendered}");
            } else {
                print_neofetch_summary(&report, primary_saved_path, opts.quiet);
                println!("{rendered}");
            }
        } else {
            print_neofetch_summary(&report, primary_saved_path, opts.quiet);
        }
        if let Some(threshold) = opts.fail_on {
            let count = count_findings_at_or_above(&report.findings, threshold);
            if count > 0 {
                bail!(
                    "CI Gate (--fail-on {:?}): found {count} finding(s) at or above threshold.",
                    threshold
                );
            }
        }
        return Ok(());
    }
    if !opts.quiet {
        let missing: Vec<&str> = crate::scanners::probe_scanners(&effective.project.scanners.enabled)
            .into_iter()
            .filter_map(|(name, status)| match status {
                crate::scanners::ScannerStatus::Missing => {
                    #[cfg(windows)]
                    let relevant = name == "gitleaks";
                    #[cfg(not(windows))]
                    let relevant = name == "gitleaks" || name == "semgrep";
                    if relevant { Some(name) } else { None }
                }
                _ => None,
            })
            .collect();
        if !missing.is_empty() {
            eprintln!(
                "[crux] Tip: {} not installed on this machine — install for higher accuracy & fewer AI false positives (run `crux doctor` for details).",
                missing.join(", ")
            );
        }
    }

    let project_name = effective
        .project
        .project
        .name
        .clone()
        .unwrap_or_else(|| project_id.clone());
    let target_scope = opts
        .target
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| if opts.diff { "--diff".to_string() } else { ".".to_string() });

    // 2. Remote Mode B (Fair Auto-Batching when > Host chunk/payload limit)
    let overflow_block = crate::core::graph::format_enclosing_overflow_block(&graph.enclosing_overflow);
    let mut brief_for_remote = String::new();
    if !stack_block.is_empty() {
        brief_for_remote.push_str(&stack_block);
        brief_for_remote.push('\n');
    }
    if !overflow_block.is_empty() {
        brief_for_remote.push_str(&overflow_block);
        brief_for_remote.push('\n');
    }
    brief_for_remote.push_str(&brief.content);
    let (report, markdown, saved) = if let Some(ref server_url) = effective.machine.server_url {
        let token = resolve_client_token(&effective.machine.server)?;
        let total_batches = batches.len().max(1);
        if total_batches > 1 && !opts.quiet {
            eprintln!(
                "[crux] Fair Auto-Batching: splitting {} chunk(s) into {} batch(es) (<= {} chunks/batch so teammates can share the FIFO queue).",
                plan.len(),
                total_batches,
                batch_chunk_cap
            );
        }

        let mut batch_reports = Vec::new();
        let mut skipped_notes: Vec<Finding> = Vec::new();
        for (bi, batch) in batches.into_iter().enumerate() {
            if total_batches > 1 && !opts.quiet {
                eprintln!(
                    "[crux] Running batch {}/{} ({} file(s), ~{} chunk(s))...",
                    bi + 1,
                    total_batches,
                    batch.nodes.len(),
                    batch.estimated_chunks
                );
            }
            let batch_scope = if total_batches > 1 {
                format!("{target_scope} [batch {}/{total_batches}]", bi + 1)
            } else {
                target_scope.clone()
            };
            let batch_raw_code: usize = batch.nodes.iter().map(|n| n.estimated_tokens).sum();
            let remote_req = SubmitJobRequest {
                project_id: project_id.clone(),
                actor: actor.name.clone(),
                project_name: project_name.clone(),
                target_scope: batch_scope.clone(),
                focus: opts.focus.as_str().to_string(),
                route: Some(opts.route.as_str().to_string()),
                ephemeral: opts.ephemeral,
                brief_content: brief_for_remote.clone(),
                brief_raw_tokens: if bi == 0 { brief.raw_tokens } else { 0 },
                brief_tokens: brief.estimated_tokens,
                graph_raw_code_tokens: batch_raw_code,
                nodes: batch
                    .nodes
                    .into_iter()
                    .map(|n| RemoteCodeNode {
                        rel_path: n.rel_path,
                        hop: n.hop,
                        is_skeleton: n.is_skeleton,
                        content: n.content,
                        estimated_tokens: n.estimated_tokens,
                    })
                    .collect(),
                static_findings: if bi == 0 { static_findings.clone() } else { Vec::new() },
            };

            if opts.detach {
                let ticket = remote::submit_job_detached(server_url, &token, &remote_req).await?;
                remote::save_last_remote_job(&project_id, &ticket.job_id);
                if opts.quiet {
                    println!("{}", ticket.job_id);
                } else {
                    println!(
                        "{} `{}` ({}: position #{}, {} micro-tasks)",
                        "[crux remote] Detached job".bold().cyan(),
                        ticket.job_id.bold().green(),
                        ticket.status,
                        ticket.position,
                        ticket.micro_tasks
                    );
                    println!("  Follow logs  : crux logs -f {}", ticket.job_id);
                    println!("  View queue   : crux ps -a");
                    println!("  Fetch report : crux report {}", ticket.job_id);
                    println!("  Stop job     : crux stop {}", ticket.job_id);
                }
                return Ok(());
            }

            let host_chunk_window = remote_health
                .as_ref()
                .and_then(|h| h.provider_timeout_sec)
                .map(|t| t.saturating_mul(2).saturating_add(60))
                .unwrap_or(0);
            let host_job_timeout = remote_health
                .as_ref()
                .and_then(|h| h.job_timeout_sec)
                .unwrap_or(0);
            let wait_timeout = effective
                .machine
                .queue
                .job_timeout_sec
                .max(host_chunk_window)
                .max(host_job_timeout);

            match remote::submit_and_wait(
                server_url,
                &token,
                &remote_req,
                wait_timeout,
                opts.quiet,
            )
            .await
            {
                Ok(r) => batch_reports.push(r),
                Err(err) if !batch_reports.is_empty() => {
                    if !opts.quiet {
                        eprintln!(
                            "[crux] Batch {}/{} failed ({err}) — preserving completed batches...",
                            bi + 1,
                            total_batches
                        );
                    }
                    skipped_notes.push(Finding {
                        id: "CRUX-BATCH-SKIP".to_string(),
                        severity: Severity::P3,
                        source: FindingSource::Static,
                        category: FindingCategory::Bug,
                        file: batch_scope,
                        line: None,
                        title: format!("Batch {}/{total_batches} skipped", bi + 1),
                        description: format!("Batch failed ({err}); partial results preserved."),
                        fix_suggestion: "Re-run the skipped scope or check `crux doctor`.".to_string(),
                        evidence: None,
                    });
                }
                Err(err) => return Err(err),
            }
        }

        let mut report = if batch_reports.len() == 1 && skipped_notes.is_empty() {
            batch_reports.remove(0)
        } else {
            let mut all_static = static_findings.clone();
            all_static.extend(skipped_notes);
            merge_batch_reports(batch_reports, &target_scope, &all_static)
        };

        // Client runs 0-Token Stack Post-Filter + Receipt Verifier against real local files.
        if !opts.quiet {
            eprintln!("[crux remote] Verifying receipts locally (0-token)...");
        }
        let suppressed = crate::core::stack::post_filter_findings(&mut report.findings, &stack_manifest);
        let v_summary = verify_receipts(&project_root, &mut report.findings, &mut report.test_cases);
        crate::core::orchestrator::finalize_findings(&mut report.findings);
        if !opts.quiet && (suppressed > 0 || v_summary.dropped_hallucinated_count > 0) {
            eprintln!(
                "[crux] Precision Guard: suppressed {suppressed} stack-incompatible FP(s), dropped {} hallucinated finding(s).",
                v_summary.dropped_hallucinated_count
            );
        }

        let markdown = MarkdownReporter.render(&report);
        let saved = write_isolated_report(
            &effective.reports_dir,
            &project_root,
            &report,
            &markdown,
            opts.ephemeral,
            effective.machine.queue.retention_days,
        )?;
        (report, markdown, saved)
    } else {
        // 3. Local Mode (Fair Auto-Batching when > max_chunks_per_job)
        let queue_opt = if opts.ephemeral {
            None
        } else {
            Some(QueueManager::open(
                &effective.db_path,
                effective.machine.queue.clone(),
            )?)
        };

        let total_batches = batches.len().max(1);
        if total_batches > 1 && !opts.quiet {
            eprintln!(
                "[crux] Auto-Batching locally: {} chunk(s) -> {} batch(es) (<= {} chunks/batch).",
                plan.len(),
                total_batches,
                batch_chunk_cap
            );
        }

        let mut batch_reports = Vec::new();
        for (bi, batch) in batches.into_iter().enumerate() {
            let batch_scope = if total_batches > 1 {
                format!("{target_scope} [batch {}/{total_batches}]", bi + 1)
            } else {
                target_scope.clone()
            };
            let batch_raw_code: usize = batch.nodes.iter().map(|n| n.estimated_tokens).sum();
            let batch_total_code: usize = batch.nodes.iter().map(|n| n.estimated_tokens).sum();
            let batch_graph = DependencyGraph {
                nodes: batch.nodes,
                raw_code_tokens: batch_raw_code,
                total_code_tokens: batch_total_code,
                redactions_count: 0,
                skipped_files: 0,
                diff_source: None,
                enclosing_overflow: graph.enclosing_overflow.clone(),
            };
            let batch_static = if bi == 0 { static_findings.clone() } else { Vec::new() };
            let actual_chunks = plan_micro_tasks(
                &brief,
                &invariants,
                &batch_static,
                &batch_graph,
                opts.focus,
                budget,
            )
            .len()
            .max(1);
            let job_id = if let Some(ref qm) = queue_opt {
                let outcome = qm.enqueue(&NewJobRequest {
                    project_id: project_id.clone(),
                    actor: actor.name.clone(),
                    project_name: project_name.clone(),
                    target: batch_scope.clone(),
                    total_chunks: actual_chunks,
                })?;
                outcome.ticket().job_id.clone()
            } else {
                generate_ephemeral_id(&project_id, &batch_scope)
            };

            let out = execute_scan_job(
                ScanJobSpec {
                    job_id,
                    project_id: project_id.clone(),
                    project_name: project_name.clone(),
                    actor: actor.name.clone(),
                    target_scope: batch_scope,
                    focus: opts.focus,
                    route: opts.route,
                    ephemeral: opts.ephemeral || total_batches > 1,
                    quiet: opts.quiet,
                    brief: brief.clone(),
                    graph: batch_graph,
                    static_findings: batch_static,
                    verify_root: Some(project_root.clone()),
                    report_root: project_root.clone(),
                    cancel_on_ctrl_c: true,
                },
                &effective,
                queue_opt.as_ref(),
            )
            .await?;
            let was_interrupted = out
                .report
                .findings
                .iter()
                .any(|f| f.id == "CRUX-PARTIAL");
            batch_reports.push(out.report);
            if was_interrupted {
                break;
            }
        }

        if total_batches == 1 {
            let report = batch_reports.remove(0);
            let markdown = MarkdownReporter.render(&report);
            let saved = write_isolated_report(
                &effective.reports_dir,
                &project_root,
                &report,
                &markdown,
                opts.ephemeral,
                effective.machine.queue.retention_days,
            )?;
            (report, markdown, saved)
        } else {
            let merged = merge_batch_reports(batch_reports, &target_scope, &static_findings);
            let markdown = MarkdownReporter.render(&merged);
            let saved = write_isolated_report(
                &effective.reports_dir,
                &project_root,
                &merged,
                &markdown,
                opts.ephemeral,
                effective.machine.queue.retention_days,
            )?;
            (merged, markdown, saved)
        }
    };

    let primary_saved_path = saved.as_ref().map(|s| match opts.format {
        ReportFormat::Json => s.json_path.as_path(),
        ReportFormat::Md => s.markdown_path.as_path(),
    });

    if opts.ephemeral {
        let rendered = match opts.format {
            ReportFormat::Json => serde_json::to_string_pretty(&report)?,
            ReportFormat::Md => markdown,
        };
        if opts.quiet {
            print!("{rendered}");
        } else {
            print_neofetch_summary(&report, primary_saved_path, opts.quiet);
            println!("{rendered}");
        }
    } else {
        print_neofetch_summary(&report, primary_saved_path, opts.quiet);
    }

    if let Some(threshold) = opts.fail_on {
        let count = count_findings_at_or_above(&report.findings, threshold);
        if count > 0 {
            bail!(
                "CI Gate (--fail-on {:?}): found {count} finding(s) at or above threshold.",
                threshold
            );
        }
    }

    Ok(())
}

pub fn count_findings_at_or_above(findings: &[Finding], threshold: FailOnSeverity) -> usize {
    let max_sev = match threshold {
        FailOnSeverity::P0 => Severity::P0,
        FailOnSeverity::P1 => Severity::P1,
        FailOnSeverity::P2 => Severity::P2,
    };
    findings.iter().filter(|f| f.severity <= max_sev).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_on_gate_triggers_at_or_above_severity() {
        let make = |sev: Severity| Finding {
            id: "SEC-001".into(),
            severity: sev,
            source: FindingSource::Ai,
            category: FindingCategory::Security,
            file: "a.rs".into(),
            line: Some(1),
            title: "t".into(),
            description: "d".into(),
            fix_suggestion: "f".into(),
            evidence: None,
        };
        let list = vec![make(Severity::P1), make(Severity::P2), make(Severity::P3)];
        assert_eq!(count_findings_at_or_above(&list, FailOnSeverity::P0), 0);
        assert_eq!(count_findings_at_or_above(&list, FailOnSeverity::P1), 1);
        assert_eq!(count_findings_at_or_above(&list, FailOnSeverity::P2), 2);
    }
}

fn generate_ephemeral_id(project_id: &str, scope: &str) -> String {
    let seed = format!(
        "{project_id}:{scope}:{}",
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let digest = Sha256::digest(seed.as_bytes());
    format!("{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2])
}

