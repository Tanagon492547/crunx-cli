use std::path::PathBuf;

use anyhow::{bail, Result};
use chrono::Utc;
use owo_colors::OwoColorize;
use sha2::{Digest, Sha256};

use crate::cli::remote;
use crate::cli::ui::print_neofetch_summary;
use crate::cli::{ReportFormat, ScanFocus};
use crate::config::load_effective_for_root;
use crate::config::machine::resolve_client_token;
use crate::core::distiller::{distill_state_files, DistilledBrief};
use crate::core::drift::{check_state_drift, DriftStatus};
use crate::core::graph::{build_dependency_graph, DependencyGraph};
use crate::core::invariants::{extract_invariants, DEFAULT_INVARIANT_BUDGET_TOKENS};
use crate::core::orchestrator::{plan_micro_tasks, MicroTaskPlan};
use crate::core::scan_job::{execute_scan_job, ScanJobSpec};
use crate::core::verifier::verify_receipts;
use crate::identity::{compute_project_id, resolve_actor};
use crate::providers::routing::{resolve_route, RoutingRole};
use crate::queue::model::NewJobRequest;
use crate::queue::QueueManager;
use crate::reporters::fs_guard::{ensure_safe_reports_dir, write_isolated_report};
use crate::reporters::markdown::MarkdownReporter;
use crate::reporters::Reporter;
use crate::scanners::run_enabled_scanners_async;
use crate::server::dto::{RemoteCodeNode, SubmitJobRequest};

pub struct ScanOptions {
    pub target: Option<PathBuf>,
    pub diff: bool,
    pub dry_run: bool,
    pub focus: ScanFocus,
    pub route: RoutingRole,
    pub format: ReportFormat,
    pub ephemeral: bool,
    pub quiet: bool,
    pub actor: Option<String>,
    pub root: Option<PathBuf>,
}

pub async fn execute(opts: ScanOptions) -> Result<()> {
    let (project_root, effective) = load_effective_for_root(opts.root.clone())?;

    if !opts.dry_run && !opts.ephemeral {
        ensure_safe_reports_dir(&effective.reports_dir, &project_root)?;
    }

    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(opts.actor.as_deref(), &project_root, &effective.project);
    let brief = distill_state_files(&project_root, &effective.project)?;
    let invariants = extract_invariants(&brief.content, DEFAULT_INVARIANT_BUDGET_TOKENS);
    let drift = check_state_drift(
        &project_root,
        &effective.project.project.state_files,
        effective.machine.mcp.stale_state_days,
    );
    let graph = build_dependency_graph(
        &project_root,
        opts.target.as_deref(),
        opts.diff,
        &effective.project,
    )?;

    let budget = effective.machine.budget.default_context_tokens;
    let plan = plan_micro_tasks(&brief, &invariants, &[], &graph, opts.focus, budget);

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
            budget,
            effective.machine.mcp.confirm_chunks_threshold,
        );
        return Ok(());
    }

    if graph.nodes.is_empty() {
        bail!("No supported source files matched the scan scope.");
    }

    if !opts.quiet {
        let route_label = match resolve_route(&effective.machine, opts.route) {
            Ok(r) => format!(
                "{} -> {} ({})",
                r.role.as_str(),
                r.provider_name,
                if r.is_cloud { "Cloud" } else { "Local" }
            ),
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
    let static_batch = run_enabled_scanners_async(&static_target, &effective.project.scanners).await;
    let static_findings = static_batch.all_findings();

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

    // 2. Remote Mode B: transmit ONLY redacted context (no `abs_path`) to `crux serve`
    let (report, markdown, saved) = if let Some(ref server_url) = effective.machine.server_url {
        let token = resolve_client_token(&effective.machine.server)?;
        let remote_req = SubmitJobRequest {
            project_id: project_id.clone(),
            actor: actor.name.clone(),
            project_name,
            target_scope,
            focus: opts.focus.as_str().to_string(),
            route: Some(opts.route.as_str().to_string()),
            ephemeral: opts.ephemeral,
            brief_content: brief.content,
            brief_raw_tokens: brief.raw_tokens,
            brief_tokens: brief.estimated_tokens,
            graph_raw_code_tokens: graph.raw_code_tokens,
            nodes: graph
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
            static_findings,
        };

        let mut report = remote::submit_and_wait(
            server_url,
            &token,
            &remote_req,
            effective.machine.queue.job_timeout_sec,
            opts.quiet,
        )
        .await?;

        // Client runs 0-Token Receipt Verifier against real local files.
        if !opts.quiet {
            eprintln!("[crux remote] Verifying receipts locally (0-token)...");
        }
        verify_receipts(&project_root, &mut report.findings, &mut report.test_cases);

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
        // 3. Local Mode: register job in SQLite FIFO queue & run shared executor
        let queue_opt = if opts.ephemeral {
            None
        } else {
            Some(QueueManager::open(
                &effective.db_path,
                effective.machine.queue.clone(),
            )?)
        };

        let job_id = if let Some(ref qm) = queue_opt {
            let outcome = qm.enqueue(&NewJobRequest {
                project_id: project_id.clone(),
                actor: actor.name.clone(),
                project_name: project_name.clone(),
                target: target_scope.clone(),
                total_chunks: plan.len().max(1),
            })?;
            outcome.ticket().job_id.clone()
        } else {
            generate_ephemeral_id(&project_id, &target_scope)
        };

        let out = execute_scan_job(
            ScanJobSpec {
                job_id,
                project_id,
                project_name,
                actor: actor.name,
                target_scope,
                focus: opts.focus,
                route: opts.route,
                ephemeral: opts.ephemeral,
                quiet: opts.quiet,
                brief,
                graph,
                static_findings,
                verify_root: Some(project_root.clone()),
                report_root: project_root,
            },
            &effective,
            queue_opt.as_ref(),
        )
        .await?;
        (out.report, out.markdown, out.saved)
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

    Ok(())
}

fn generate_ephemeral_id(project_id: &str, scope: &str) -> String {
    let seed = format!(
        "{project_id}:{scope}:{}",
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let digest = Sha256::digest(seed.as_bytes());
    format!("{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2])
}

#[allow(clippy::too_many_arguments)]
fn print_dry_run_summary(
    opts: &ScanOptions,
    project_id: &str,
    actor_name: &str,
    actor_source: &str,
    route_summary: &str,
    brief: &DistilledBrief,
    invariants_count: usize,
    drift_status: &DriftStatus,
    drift_advisory: Option<&str>,
    graph: &DependencyGraph,
    plan: &[MicroTaskPlan],
    budget: usize,
    confirm_threshold: usize,
) {
    if opts.quiet {
        return;
    }

    let raw_total = brief.raw_tokens + graph.raw_code_tokens;
    let total_tokens = brief.estimated_tokens + graph.total_code_tokens;
    let distill_saved = raw_total.saturating_sub(total_tokens);
    let task_labels: Vec<&str> = plan.iter().map(|t| t.kind.label()).collect();

    println!("{}", "CRUX Dry-Run (0 Token)".bold().cyan());
    println!("  Project ID : {}", project_id);
    println!("  Actor      : {} ({})", actor_name, actor_source);
    println!("  Route      : {}", route_summary);
    println!(
        "  Focus      : {:?} | Format: {:?} | Ephemeral: {}",
        opts.focus, opts.format, opts.ephemeral
    );
    println!(
        "  State Brief: {} tokens ({} sources, {} redactions, {} invariants)",
        brief.estimated_tokens,
        brief.sources_used.len(),
        brief.redactions_count,
        invariants_count
    );
    println!(
        "  Micro-Tasks: {} planned [{}]",
        plan.len(),
        task_labels.join(", ")
    );

    if let DriftStatus::Stale { .. } = drift_status {
        if let Some(msg) = drift_advisory {
            println!("  {} {}", "Drift (UE-05):".bold().yellow(), msg);
        }
    }

    println!(
        "  Files ({} total, {} skipped):",
        graph.nodes.len(),
        graph.skipped_files
    );
    for node in &graph.nodes {
        let kind = if node.is_skeleton { "skeleton" } else { "full" };
        println!(
            "    [Hop {} | {:<8}] {:<45} ~{} tokens",
            node.hop, kind, node.rel_path, node.estimated_tokens
        );
    }

    let budget_status = if total_tokens <= budget {
        format!(
            "{} / {} tokens (raw {} -> saved {} via distill/skeleton, WITHIN BUDGET)",
            total_tokens, budget, raw_total, distill_saved
        )
        .green()
        .to_string()
    } else {
        format!(
            "{} / {} tokens (raw {} -> saved {}, SPLIT INTO {} MICRO-TASKS)",
            total_tokens,
            budget,
            raw_total,
            distill_saved,
            plan.len()
        )
        .yellow()
        .to_string()
    };
    println!("  Token Est. : {}", budget_status);

    if plan.len() > confirm_threshold {
        println!(
            "  {} Planned {} micro-tasks exceeds threshold ({}). Consider `--diff` or narrowing target.",
            "Scope Warning (UE-03):".bold().yellow(),
            plan.len(),
            confirm_threshold
        );
    }
}
