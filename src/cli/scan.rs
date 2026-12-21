use std::path::PathBuf;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use owo_colors::OwoColorize;
use sha2::{Digest, Sha256};

use crate::cli::ui::print_neofetch_summary;
use crate::cli::{ReportFormat, ScanFocus};
use crate::config::load_effective_for_root;
use crate::core::distiller::{distill_state_files, DistilledBrief};
use crate::core::drift::{check_state_drift, DriftStatus};
use crate::core::graph::{build_dependency_graph, DependencyGraph};
use crate::core::invariants::{extract_invariants, DEFAULT_INVARIANT_BUDGET_TOKENS};
use crate::core::orchestrator::{
    compute_token_stats, plan_micro_tasks, run_hybrid_scan, MicroTaskPlan, OrchestratorInput,
};
use crate::identity::{compute_project_id, resolve_actor};
use crate::providers::build_provider;
use crate::queue::model::NewJobRequest;
use crate::queue::QueueManager;
use crate::reporters::fs_guard::{ensure_safe_reports_dir, write_isolated_report};
use crate::reporters::markdown::MarkdownReporter;
use crate::reporters::model::ScanReport;
use crate::reporters::Reporter;
use crate::scanners::run_enabled_scanners_async;

pub struct ScanOptions {
    pub target: Option<PathBuf>,
    pub diff: bool,
    pub dry_run: bool,
    pub focus: ScanFocus,
    pub format: ReportFormat,
    pub ephemeral: bool,
    pub quiet: bool,
    pub actor: Option<String>,
    pub root: Option<PathBuf>,
}

pub async fn execute(opts: ScanOptions) -> Result<()> {
    let started = Instant::now();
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
        print_dry_run_summary(
            &opts,
            &project_id,
            &actor.name,
            &format!("{:?}", actor.source),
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

    // 1. 0-Token Static & CVE Scanners First (gracefully skipped if unavailable/offline)
    let static_target = opts
        .target
        .as_ref()
        .map(|p| if p.is_absolute() { p.clone() } else { project_root.join(p) })
        .unwrap_or_else(|| project_root.clone());
    let static_batch = run_enabled_scanners_async(&static_target, &effective.project.scanners).await;
    let static_findings = static_batch.all_findings();

    // 2. Resolve LLM provider via routing config
    let provider_key = &effective.machine.routing.scan;
    let provider_cfg = effective
        .machine
        .providers
        .get(provider_key)
        .with_context(|| format!("Routing provider '{provider_key}' not found in config.toml"))?;
    let is_cloud = provider_cfg.api_key_env.is_some();
    let provider = build_provider(provider_key, provider_cfg)?;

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

    // 3. Register job in SQLite FIFO queue for checkpointing & Token Ledger (unless --ephemeral)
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
        let guard = effective.build_resource_guard();
        let _ = qm.dequeue_next(&guard)?;
        outcome.ticket().job_id.clone()
    } else {
        generate_ephemeral_id(&project_id, &target_scope)
    };

    // 4. Execute Hybrid Micro-Tasking Orchestrator + 0-Token Receipt Verifier
    let orch_res = run_hybrid_scan(
        OrchestratorInput {
            project_root: &project_root,
            job_id: Some(&job_id),
            brief: &brief,
            graph: &graph,
            static_findings: &static_findings,
            focus: opts.focus,
            context_budget_tokens: budget,
            max_output_tokens: effective.machine.budget.max_output_tokens,
        },
        provider.as_ref(),
        queue_opt.as_ref(),
    )
    .await;

    let orch = match orch_res {
        Ok(out) => out,
        Err(err) => {
            if let Some(ref qm) = queue_opt {
                let _ = qm.mark_failed(&job_id, "provider_error");
            }
            return Err(err);
        }
    };

    let token_stats = compute_token_stats(
        &brief,
        &graph,
        orch.total_prompt_tokens,
        orch.total_completion_tokens,
        is_cloud,
    );
    let report = ScanReport {
        job_id: job_id.clone(),
        project_id,
        actor: actor.name,
        project_name,
        target_scope,
        model: orch.model,
        created_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        token_stats,
        findings: orch.findings,
        test_cases: orch.test_cases,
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

    if let Some(ref qm) = queue_opt {
        let _ = qm.record_token_usage(&job_id, &report.token_stats);
        let saved_str = saved
            .as_ref()
            .map(|s| s.markdown_path.to_string_lossy().into_owned());
        qm.mark_completed(&job_id, saved_str.as_deref())?;
    }

    if opts.ephemeral && opts.quiet {
        print!("{markdown}");
    } else {
        print_neofetch_summary(
            &report,
            saved.as_ref().map(|s| s.markdown_path.as_path()),
            opts.quiet,
        );
        if opts.ephemeral {
            println!("{markdown}");
        }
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
