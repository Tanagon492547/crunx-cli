use owo_colors::OwoColorize;

use crate::core::distiller::DistilledBrief;
use crate::core::drift::DriftStatus;
use crate::core::graph::DependencyGraph;
use crate::core::orchestrator::MicroTaskPlan;
use super::ScanOptions;

#[allow(clippy::too_many_arguments)]
pub(super) fn print_dry_run_summary(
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
    batch_count: usize,
    batch_chunk_cap: usize,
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
    if let Some(ref src) = graph.diff_source {
        println!("  Diff Scope : {}", src);
    }
    println!(
        "  Micro-Tasks: {} planned [{}]",
        plan.len(),
        task_labels.join(", ")
    );
    if batch_count > 1 {
        println!(
            "  Batches    : {} fair batch(es) (<= {} chunks/batch)",
            batch_count, batch_chunk_cap
        );
    }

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
