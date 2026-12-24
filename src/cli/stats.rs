use std::path::PathBuf;

use anyhow::{bail, Result};
use chrono::Utc;
use owo_colors::OwoColorize;

use crate::cli::remote;
use crate::config::load_effective_for_root;
use crate::config::machine::resolve_client_token;
use crate::identity::{compute_project_id, resolve_actor};
use crate::queue::feedback::ModelPrecisionRow;
use crate::queue::model::ModelBenchmarkRow;
use crate::queue::QueueManager;

pub struct StatsOptions {
    pub me: bool,
    pub leaderboard: bool,
    pub models: bool,
    pub days: String,
    pub all: bool,
    pub quiet: bool,
    pub actor: Option<String>,
    pub root: Option<PathBuf>,
}

pub async fn execute(opts: StatsOptions) -> Result<()> {
    let (project_root, effective) = load_effective_for_root(opts.root)?;
    let project_id = compute_project_id(&project_root);
    let current_actor = resolve_actor(opts.actor.as_deref(), &project_root, &effective.project);
    let since_ms = parse_days_since_ms(&opts.days)?;
    let scope = if opts.all { None } else { Some(project_id.as_str()) };
    let scope_label = if opts.all { "All Projects" } else { project_id.as_str() };
    let show_leaderboard = opts.leaderboard && !opts.me && !opts.models;

    if opts.models {
        let benchmarks = if let Some(ref server_url) = effective.machine.server_url {
            let token = resolve_client_token(&effective.machine.server)?;
            remote::fetch_remote_stats(
                server_url,
                &token,
                scope,
                &current_actor.name,
                since_ms,
                false,
                true,
                opts.all,
            )
            .await?
            .model_benchmarks
        } else {
            let qm = QueueManager::open(&effective.db_path, effective.machine.queue.clone())?;
            qm.get_model_benchmarks(scope, since_ms)?
        };
        print_model_benchmarks(&benchmarks, scope_label, &opts.days, opts.quiet);
        return Ok(());
    }

    let (actor_stats, leaderboard, precision, show_names) =
        if let Some(ref server_url) = effective.machine.server_url {
            let token = resolve_client_token(&effective.machine.server)?;
            let resp = remote::fetch_remote_stats(
                server_url,
                &token,
                scope,
                &current_actor.name,
                since_ms,
                show_leaderboard,
                false,
                opts.all,
            )
            .await?;
            (
                resp.actor_stats.unwrap_or_else(|| crate::queue::model::ActorStatsRow {
                    actor: current_actor.name.clone(),
                    ..Default::default()
                }),
                resp.leaderboard,
                resp.model_precision,
                true, // Server already anonymizes teammate names when `show_actor_names = false`.
            )
        } else {
            let qm = QueueManager::open(&effective.db_path, effective.machine.queue.clone())?;
            let stats = qm.get_actor_stats(scope, &current_actor.name, since_ms)?;
            let board = if show_leaderboard {
                qm.get_leaderboard(scope, since_ms)?
            } else {
                Vec::new()
            };
            let prec = qm.get_model_precision(scope, since_ms).unwrap_or_default();
            (stats, board, prec, qm.show_actor_names())
        };

    if show_leaderboard {
        if opts.quiet {
            for (idx, row) in leaderboard.iter().enumerate() {
                let name = display_actor_name(&row.actor, &current_actor.name, show_names, idx + 1);
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    idx + 1,
                    name,
                    row.jobs_count,
                    row.raw_context_tokens,
                    row.distill_saved_tokens,
                    row.estimated_cloud_tokens_saved
                );
            }
            return Ok(());
        }

        println!(
            "{}",
            format!("CRUX Token Savings Leaderboard ({scope_label}, window: {})", opts.days)
                .bold()
                .cyan()
        );
        if leaderboard.is_empty() {
            println!("  No completed scans recorded in this window yet.");
        } else {
            println!(
                "  {:<4} {:<16} {:>6} {:>10} {:>14} {:>14}",
                "Rank", "Actor", "Jobs", "Raw Tok", "Distill Saved", "Cloud Saved"
            );
            println!("  {}", "-".repeat(70));
            for (idx, row) in leaderboard.iter().enumerate() {
                let name = display_actor_name(&row.actor, &current_actor.name, show_names, idx + 1);
                println!(
                    "  #{:<3} {:<16} {:>6} {:>10} {:>14} {:>14}",
                    idx + 1,
                    name,
                    row.jobs_count,
                    row.raw_context_tokens,
                    row.distill_saved_tokens,
                    row.estimated_cloud_tokens_saved.to_string().green()
                );
            }
        }
        print_model_precision(&precision);
        return Ok(());
    }

    if opts.quiet {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            actor_stats.actor,
            actor_stats.jobs_count,
            actor_stats.raw_context_tokens,
            actor_stats.prompt_tokens,
            actor_stats.completion_tokens,
            actor_stats.distill_saved_tokens,
            actor_stats.estimated_cloud_tokens_saved
        );
        return Ok(());
    }

    println!(
        "{}",
        format!("CRUX Token Ledger ({scope_label}, window: {})", opts.days)
            .bold()
            .cyan()
    );
    println!("  Actor              : {}", actor_stats.actor);
    println!("  Completed Scans    : {}", actor_stats.jobs_count);
    println!("  Raw Context Tokens : {}", actor_stats.raw_context_tokens);
    println!("  Prompt Tokens Used : {}", actor_stats.prompt_tokens);
    println!("  Completion Tokens  : {}", actor_stats.completion_tokens);
    println!(
        "  Distill Saved      : {}",
        actor_stats.distill_saved_tokens.to_string().green().bold()
    );
    println!(
        "  Est. Cloud Saved   : {}",
        actor_stats.estimated_cloud_tokens_saved.to_string().green().bold()
    );
    print_model_precision(&precision);

    Ok(())
}

fn print_model_precision(rows: &[ModelPrecisionRow]) {
    if rows.is_empty() {
        return;
    }
    println!();
    println!("{}", "Model Precision (from Team Feedback)".bold().cyan());
    println!(
        "  {:<24} {:>6} {:>6} {:>8} {:>10}",
        "Model", "Valid", "FP", "Wontfix", "Precision"
    );
    println!("  {}", "-".repeat(60));
    for r in rows {
        println!(
            "  {:<24} {:>6} {:>6} {:>8} {:>9.1}%",
            r.model, r.valid_count, r.fp_count, r.wontfix_count, r.precision_pct
        );
    }
}

fn print_model_benchmarks(
    rows: &[ModelBenchmarkRow],
    scope_label: &str,
    window: &str,
    quiet: bool,
) {
    if quiet {
        for r in rows {
            let prec = r
                .precision_pct
                .map(|p| format!("{p:.1}%"))
                .unwrap_or_else(|| "-".to_string());
            println!(
                "{}\t{}\t{}\t{:.1}\t{}\t{}\t{}\t{}\t{}\t{}",
                r.model,
                r.provider_mode,
                r.runs,
                r.avg_duration_sec,
                r.avg_prompt_tokens,
                r.avg_completion_tokens,
                r.valid_count,
                r.fp_count,
                r.wontfix_count,
                prec
            );
        }
        return;
    }

    println!(
        "{}",
        format!("CRUX Model Benchmark ({scope_label}, window: {window})")
            .bold()
            .cyan()
    );
    if rows.is_empty() {
        println!("  No completed scans or feedback recorded in this window yet.");
        return;
    }
    println!(
        "  {:<26} {:<7} {:>4} {:>8} {:>16} {:>6} {:>4} {:>8} {:>10}",
        "Model", "Mode", "Runs", "Avg Sec", "Avg Tok(In/Out)", "Valid", "FP", "Wontfix", "Precision"
    );
    println!("  {}", "-".repeat(98));
    for r in rows {
        let tok_text = format!("{} / {}", r.avg_prompt_tokens, r.avg_completion_tokens);
        let prec_text = r
            .precision_pct
            .map(|p| format!("{p:>9.1}%"))
            .unwrap_or_else(|| format!("{:>10}", "-"));
        println!(
            "  {:<26} {:<7} {:>4} {:>7.1}s {:>16} {:>6} {:>4} {:>8} {}",
            r.model,
            r.provider_mode,
            r.runs,
            r.avg_duration_sec,
            tok_text,
            r.valid_count,
            r.fp_count,
            r.wontfix_count,
            prec_text
        );
    }
}

pub fn parse_days_since_ms(days_arg: &str) -> Result<Option<i64>> {
    let trimmed = days_arg.trim().to_ascii_lowercase();
    if trimmed == "all" {
        return Ok(None);
    }
    let days: u64 = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid `--days` value '{}': expected 7, 30, positive integer, or 'all'", days_arg))?;
    if days == 0 {
        bail!("Invalid `--days` value '0': must be at least 1 or 'all'");
    }
    let cutoff = Utc::now().timestamp_millis() - (days as i64 * 86_400 * 1000);
    Ok(Some(cutoff))
}

pub fn display_actor_name(actor: &str, current_actor: &str, show_names: bool, rank: usize) -> String {
    if show_names || actor == current_actor {
        actor.to_string()
    } else {
        format!("dev-{rank:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_days_window_and_anonymizes_leaderboard() {
        assert!(parse_days_since_ms("all").unwrap().is_none());
        assert!(parse_days_since_ms("7").unwrap().is_some());
        assert!(parse_days_since_ms("0").is_err());
        assert!(parse_days_since_ms("abc").is_err());

        assert_eq!(display_actor_name("alice", "bob", true, 1), "alice");
        assert_eq!(display_actor_name("alice", "bob", false, 1), "dev-01");
        assert_eq!(display_actor_name("bob", "bob", false, 2), "bob");
    }
}
