use std::path::PathBuf;

use anyhow::{bail, Result};
use chrono::Utc;
use owo_colors::OwoColorize;

use crate::config::load_effective_for_root;
use crate::identity::{compute_project_id, resolve_actor};
use crate::queue::QueueManager;

pub struct StatsOptions {
    pub me: bool,
    pub leaderboard: bool,
    pub days: String,
    pub all: bool,
    pub quiet: bool,
    pub actor: Option<String>,
    pub root: Option<PathBuf>,
}

pub fn execute(opts: StatsOptions) -> Result<()> {
    let (project_root, effective) = load_effective_for_root(opts.root)?;
    let project_id = compute_project_id(&project_root);
    let current_actor = resolve_actor(opts.actor.as_deref(), &project_root, &effective.project);
    let qm = QueueManager::open(&effective.db_path, effective.machine.queue.clone())?;
    let since_ms = parse_days_since_ms(&opts.days)?;
    let scope = if opts.all { None } else { Some(project_id.as_str()) };
    let scope_label = if opts.all { "All Projects" } else { project_id.as_str() };

    if opts.leaderboard && !opts.me {
        let rows = qm.get_leaderboard(scope, since_ms)?;
        if opts.quiet {
            for (idx, row) in rows.iter().enumerate() {
                let name = display_actor_name(&row.actor, &current_actor.name, qm.show_actor_names(), idx + 1);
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
        if rows.is_empty() {
            println!("  No completed scans recorded in this window yet.");
            return Ok(());
        }
        println!(
            "  {:<4} {:<16} {:>6} {:>10} {:>14} {:>14}",
            "Rank", "Actor", "Jobs", "Raw Tok", "Distill Saved", "Cloud Saved"
        );
        println!("  {}", "-".repeat(70));
        for (idx, row) in rows.iter().enumerate() {
            let name = display_actor_name(&row.actor, &current_actor.name, qm.show_actor_names(), idx + 1);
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
        return Ok(());
    }

    let stats = qm.get_actor_stats(scope, &current_actor.name, since_ms)?;
    if opts.quiet {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            stats.actor,
            stats.jobs_count,
            stats.raw_context_tokens,
            stats.prompt_tokens,
            stats.completion_tokens,
            stats.distill_saved_tokens,
            stats.estimated_cloud_tokens_saved
        );
        return Ok(());
    }

    println!(
        "{}",
        format!("CRUX Token Ledger ({scope_label}, window: {})", opts.days)
            .bold()
            .cyan()
    );
    println!("  Actor              : {}", stats.actor);
    println!("  Completed Scans    : {}", stats.jobs_count);
    println!("  Raw Context Tokens : {}", stats.raw_context_tokens);
    println!("  Prompt Tokens Used : {}", stats.prompt_tokens);
    println!("  Completion Tokens  : {}", stats.completion_tokens);
    println!(
        "  Distill Saved      : {}",
        stats.distill_saved_tokens.to_string().green().bold()
    );
    println!(
        "  Est. Cloud Saved   : {}",
        stats.estimated_cloud_tokens_saved.to_string().green().bold()
    );

    Ok(())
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
