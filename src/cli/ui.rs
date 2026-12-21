use std::path::Path;

use owo_colors::OwoColorize;

use crate::reporters::model::{ScanReport, Severity};

const MASCOT_BRAILLE: &str = include_str!("../../assets/mascot.braille.txt");

/// Renders Neofetch-style CRUX mascot alongside scan metrics.
/// Strictly skipped when `quiet == true` and never invoked in MCP mode.
pub fn print_neofetch_summary(report: &ScanReport, saved_md: Option<&Path>, quiet: bool) {
    if quiet {
        return;
    }

    let p0 = count_severity(report, Severity::P0);
    let p1 = count_severity(report, Severity::P1);
    let p2 = count_severity(report, Severity::P2);
    let p3 = count_severity(report, Severity::P3);

    let report_display = match saved_md {
        Some(path) => path.display().to_string(),
        None => "(ephemeral — not written to disk)".to_string(),
    };

    let info_lines = vec![
        format!("{} {}", "CRUX".bold().cyan(), "DevSecOps Scan Complete".bold()),
        "----------------------------------------".to_string(),
        format!("{} {}", "Project  :".bold(), report.project_id),
        format!("{} {}", "Actor    :".bold(), report.actor),
        format!("{} {}", "Scope    :".bold(), report.target_scope),
        format!("{} {}", "Model    :".bold(), report.model),
        format!(
            "{} P0:{}  P1:{}  P2:{}  P3:{}",
            "Findings :".bold(),
            p0.to_string().red().bold(),
            p1.to_string().yellow().bold(),
            p2.to_string().cyan(),
            p3
        ),
        format!("{} {}", "Tests    :".bold(), report.test_cases.len()),
        format!(
            "{} {} used (distill saved {} | est. {} cloud saved)",
            "Tokens   :".bold(),
            report.token_stats.prompt_tokens,
            report.token_stats.distill_saved_tokens,
            report.token_stats.estimated_cloud_tokens_saved
        ),
        format!("{} {} ms", "Duration :".bold(), report.duration_ms),
        format!("{} {}", "Report   :".bold(), report_display),
    ];

    let mascot_lines: Vec<&str> = MASCOT_BRAILLE.lines().collect();
    let mascot_width = mascot_lines
        .iter()
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(30);
    let rows = mascot_lines.len().max(info_lines.len());
    let info_offset = mascot_lines.len().saturating_sub(info_lines.len()) / 2;

    println!();
    for idx in 0..rows {
        let left = mascot_lines.get(idx).copied().unwrap_or("");
        let pad = " ".repeat(mascot_width.saturating_sub(left.chars().count()));
        let right = idx
            .checked_sub(info_offset)
            .and_then(|i| info_lines.get(i))
            .map(String::as_str)
            .unwrap_or("");
        println!("  {}{pad}  {}", left.cyan(), right);
    }
    println!();
}

fn count_severity(report: &ScanReport, target: Severity) -> usize {
    report.findings.iter().filter(|f| f.severity == target).count()
}
