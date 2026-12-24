use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;
use serde::{Deserialize, Serialize};

use crate::cli::feedback_export::FeedbackExportBundle;
use crate::fs_perm::{enforce_owner_only_dir, enforce_owner_only_file};
use crate::queue::feedback::ModelPrecisionRow;
use crate::reporters::fs_guard::ensure_safe_reports_dir;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FpPatternCount {
    pub pattern_key: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergedFeedbackSummary {
    pub bundles_merged: usize,
    pub skipped_files: usize,
    pub total_feedback: usize,
    pub duplicates_removed: usize,
    pub crux_versions: BTreeMap<String, usize>,
    pub model_precision: Vec<ModelPrecisionRow>,
    pub top_fp_patterns: Vec<FpPatternCount>,
}

pub fn execute_merge(
    dir: &Path,
    out_path: Option<PathBuf>,
    project_root: &Path,
    quiet: bool,
) -> Result<()> {
    if !dir.is_dir() {
        bail!("Merge directory does not exist: {}", dir.display());
    }
    let summary = merge_feedback_dir(dir)?;

    if quiet {
        println!(
            "bundles={}\tfeedback={}\tdupes={}\tskipped={}",
            summary.bundles_merged,
            summary.total_feedback,
            summary.duplicates_removed,
            summary.skipped_files
        );
        for r in &summary.model_precision {
            println!(
                "model\t{}\t{}\t{}\t{}\t{:.1}%",
                r.model, r.valid_count, r.fp_count, r.wontfix_count, r.precision_pct
            );
        }
    } else {
        println!("{}", "CRUX Merged Feedback Triage Summary".bold().cyan());
        println!(
            "  Bundles merged : {} (skipped: {})",
            summary.bundles_merged, summary.skipped_files
        );
        println!(
            "  Unique entries : {} (duplicates removed: {})",
            summary.total_feedback, summary.duplicates_removed
        );
        if !summary.crux_versions.is_empty() {
            let versions: Vec<String> = summary
                .crux_versions
                .iter()
                .map(|(v, c)| format!("v{v} ({c})"))
                .collect();
            println!("  CRUX versions  : {}", versions.join(", "));
        }
        if !summary.model_precision.is_empty() {
            println!();
            println!(
                "  {:<26} {:>6} {:>6} {:>8} {:>10}",
                "Model", "Valid", "FP", "Wontfix", "Precision"
            );
            println!("  {}", "-".repeat(62));
            for r in &summary.model_precision {
                println!(
                    "  {:<26} {:>6} {:>6} {:>8} {:>9.1}%",
                    r.model, r.valid_count, r.fp_count, r.wontfix_count, r.precision_pct
                );
            }
        }
        if !summary.top_fp_patterns.is_empty() {
            println!();
            println!("  Top FP Patterns:");
            for p in &summary.top_fp_patterns {
                println!("    - {:<36} ({}x)", p.pattern_key, p.count);
            }
        }
    }

    if let Some(out) = out_path {
        let final_out = if out.is_absolute() {
            out
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| project_root.to_path_buf())
                .join(out)
        };
        write_merged_safely(&final_out, project_root, &summary)?;
        if !quiet {
            println!("\n  Saved summary JSON to {}", final_out.display());
        }
    }
    Ok(())
}

pub fn merge_feedback_dir(dir: &Path) -> Result<MergedFeedbackSummary> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("Failed to read merge directory {}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("json")))
        .collect();
    paths.sort();

    let mut bundles_merged = 0usize;
    let mut skipped_files = 0usize;
    let mut duplicates_removed = 0usize;
    let mut seen: HashSet<String> = HashSet::new();
    let mut versions: BTreeMap<String, usize> = BTreeMap::new();
    let mut model_counts: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    let mut fp_patterns: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_feedback = 0usize;

    for path in paths {
        let Ok(raw) = fs::read_to_string(&path) else {
            skipped_files += 1;
            continue;
        };
        let Ok(bundle) = serde_json::from_str::<FeedbackExportBundle>(&raw) else {
            eprintln!(
                "[crux] Skipping non-feedback JSON file: {}",
                path.file_name().unwrap_or_default().to_string_lossy()
            );
            skipped_files += 1;
            continue;
        };

        bundles_merged += 1;
        *versions.entry(bundle.environment.crux_version).or_insert(0) += 1;

        for item in bundle.feedback {
            let dedupe_key = format!(
                "{}|{}|{}|{}|{}|{}",
                item.project_id.trim().to_ascii_lowercase(),
                item.job_id.as_deref().unwrap_or("").trim().to_ascii_lowercase(),
                item.finding_id.trim().to_ascii_lowercase(),
                item.actor.trim().to_ascii_lowercase(),
                item.verdict.trim().to_ascii_lowercase(),
                item.pattern_key.trim().to_ascii_lowercase(),
            );
            if !seen.insert(dedupe_key) {
                duplicates_removed += 1;
                continue;
            }
            total_feedback += 1;
            let model = item
                .model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string();
            let counts = model_counts.entry(model).or_insert((0, 0, 0));
            match item.verdict.trim().to_ascii_lowercase().as_str() {
                "valid" => counts.0 += 1,
                "fp" => {
                    counts.1 += 1;
                    let key = item.pattern_key.trim().to_ascii_lowercase();
                    if !key.is_empty() {
                        *fp_patterns.entry(key).or_insert(0) += 1;
                    }
                }
                "wontfix" => counts.2 += 1,
                _ => {}
            }
        }
    }

    let model_precision = model_counts
        .into_iter()
        .map(|(model, (valid, fp, wontfix))| {
            let denom = valid + fp;
            let precision_pct = if denom == 0 {
                0.0
            } else {
                (valid as f64 / denom as f64) * 100.0
            };
            ModelPrecisionRow {
                model,
                valid_count: valid,
                fp_count: fp,
                wontfix_count: wontfix,
                precision_pct,
            }
        })
        .collect();

    let mut top_fp_patterns: Vec<FpPatternCount> = fp_patterns
        .into_iter()
        .map(|(pattern_key, count)| FpPatternCount { pattern_key, count })
        .collect();
    top_fp_patterns.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.pattern_key.cmp(&b.pattern_key)));
    top_fp_patterns.truncate(15);

    Ok(MergedFeedbackSummary {
        bundles_merged,
        skipped_files,
        total_feedback,
        duplicates_removed,
        crux_versions: versions,
        model_precision,
        top_fp_patterns,
    })
}

fn write_merged_safely(
    final_path: &Path,
    project_root: &Path,
    summary: &MergedFeedbackSummary,
) -> Result<()> {
    let parent = final_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_reports_dir(parent, project_root)?;
    fs::create_dir_all(parent)?;
    enforce_owner_only_dir(parent);
    fs::write(final_path, serde_json::to_string_pretty(summary)?)?;
    enforce_owner_only_file(final_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::feedback_export::{ExportEnvironment, ExportedFeedbackItem};
    use std::process::Command;
    use tempfile::tempdir;

    fn sample_bundle(version: &str, items: Vec<ExportedFeedbackItem>) -> FeedbackExportBundle {
        FeedbackExportBundle {
            schema_version: 1,
            exported_at: "2026-12-24T00:00:00Z".to_string(),
            anonymized: true,
            scope: "all".to_string(),
            environment: ExportEnvironment {
                crux_version: version.to_string(),
                mode: "host_or_local".to_string(),
                os: "windows".to_string(),
                cpu_cores: 8,
                total_ram_mb: 16384,
                gpu_name: None,
                vram_total_mb: None,
                active_model: Some("qwen4:35b-a3b".to_string()),
                context_budget_tokens: 16384,
                enclosing_guard_cap: (10, 1400),
                scanners: BTreeMap::new(),
            },
            model_precision: Vec::new(),
            feedback: items,
            recent_jobs: Vec::new(),
        }
    }

    fn item(id: &str, verdict: &str, pattern: &str) -> ExportedFeedbackItem {
        ExportedFeedbackItem {
            id: 1,
            project_id: "proj-01".to_string(),
            job_id: Some("job-1".to_string()),
            finding_id: id.to_string(),
            model: Some("qwen4:35b-a3b".to_string()),
            actor: "dev-01".to_string(),
            verdict: verdict.to_string(),
            pattern_key: pattern.to_string(),
            reason: "reason".to_string(),
            scope: "project".to_string(),
            created_at: 1,
        }
    }

    #[test]
    fn merges_deduplicates_ranks_fp_and_enforces_ue06() {
        let dir = tempdir().unwrap();
        let b1 = sample_bundle("0.2.8", vec![item("SEC-001", "valid", "auth"), item("SEC-002", "fp", "proxy-ts")]);
        let b2 = sample_bundle("0.2.8", vec![item("SEC-002", "fp", "proxy-ts"), item("SEC-003", "fp", "proxy-ts")]);
        fs::write(dir.path().join("a.json"), serde_json::to_string(&b1).unwrap()).unwrap();
        fs::write(dir.path().join("b.json"), serde_json::to_string(&b2).unwrap()).unwrap();
        fs::write(dir.path().join("other.json"), r#"{"hello":"world"}"#).unwrap();

        let summary = merge_feedback_dir(dir.path()).unwrap();
        assert_eq!(summary.bundles_merged, 2);
        assert_eq!(summary.skipped_files, 1);
        assert_eq!(summary.total_feedback, 3);
        assert_eq!(summary.duplicates_removed, 1);
        assert_eq!(summary.top_fp_patterns[0], FpPatternCount { pattern_key: "proxy-ts".to_string(), count: 2 });
        assert_eq!(summary.model_precision[0].valid_count, 1);
        assert_eq!(summary.model_precision[0].fp_count, 2);

        let repo = dir.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        assert!(Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap().success());
        let err = write_merged_safely(&repo.join("merged.json"), &repo, &summary).unwrap_err();
        assert!(err.to_string().contains("UE-06"));
    }
}
