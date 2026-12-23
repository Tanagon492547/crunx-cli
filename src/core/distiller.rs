use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::config::project::ProjectConfig;
use crate::core::estimate_tokens;
use crate::core::redactor::Redactor;

const LOW_SIGNAL_HEADINGS: &[&str] = &[
    "session log",
    "changelog",
    "history",
    "completed milestones",
    "archive",
];

#[derive(Debug, Clone)]
pub struct DistilledBrief {
    pub content: String,
    pub raw_tokens: usize,
    pub estimated_tokens: usize,
    pub redactions_count: usize,
    pub sources_used: Vec<String>,
    pub truncated: bool,
}

/// Reads project `state_files`, drops historical logs, redacts sensitive values,
/// and trims cleanly to fit within `state_budget_tokens` (0-Token).
pub fn distill_state_files(
    project_root: &Path,
    project_cfg: &ProjectConfig,
) -> Result<DistilledBrief> {
    distill_state_files_with_extras(project_root, project_cfg, &[])
}

/// Extends `distill_state_files` with explicit `--spec` / `spec_files` documents (`UE-02` bounded)
/// and falls back to `AGENTS.md` / `README.md` when no default state docs exist.
pub fn distill_state_files_with_extras(
    project_root: &Path,
    project_cfg: &ProjectConfig,
    extra_specs: &[PathBuf],
) -> Result<DistilledBrief> {
    let canonical_root = fs::canonicalize(project_root)
        .with_context(|| format!("Invalid project root: {}", project_root.display()))?;
    let redactor = Redactor::new(&project_cfg.scanners.redact_patterns)?;
    let mut combined = String::new();
    let mut raw_tokens = 0usize;
    let mut sources_used = Vec::new();
    let mut seen_labels = std::collections::HashSet::new();

    for rel in &project_cfg.project.state_files {
        let full_path = canonical_root.join(rel);
        let Ok(raw) = fs::read_to_string(&full_path) else {
            continue;
        };
        append_doc(
            &mut combined,
            &mut raw_tokens,
            &mut sources_used,
            &mut seen_labels,
            rel.clone(),
            &raw,
        );
    }

    for spec in extra_specs {
        let candidate = if spec.is_absolute() {
            spec.clone()
        } else {
            canonical_root.join(spec)
        };
        let canon = fs::canonicalize(&candidate)
            .with_context(|| format!("Spec file not found: {}", spec.display()))?;
        if !canon.starts_with(&canonical_root) || !canon.is_file() {
            bail!(
                "ACCESS_DENIED (UE-02): --spec '{}' is outside project root or not a file.",
                spec.display()
            );
        }
        let raw = fs::read_to_string(&canon)
            .with_context(|| format!("Failed to read spec file: {}", spec.display()))?;
        let rel = canon
            .strip_prefix(&canonical_root)
            .unwrap_or(&canon)
            .to_string_lossy()
            .replace('\\', "/");
        append_doc(
            &mut combined,
            &mut raw_tokens,
            &mut sources_used,
            &mut seen_labels,
            rel,
            &raw,
        );
    }

    // Smart fallback when default state_files are absent and no --spec was passed.
    if sources_used.is_empty() {
        for fallback in [
            "AGENTS.md",
            "docs/plan.md",
            "docs/PLAN.md",
            "docs/architecture.md",
            "docs/ARCHITECTURE.md",
            "README.md",
        ] {
            let full_path = canonical_root.join(fallback);
            let Ok(raw) = fs::read_to_string(&full_path) else {
                continue;
            };
            append_doc(
                &mut combined,
                &mut raw_tokens,
                &mut sources_used,
                &mut seen_labels,
                fallback.to_string(),
                &raw,
            );
        }
    }

    let redacted = redactor.redact(&combined);
    let budget_tokens = project_cfg.project.state_budget_tokens.max(1);
    let (content, truncated) = trim_to_token_budget(&redacted.text, budget_tokens);
    let estimated_tokens = estimate_tokens(&content);

    Ok(DistilledBrief {
        content,
        raw_tokens,
        estimated_tokens,
        redactions_count: redacted.redactions_count,
        sources_used,
        truncated,
    })
}

fn append_doc(
    combined: &mut String,
    raw_tokens: &mut usize,
    sources_used: &mut Vec<String>,
    seen_labels: &mut std::collections::HashSet<String>,
    label: String,
    raw: &str,
) {
    if raw.trim().is_empty() || !seen_labels.insert(label.to_ascii_lowercase()) {
        return;
    }
    sources_used.push(label.clone());
    *raw_tokens += estimate_tokens(raw);
    let pruned = prune_historical_sections(raw);
    if !combined.is_empty() {
        combined.push_str("\n---\n");
    }
    combined.push_str(&format!("# Source: {label}\n"));
    combined.push_str(pruned.trim());
    combined.push('\n');
}

fn prune_historical_sections(markdown: &str) -> String {
    let mut out = String::with_capacity(markdown.len());
    let mut skipping = false;

    for line in markdown.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            let lower = heading.to_ascii_lowercase();
            skipping = LOW_SIGNAL_HEADINGS.iter().any(|kw| lower.contains(kw));
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }

    out
}

fn trim_to_token_budget(text: &str, max_tokens: usize) -> (String, bool) {
    if estimate_tokens(text) <= max_tokens {
        return (text.to_string(), false);
    }

    let suffix = "\n...[distilled to fit token budget]";
    let max_chars = max_tokens.saturating_mul(4);
    let suffix_chars = suffix.chars().count();
    let target_chars = max_chars.saturating_sub(suffix_chars);

    let mut acc = String::new();
    let mut used_chars = 0usize;

    for line in text.lines() {
        let line_chars = line.chars().count() + 1;
        if used_chars + line_chars > target_chars {
            break;
        }
        acc.push_str(line);
        acc.push('\n');
        used_chars += line_chars;
    }

    if acc.is_empty() && target_chars > 0 {
        acc = text.chars().take(target_chars).collect();
    }

    let trimmed = format!("{}{}", acc.trim_end(), suffix);
    (trimmed, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn distills_mock_project_state_within_budget_without_leaks() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("docs-state-work");
        fs::create_dir_all(&state_dir).unwrap();

        let huge_log = (0..120)
            .map(|i| format!("- 2026-10-{i:02}: Old milestone item with noise"))
            .collect::<Vec<_>>()
            .join("\n");

        let mock_state = format!(
            "# PROJECT-STATE\n\
## Current Stage\n\
- Active: Phase 1 Step 1.3\n\
- Server: 10.20.30.40 path C:\\Users\\demo\\secret.env\n\
- Drive: fileId: `abc123456789XYZ`\n\
- Token: sk-test-9999888877776666\n\
\n\
## Session Log\n\
{huge_log}\n\
\n\
## Checklist\n\
- [ ] Finish distiller\n"
        );
        fs::write(state_dir.join("PROJECT-STATE.md"), mock_state).unwrap();

        let mut cfg = ProjectConfig::default();
        cfg.project.state_budget_tokens = 120;

        let brief = distill_state_files(dir.path(), &cfg).unwrap();
        assert_eq!(brief.sources_used, vec!["docs-state-work/PROJECT-STATE.md"]);
        assert!(brief.estimated_tokens <= 120);
        assert!(brief.redactions_count >= 4);
        assert!(!brief.content.contains("10.20.30.40"));
        assert!(!brief.content.contains("C:\\Users\\demo"));
        assert!(!brief.content.contains("abc123456789XYZ"));
        assert!(!brief.content.contains("sk-test-9999888877776666"));
        assert!(!brief.content.contains("Old milestone item"));
        assert!(brief.content.contains("Finish distiller"));
    }

    #[test]
    fn distills_extra_spec_files_and_blocks_escape() {
        let outer = tempdir().unwrap();
        let outside = outer.path().join("outside.md");
        fs::write(&outside, "# Secret outside\n").unwrap();

        let repo = outer.path().join("repo");
        fs::create_dir_all(repo.join("docs")).unwrap();
        fs::write(repo.join("docs/flow.md"), "# Payment Flow\n- Must verify webhook signature.\n").unwrap();

        let cfg = ProjectConfig::default();
        let brief = distill_state_files_with_extras(&repo, &cfg, &[PathBuf::from("docs/flow.md")]).unwrap();
        assert_eq!(brief.sources_used, vec!["docs/flow.md"]);
        assert!(brief.content.contains("Must verify webhook signature"));

        let err = distill_state_files_with_extras(&repo, &cfg, &[PathBuf::from("../outside.md")]).unwrap_err();
        assert!(err.to_string().contains("UE-02"));
    }

    #[test]
    fn falls_back_to_agents_and_readme_when_default_state_files_missing() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("AGENTS.md"), "# Agent Rules\n- Never skip auth.\n").unwrap();
        fs::write(dir.path().join("README.md"), "# App\n- Handles orders.\n").unwrap();

        let brief = distill_state_files(dir.path(), &ProjectConfig::default()).unwrap();
        assert_eq!(brief.sources_used, vec!["AGENTS.md", "README.md"]);
        assert!(brief.content.contains("Never skip auth"));
        assert!(brief.content.contains("Handles orders"));
    }

    #[test]
    fn auto_detects_docs_plan_md_and_architecture_in_fallback() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("docs")).unwrap();
        fs::write(
            dir.path().join("docs/plan.md"),
            "# Auth Plan\n- Uses HTTP-only session cookie.\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("docs/architecture.md"),
            "# Architecture\n- Next.js App Router + API routes.\n",
        )
        .unwrap();

        let brief = distill_state_files(dir.path(), &ProjectConfig::default()).unwrap();
        assert_eq!(brief.sources_used, vec!["docs/plan.md", "docs/architecture.md"]);
        assert!(brief.content.contains("HTTP-only session cookie"));
        assert!(brief.content.contains("Next.js App Router"));
    }
}
