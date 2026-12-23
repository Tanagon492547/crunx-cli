use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use ignore::WalkBuilder;

use super::is_ignored_by_patterns;

pub(super) fn discover_hop0_files(
    canonical_root: &Path,
    target: Option<&Path>,
    diff_only: bool,
    diff_base: Option<&str>,
    ignore_patterns: &[String],
) -> Result<(Vec<PathBuf>, Option<String>)> {
    let target_filter = match target {
        Some(t) => {
            let resolved = if t.is_absolute() {
                t.to_path_buf()
            } else {
                canonical_root.join(t)
            };
            let canon_target = fs::canonicalize(&resolved)
                .with_context(|| format!("Target path not found: {}", resolved.display()))?;
            // Strict root boundary check (UE-02).
            if !canon_target.starts_with(canonical_root) {
                bail!(
                    "ACCESS_DENIED (UE-02): target '{}' is outside project root '{}'",
                    canon_target.display(),
                    canonical_root.display()
                );
            }
            Some(canon_target)
        }
        None => None,
    };

    if diff_only {
        return discover_git_diff_files_smart(
            canonical_root,
            target_filter.as_deref(),
            diff_base,
            ignore_patterns,
        );
    }

    let canon_target = target_filter.unwrap_or_else(|| canonical_root.to_path_buf());
    if canon_target.is_file() {
        return Ok((vec![canon_target], None));
    }

    let mut files = Vec::new();
    let walker = WalkBuilder::new(&canon_target)
        .standard_filters(true)
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if !path.is_file() || !crate::core::skeleton::is_scannable_source_file(path) {
            continue;
        }
        if let Ok(canon) = fs::canonicalize(path) {
            if canon.starts_with(canonical_root)
                && !is_ignored_by_patterns(&canon, canonical_root, ignore_patterns)
            {
                files.push(canon);
            }
        }
    }

    files.sort();
    Ok((files, None))
}

fn discover_git_diff_files_smart(
    canonical_root: &Path,
    target_filter: Option<&Path>,
    diff_base: Option<&str>,
    ignore_patterns: &[String],
) -> Result<(Vec<PathBuf>, Option<String>)> {
    let mut candidates = collect_uncommitted_and_untracked(canonical_root);
    let mut diff_source: Option<String> = None;

    if let Some(base_ref) = diff_base.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.extend(git_diff_against_ref(canonical_root, base_ref));
        diff_source = Some(format!("diff vs {base_ref}"));
    }

    let mut files = filter_diff_candidates(canonical_root, &candidates, target_filter, ignore_patterns);
    if !files.is_empty() || diff_base.is_some() {
        return Ok((files, diff_source.or_else(|| Some("working tree".to_string()))));
    }

    // Working tree clean: automatically compare current branch HEAD against common base branches.
    let head_sha = git_rev_parse(canonical_root, "HEAD");
    for base_ref in [
        "origin/main",
        "main",
        "origin/master",
        "master",
        "origin/develop",
        "develop",
    ] {
        let Some(ref_sha) = git_rev_parse(canonical_root, base_ref) else {
            continue;
        };
        if head_sha.as_deref() == Some(ref_sha.as_str()) {
            continue;
        }
        let branch_candidates = git_diff_against_ref(canonical_root, base_ref);
        files = filter_diff_candidates(
            canonical_root,
            &branch_candidates,
            target_filter,
            ignore_patterns,
        );
        if !files.is_empty() {
            return Ok((files, Some(format!("branch diff vs {base_ref}"))));
        }
    }

    Ok((Vec::new(), Some("working tree (no changes)".to_string())))
}

fn collect_uncommitted_and_untracked(canonical_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let diff = Command::new("git")
        .arg("-C")
        .arg(canonical_root)
        .args(["diff", "--name-only", "HEAD"])
        .output();

    match diff {
        Ok(res) if res.status.success() => {
            out.extend(
                String::from_utf8_lossy(&res.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            );
            if let Ok(untracked) = Command::new("git")
                .arg("-C")
                .arg(canonical_root)
                .args(["ls-files", "--others", "--exclude-standard"])
                .output()
            {
                if untracked.status.success() {
                    out.extend(
                        String::from_utf8_lossy(&untracked.stdout)
                            .lines()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string),
                    );
                }
            }
        }
        _ => {
            // Unborn repo fallback: inspect working tree via `git status --porcelain`.
            if let Ok(status) = Command::new("git")
                .arg("-C")
                .arg(canonical_root)
                .args(["status", "--porcelain"])
                .output()
            {
                out.extend(
                    String::from_utf8_lossy(&status.stdout)
                        .lines()
                        .filter_map(|line| line.get(3..))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                );
            }
        }
    }
    out
}

fn git_rev_parse(canonical_root: &Path, git_ref: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(canonical_root)
        .args(["rev-parse", "--verify", "--quiet", git_ref])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sha.is_empty() { None } else { Some(sha) }
}

fn git_diff_against_ref(canonical_root: &Path, base_ref: &str) -> Vec<String> {
    let spec = format!("{base_ref}...HEAD");
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(canonical_root)
        .args(["diff", "--name-only", &spec])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn filter_diff_candidates(
    canonical_root: &Path,
    raw_lines: &[String],
    target_filter: Option<&Path>,
    ignore_patterns: &[String],
) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    for rel in raw_lines {
        let candidate = canonical_root.join(rel);
        if let Ok(canon) = fs::canonicalize(candidate) {
            if canon.is_file()
                && canon.starts_with(canonical_root)
                && crate::core::skeleton::is_scannable_source_file(&canon)
                && !is_ignored_by_patterns(&canon, canonical_root, ignore_patterns)
                && target_filter.is_none_or(|tf| canon == tf || canon.starts_with(tf))
                && seen.insert(canon.clone())
            {
                files.push(canon);
            }
        }
    }
    files.sort();
    files
}

