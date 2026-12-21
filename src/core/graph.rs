use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use ignore::WalkBuilder;

use crate::config::project::ProjectConfig;
use crate::core::estimate_tokens;
use crate::core::imports::resolve_local_imports;
use crate::core::redactor::Redactor;
use crate::core::skeleton::{extract_skeleton, SupportedLanguage};

const MAX_FILE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone)]
pub struct GraphNode {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub hop: usize,
    pub estimated_tokens: usize,
    pub content: String,
    pub is_skeleton: bool,
}

#[derive(Debug, Clone)]
pub struct DependencyGraph {
    pub nodes: Vec<GraphNode>,
    pub raw_code_tokens: usize,
    pub total_code_tokens: usize,
    pub redactions_count: usize,
    pub skipped_files: usize,
}

pub fn build_dependency_graph(
    project_root: &Path,
    target: Option<&Path>,
    diff_only: bool,
    project_cfg: &ProjectConfig,
) -> Result<DependencyGraph> {
    let canonical_root = fs::canonicalize(project_root)
        .with_context(|| format!("Invalid project root: {}", project_root.display()))?;
    let redactor = Redactor::new(&project_cfg.scanners.redact_patterns)?;
    let hop0_files = discover_hop0_files(&canonical_root, target, diff_only, &project_cfg.graph.ignore)?;

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for file in hop0_files {
        if visited.insert(file.clone()) {
            queue.push_back((file, 0usize));
        }
    }

    let max_hops = project_cfg.graph.max_hops;
    let mut nodes = Vec::new();
    let mut raw_code_tokens = 0usize;
    let mut total_code_tokens = 0usize;
    let mut redactions_count = 0usize;
    let mut skipped_files = 0usize;

    while let Some((abs_path, hop)) = queue.pop_front() {
        let Ok(meta) = fs::metadata(&abs_path) else {
            skipped_files += 1;
            continue;
        };
        if meta.len() > MAX_FILE_BYTES {
            skipped_files += 1;
            continue;
        }
        let Ok(raw_source) = fs::read_to_string(&abs_path) else {
            skipped_files += 1;
            continue;
        };

        if hop < max_hops {
            for dep in resolve_local_imports(&abs_path, &raw_source, &canonical_root) {
                if !is_ignored_by_patterns(&dep, &canonical_root, &project_cfg.graph.ignore)
                    && visited.insert(dep.clone())
                {
                    queue.push_back((dep, hop + 1));
                }
            }
        }

        raw_code_tokens += estimate_tokens(&raw_source);
        let is_skeleton = hop > 0;
        let selected_text = if is_skeleton {
            extract_skeleton(&abs_path, &raw_source)
        } else {
            raw_source
        };

        let redacted = redactor.redact(&selected_text);
        let tokens = estimate_tokens(&redacted.text);
        total_code_tokens += tokens;
        redactions_count += redacted.redactions_count;

        let rel_path = abs_path
            .strip_prefix(&canonical_root)
            .unwrap_or(&abs_path)
            .to_string_lossy()
            .replace('\\', "/");

        nodes.push(GraphNode {
            rel_path,
            abs_path,
            hop,
            estimated_tokens: tokens,
            content: redacted.text,
            is_skeleton,
        });
    }

    Ok(DependencyGraph {
        nodes,
        raw_code_tokens,
        total_code_tokens,
        redactions_count,
        skipped_files,
    })
}

fn discover_hop0_files(
    canonical_root: &Path,
    target: Option<&Path>,
    diff_only: bool,
    ignore_patterns: &[String],
) -> Result<Vec<PathBuf>> {
    if diff_only {
        return discover_git_diff_files(canonical_root, ignore_patterns);
    }

    let resolved_target = match target {
        Some(t) if t.is_absolute() => t.to_path_buf(),
        Some(t) => canonical_root.join(t),
        None => canonical_root.to_path_buf(),
    };

    let canon_target = fs::canonicalize(&resolved_target)
        .with_context(|| format!("Target path not found: {}", resolved_target.display()))?;

    // Strict root boundary check (UE-02).
    if !canon_target.starts_with(canonical_root) {
        bail!(
            "ACCESS_DENIED (UE-02): target '{}' is outside project root '{}'",
            canon_target.display(),
            canonical_root.display()
        );
    }

    if canon_target.is_file() {
        return Ok(vec![canon_target]);
    }

    let mut files = Vec::new();
    let walker = WalkBuilder::new(&canon_target)
        .standard_filters(true)
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if !path.is_file() || SupportedLanguage::from_path(path).is_none() {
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
    Ok(files)
}

fn discover_git_diff_files(canonical_root: &Path, ignore_patterns: &[String]) -> Result<Vec<PathBuf>> {
    let diff = Command::new("git")
        .arg("-C")
        .arg(canonical_root)
        .args(["diff", "--name-only", "HEAD"])
        .output();

    let raw_lines: Vec<String> = match diff {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => {
            // Unborn repo fallback: inspect working tree via `git status --porcelain`.
            let status = Command::new("git")
                .arg("-C")
                .arg(canonical_root)
                .args(["status", "--porcelain"])
                .output()
                .context("Failed to execute git status for --diff")?;
            String::from_utf8_lossy(&status.stdout)
                .lines()
                .filter_map(|line| line.get(3..))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        }
    };

    let mut files = Vec::new();
    for rel in raw_lines {
        let candidate = canonical_root.join(rel);
        if let Ok(canon) = fs::canonicalize(candidate) {
            if canon.is_file()
                && canon.starts_with(canonical_root)
                && !is_ignored_by_patterns(&canon, canonical_root, ignore_patterns)
            {
                files.push(canon);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn is_ignored_by_patterns(abs_path: &Path, canonical_root: &Path, patterns: &[String]) -> bool {
    let rel = abs_path
        .strip_prefix(canonical_root)
        .unwrap_or(abs_path)
        .to_string_lossy()
        .replace('\\', "/");

    patterns.iter().any(|pat| {
        let cleaned = pat.trim().trim_start_matches("**/").trim_end_matches("/**");
        if cleaned.is_empty() {
            return false;
        }
        if let Some(ext) = cleaned.strip_prefix('*') {
            rel.ends_with(ext)
        } else {
            rel == cleaned || rel.starts_with(&format!("{cleaned}/")) || rel.contains(&format!("/{cleaned}/"))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn traverses_hop0_full_and_hop1_skeleton_within_budget() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src");
        fs::create_dir_all(&src).unwrap();

        let dep_body = "    let filler = 12345;\n".repeat(40);
        let dep_src = format!(
            "pub struct Token {{ pub value: String }}\n\npub fn verify(t: &Token) -> bool {{\n{dep_body}    !t.value.is_empty()\n}}\n"
        );
        let entry_src = "use crate::auth::verify;\n\npub fn handler() -> bool { true }\n";

        fs::write(src.join("auth.rs"), &dep_src).unwrap();
        fs::write(src.join("main.rs"), entry_src).unwrap();

        let cfg = ProjectConfig::default();
        let graph =
            build_dependency_graph(dir.path(), Some(Path::new("src/main.rs")), false, &cfg)
                .unwrap();

        assert_eq!(graph.nodes.len(), 2);
        assert_eq!(graph.nodes[0].hop, 0);
        assert!(!graph.nodes[0].is_skeleton);
        assert_eq!(graph.nodes[1].hop, 1);
        assert!(graph.nodes[1].is_skeleton);
        assert!(graph.nodes[1].content.contains("pub fn verify(t: &Token) -> bool"));
        assert!(!graph.nodes[1].content.contains("let filler"));
        assert!(graph.nodes[1].estimated_tokens < estimate_tokens(&dep_src));
    }

    #[test]
    fn blocks_target_outside_project_root() {
        let outer = tempdir().unwrap();
        let outside_file = outer.path().join("escape.rs");
        let repo = outer.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(&outside_file, "fn secret() {}").unwrap();

        let cfg = ProjectConfig::default();
        let err = build_dependency_graph(&repo, Some(&outside_file), false, &cfg)
            .expect_err("must block UE-02 outside target");
        assert!(err.to_string().contains("ACCESS_DENIED"));
    }
}
