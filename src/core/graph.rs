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
use crate::core::skeleton::extract_skeleton;

const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_ENCLOSING_SKELETON_FILES: usize = 6;
const MAX_ENCLOSING_SKELETON_TOKENS: usize = 800;
const MAX_ENCLOSING_OVERFLOW_LINES: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnclosingGuardCap {
    pub max_files: usize,
    pub max_tokens: usize,
    pub max_overflow_lines: usize,
}

/// Scales enclosing guard skeleton budget with the active context budget
/// (which auto-tunes by Host GPU VRAM and syncs via `/api/health`).
pub fn compute_enclosing_guard_cap(context_budget_tokens: usize) -> EnclosingGuardCap {
    if context_budget_tokens >= 12_288 {
        EnclosingGuardCap {
            max_files: 16,
            max_tokens: 2_400,
            max_overflow_lines: 24,
        }
    } else if context_budget_tokens > 6_144 {
        EnclosingGuardCap {
            max_files: 10,
            max_tokens: 1_400,
            max_overflow_lines: 16,
        }
    } else {
        EnclosingGuardCap {
            max_files: MAX_ENCLOSING_SKELETON_FILES,
            max_tokens: MAX_ENCLOSING_SKELETON_TOKENS,
            max_overflow_lines: MAX_ENCLOSING_OVERFLOW_LINES,
        }
    }
}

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
    pub diff_source: Option<String>,
    pub enclosing_overflow: Vec<String>,
}

pub fn format_enclosing_overflow_block(lines: &[String]) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let mut out = String::from("## Enclosing Wrappers (Overflow Summary — 0-Token Detected)\n");
    for line in lines {
        out.push_str("- ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

pub fn build_dependency_graph(
    project_root: &Path,
    target: Option<&Path>,
    diff_only: bool,
    project_cfg: &ProjectConfig,
) -> Result<DependencyGraph> {
    build_dependency_graph_with_base(project_root, target, diff_only, None, project_cfg)
}

pub fn build_dependency_graph_with_base(
    project_root: &Path,
    target: Option<&Path>,
    diff_only: bool,
    diff_base: Option<&str>,
    project_cfg: &ProjectConfig,
) -> Result<DependencyGraph> {
    build_dependency_graph_with_budget(
        project_root,
        target,
        diff_only,
        diff_base,
        project_cfg,
        6_144,
    )
}

pub fn build_dependency_graph_with_budget(
    project_root: &Path,
    target: Option<&Path>,
    diff_only: bool,
    diff_base: Option<&str>,
    project_cfg: &ProjectConfig,
    context_budget_tokens: usize,
) -> Result<DependencyGraph> {
    let canonical_root = fs::canonicalize(project_root)
        .with_context(|| format!("Invalid project root: {}", project_root.display()))?;
    let redactor = Redactor::new(&project_cfg.scanners.redact_patterns)?;
    let explicit_single_file = !diff_only
        && target.is_some_and(|t| {
            let p = if t.is_absolute() { t.to_path_buf() } else { canonical_root.join(t) };
            p.is_file()
        });
    let (hop0_files, diff_source) = discover_hop0_files(
        &canonical_root,
        target,
        diff_only,
        diff_base,
        &project_cfg.graph.ignore,
    )?;

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for file in hop0_files {
        if visited.insert(file.clone()) {
            queue.push_back((file, 0usize));
        }
    }

    let max_hops = project_cfg.graph.max_hops;
    let mut enclosing_overflow = Vec::new();
    if max_hops >= 1 {
        let hop0_list: Vec<PathBuf> = visited.iter().cloned().collect();
        let cap = compute_enclosing_guard_cap(context_budget_tokens);
        let (enclosing_paths, overflow) =
            discover_enclosing_guards(&hop0_list, &canonical_root, &project_cfg.graph.ignore, cap);
        enclosing_overflow = overflow;
        for guard_path in enclosing_paths {
            if visited.insert(guard_path.clone()) {
                queue.push_back((guard_path, 1usize));
            }
        }
    }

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
        if !explicit_single_file && has_generated_header(&raw_source) {
            skipped_files += 1;
            continue;
        }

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
        diff_source,
        enclosing_overflow,
    })
}

/// Discovers enclosing auth/middleware/layout guards along the direct ancestor path
/// of each Hop 0 file (up to its nearest sub-app root or `canonical_root`, UE-02 safe).
/// Keeps up to `cap.max_files` / `cap.max_tokens` as Hop 1 skeletons
/// and summarizes any overflow wrappers in 1-line 0-token notes (never silently dropped).
fn discover_enclosing_guards(
    hop0_files: &[PathBuf],
    canonical_root: &Path,
    ignore_patterns: &[String],
    cap: EnclosingGuardCap,
) -> (Vec<PathBuf>, Vec<String>) {
    let hop0_set: HashSet<&Path> = hop0_files.iter().map(PathBuf::as_path).collect();
    let mut candidates: std::collections::BTreeMap<PathBuf, (u8, usize)> =
        std::collections::BTreeMap::new();

    for file in hop0_files {
        let mut dir_opt = file.parent();
        let mut distance = 0usize;
        while let Some(dir) = dir_opt {
            if !dir.starts_with(canonical_root) {
                break;
            }
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Some(tier) = enclosing_guard_tier(&path) else {
                        continue;
                    };
                    let Ok(canon) = fs::canonicalize(&path) else {
                        continue;
                    };
                    if !canon.starts_with(canonical_root)
                        || hop0_set.contains(canon.as_path())
                        || is_ignored_by_patterns(&canon, canonical_root, ignore_patterns)
                    {
                        continue;
                    }
                    candidates
                        .entry(canon)
                        .and_modify(|existing| {
                            if (tier, distance) < *existing {
                                *existing = (tier, distance);
                            }
                        })
                        .or_insert((tier, distance));
                }
            }

            if dir == canonical_root || (distance > 0 && is_subapp_root(dir)) {
                break;
            }
            dir_opt = dir.parent();
            distance += 1;
        }
    }

    let mut ranked: Vec<(PathBuf, u8, usize)> = candidates
        .into_iter()
        .map(|(p, (tier, dist))| (p, tier, dist))
        .collect();
    ranked.sort_by(|a, b| (a.1, a.2, &a.0).cmp(&(b.1, b.2, &b.0)));

    let mut skeleton_paths = Vec::new();
    let mut overflow_summaries = Vec::new();
    let mut used_tokens = 0usize;

    for (path, _tier, _dist) in ranked {
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_FILE_BYTES {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let skel_tokens = estimate_tokens(&extract_skeleton(&path, &raw));

        if skeleton_paths.len() < cap.max_files
            && (used_tokens + skel_tokens <= cap.max_tokens || skeleton_paths.is_empty())
        {
            used_tokens += skel_tokens;
            skeleton_paths.push(path);
        } else if overflow_summaries.len() < cap.max_overflow_lines {
            let rel = path
                .strip_prefix(canonical_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let tag = detect_wrapper_keywords(&raw);
            overflow_summaries.push(format!("{rel} [{tag}]"));
        }
    }

    (skeleton_paths, overflow_summaries)
}

fn is_subapp_root(dir: &Path) -> bool {
    ["package.json", "Cargo.toml", "go.mod", "pyproject.toml"]
        .iter()
        .any(|m| dir.join(m).is_file())
}

fn enclosing_guard_tier(path: &Path) -> Option<u8> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "middleware.ts"
            | "middleware.js"
            | "middleware.mts"
            | "middleware.mjs"
            | "hooks.server.ts"
            | "hooks.server.js"
            | "auth.ts"
            | "auth.js"
            | "auth.py"
            | "auth.go"
            | "auth.rs"
    ) || name.ends_with(".guard.ts")
        || name.ends_with(".guard.js")
        || name.ends_with(".middleware.ts")
        || name.ends_with(".middleware.js")
    {
        return Some(0);
    }
    if matches!(
        name.as_str(),
        "layout.tsx"
            | "layout.jsx"
            | "layout.ts"
            | "layout.js"
            | "layout.vue"
            | "layout.svelte"
            | "proxy.ts"
            | "proxy.js"
    ) {
        return Some(1);
    }
    None
}

fn detect_wrapper_keywords(source: &str) -> &'static str {
    let lower = source.to_ascii_lowercase();
    let has_guard = ["auth", "session", "role", "jwt", "guard", "protect", "permission", "redirect"]
        .iter()
        .any(|k| lower.contains(k));
    if has_guard {
        "auth/guard keywords detected"
    } else {
        "enclosing wrapper"
    }
}

pub fn has_generated_header(raw_source: &str) -> bool {
    const MARKERS: &[&str] = &[
        "generated by",
        "auto-generated",
        "autogenerated",
        "@generated",
        "do not edit",
    ];
    raw_source
        .lines()
        .take(6)
        .any(|line| {
            let lower = line.to_ascii_lowercase();
            MARKERS.iter().any(|m| lower.contains(m))
        })
}

fn discover_hop0_files(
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

pub fn is_ignored_by_patterns(abs_path: &Path, canonical_root: &Path, patterns: &[String]) -> bool {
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
        } else if let Some(prefix) = cleaned.strip_suffix('*') {
            rel.starts_with(prefix) || rel.contains(&format!("/{prefix}"))
        } else {
            rel == cleaned
                || rel.starts_with(&format!("{cleaned}/"))
                || rel.contains(&format!("/{cleaned}/"))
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

    #[test]
    fn skips_generated_header_files() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("real.ts"), "export function login() { return true; }\n").unwrap();
        fs::write(
            src.join("client.ts"),
            "// This file is auto-generated by openapi-ts. DO NOT EDIT.\nexport const x = 1;\n",
        )
        .unwrap();

        let graph = build_dependency_graph(dir.path(), None, false, &ProjectConfig::default()).unwrap();
        assert_eq!(graph.nodes.len(), 1);
        assert!(graph.nodes[0].rel_path.ends_with("real.ts"));
        assert_eq!(graph.skipped_files, 1);
    }

    #[test]
    fn smart_diff_falls_back_to_branch_diff_and_filters_target() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let run = |args: &[&str]| {
            let status = Command::new("git").arg("-C").arg(root).args(args).status().unwrap();
            assert!(status.success(), "git {:?} failed", args);
        };
        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Test"]);
        run(&["config", "user.email", "test@example.com"]);
        fs::create_dir_all(root.join("svc-a")).unwrap();
        fs::create_dir_all(root.join("svc-b")).unwrap();
        fs::write(root.join("svc-a/app.ts"), "export const a = 1;\n").unwrap();
        fs::write(root.join("svc-b/app.ts"), "export const b = 1;\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "init"]);

        run(&["checkout", "-b", "feature/smart-diff"]);
        fs::write(root.join("svc-a/app.ts"), "export const a = 2;\n").unwrap();
        fs::write(root.join("svc-b/app.ts"), "export const b = 2;\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "feature changes"]);

        let cfg = ProjectConfig::default();
        let all_diff = build_dependency_graph(root, None, true, &cfg).unwrap();
        assert_eq!(all_diff.nodes.len(), 2);
        assert_eq!(all_diff.diff_source.as_deref(), Some("branch diff vs main"));

        let filtered = build_dependency_graph(root, Some(Path::new("svc-a")), true, &cfg).unwrap();
        assert_eq!(filtered.nodes.len(), 1);
        assert!(filtered.nodes[0].rel_path.starts_with("svc-a/"));
    }

    #[test]
    fn discovers_enclosing_guards_with_priority_budget_and_overflow_summary() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let app = root.join("apps/web");
        let deep = app.join("src/app/a/b/c/d/e/f/g");
        fs::create_dir_all(&deep).unwrap();
        fs::write(app.join("package.json"), r#"{"name":"web"}"#).unwrap();

        // Tier 1 middleware at sub-app root
        fs::write(app.join("middleware.ts"), "export function middleware(req: any) { return checkAuth(req); }\n").unwrap();
        // 7 nested Tier 2 layouts (> MAX_ENCLOSING_SKELETON_FILES = 6 -> triggers overflow summary!)
        let mut cursor = app.join("src/app");
        for seg in ["a", "b", "c", "d", "e", "f", "g"] {
            fs::write(
                cursor.join("layout.tsx"),
                format!("export default function Layout_{seg}({{ children }}: any) {{ requireSession(); return children; }}\n"),
            )
            .unwrap();
            cursor = cursor.join(seg);
        }
        let target = deep.join("editor.tsx");
        fs::write(&target, "export function Editor() { return <div />; }\n").unwrap();

        let graph = build_dependency_graph(root, Some(&target), false, &ProjectConfig::default()).unwrap();
        let hop1_paths: Vec<&str> = graph
            .nodes
            .iter()
            .filter(|n| n.hop == 1)
            .map(|n| n.rel_path.as_str())
            .collect();
        // Tier 1 middleware MUST always be prioritized first!
        assert!(hop1_paths.iter().any(|p| p.ends_with("middleware.ts")));
        assert!(hop1_paths.len() <= MAX_ENCLOSING_SKELETON_FILES);
        // Overflow wrappers are summarized, never silently dropped!
        assert!(!graph.enclosing_overflow.is_empty());
        assert!(graph
            .enclosing_overflow
            .iter()
            .any(|l| l.contains("auth/guard keywords detected")));
    }

    #[test]
    fn scales_enclosing_guard_cap_by_context_budget() {
        assert_eq!(
            compute_enclosing_guard_cap(6_144),
            EnclosingGuardCap {
                max_files: 6,
                max_tokens: 800,
                max_overflow_lines: 12,
            }
        );
        assert_eq!(
            compute_enclosing_guard_cap(8_192),
            EnclosingGuardCap {
                max_files: 10,
                max_tokens: 1_400,
                max_overflow_lines: 16,
            }
        );
        assert_eq!(
            compute_enclosing_guard_cap(12_288),
            EnclosingGuardCap {
                max_files: 16,
                max_tokens: 2_400,
                max_overflow_lines: 24,
            }
        );
    }
}
