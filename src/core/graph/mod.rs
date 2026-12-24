mod diff;
mod enclosing;

pub use enclosing::{compute_enclosing_guard_cap, format_enclosing_overflow_block, EnclosingGuardCap};

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::config::project::ProjectConfig;
use crate::core::estimate_tokens;
use crate::core::imports::resolve_local_imports;
use crate::core::redactor::Redactor;
use crate::core::skeleton::extract_skeleton;
use diff::discover_hop0_files;
use enclosing::{discover_enclosing_guards, extract_guard_node_content};

pub(super) const MAX_FILE_BYTES: u64 = 256 * 1024;
pub(super) const MAX_ENCLOSING_SKELETON_FILES: usize = 6;
pub(super) const MAX_ENCLOSING_SKELETON_TOKENS: usize = 800;
pub(super) const MAX_ENCLOSING_OVERFLOW_LINES: usize = 12;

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
    let mut enclosing_set: HashSet<PathBuf> = HashSet::new();
    if max_hops >= 1 {
        let hop0_list: Vec<PathBuf> = visited.iter().cloned().collect();
        let cap = compute_enclosing_guard_cap(context_budget_tokens);
        let (enclosing_paths, overflow) =
            discover_enclosing_guards(&hop0_list, &canonical_root, &project_cfg.graph.ignore, cap);
        enclosing_overflow = overflow;
        for guard_path in enclosing_paths {
            enclosing_set.insert(guard_path.clone());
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
        let (selected_text, is_skeleton) = if hop == 0 {
            (raw_source, false)
        } else if enclosing_set.contains(&abs_path) {
            extract_guard_node_content(&abs_path, &raw_source)
        } else {
            (extract_skeleton(&abs_path, &raw_source), true)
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
    use std::process::Command;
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
        let entry_src = "use crate::verifier_helper::verify;\n\npub fn handler() -> bool { true }\n";

        fs::write(src.join("verifier_helper.rs"), &dep_src).unwrap();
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

    #[test]
    fn preserves_short_tier0_guard_body_and_summarizes_long_guard_and_promotes_proxy() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let mod_dir = root.join("src/admin");
        fs::create_dir_all(&mod_dir).unwrap();
        let short_guard = "export class RolesGuard {\n  canActivate(ctx: any) {\n    if (!ctx.roles) throw new ForbiddenException('denied');\n    return true;\n  }\n}\n";
        fs::write(mod_dir.join("roles.guard.ts"), short_guard).unwrap();
        let filler = "    // filler line\n".repeat(90);
        let long_guard = format!(
            "export class AuthGuard {{\n  canActivate(ctx: any) {{\n{filler}    if (!ctx.token) return false;\n    throw new UnauthorizedException('no token');\n  }}\n}}\n"
        );
        fs::write(root.join("src/auth.guard.ts"), &long_guard).unwrap();
        fs::write(root.join("src/proxy.ts"), "export function proxy(req: any) { return req; }\n").unwrap();
        fs::write(root.join("src/layout.tsx"), "export default function Layout({ children }: any) { return children; }\n").unwrap();
        let target = mod_dir.join("admin.controller.ts");
        fs::write(&target, "export function listUsers() { return []; }\n").unwrap();

        let graph = build_dependency_graph(root, Some(&target), false, &ProjectConfig::default()).unwrap();
        let roles = graph.nodes.iter().find(|n| n.rel_path.ends_with("roles.guard.ts")).unwrap();
        assert_eq!(roles.hop, 1);
        assert!(!roles.is_skeleton);
        assert!(roles.content.contains("ForbiddenException"));

        let auth = graph.nodes.iter().find(|n| n.rel_path.ends_with("auth.guard.ts")).unwrap();
        assert_eq!(auth.hop, 1);
        assert!(auth.is_skeleton);
        assert!(auth.content.contains("[CRUX Guard Behavior: default-deny"));

        // Tier-0 proxy.ts must appear before Tier-1 layout.tsx.
        let proxy_idx = graph.nodes.iter().position(|n| n.rel_path.ends_with("proxy.ts")).unwrap();
        let layout_idx = graph.nodes.iter().position(|n| n.rel_path.ends_with("layout.tsx")).unwrap();
        assert!(proxy_idx < layout_idx);
    }
}
