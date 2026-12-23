use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::core::estimate_tokens;
use crate::core::skeleton::extract_skeleton;
use super::{
    is_ignored_by_patterns, MAX_ENCLOSING_OVERFLOW_LINES, MAX_ENCLOSING_SKELETON_FILES,
    MAX_ENCLOSING_SKELETON_TOKENS, MAX_FILE_BYTES,
};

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


/// Discovers enclosing auth/middleware/layout guards along the direct ancestor path
/// of each Hop 0 file (up to its nearest sub-app root or `canonical_root`, UE-02 safe).
/// Keeps up to `cap.max_files` / `cap.max_tokens` as Hop 1 skeletons
/// and summarizes any overflow wrappers in 1-line 0-token notes (never silently dropped).
pub(super) fn discover_enclosing_guards(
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

