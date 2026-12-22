use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;

use crate::core::skeleton::SupportedLanguage;

/// Resolves local imports from `file_path` strictly inside `canonical_root` (UE-02 guard).
pub fn resolve_local_imports(
    file_path: &Path,
    source: &str,
    canonical_root: &Path,
) -> Vec<PathBuf> {
    let Some(lang) = SupportedLanguage::from_path(file_path) else {
        return Vec::new();
    };

    let candidates = match lang {
        SupportedLanguage::Rust => collect_rust_candidates(file_path, source, canonical_root),
        SupportedLanguage::TypeScript
        | SupportedLanguage::Tsx
        | SupportedLanguage::JavaScript => {
            collect_js_ts_candidates(file_path, source, canonical_root)
        }
        SupportedLanguage::Python => collect_python_candidates(file_path, source),
        SupportedLanguage::Go => Vec::new(),
    };

    let current_canonical = fs::canonicalize(file_path).ok();
    let mut resolved = BTreeSet::new();

    for cand in candidates {
        let Ok(canon) = fs::canonicalize(&cand) else {
            continue;
        };
        if !canon.is_file() {
            continue;
        }
        // Strict root boundary enforcement (UE-02): never traverse outside project_root.
        if !canon.starts_with(canonical_root) {
            continue;
        }
        if current_canonical.as_ref() == Some(&canon) {
            continue;
        }
        resolved.insert(canon);
    }

    resolved.into_iter().collect()
}

fn collect_rust_candidates(file_path: &Path, source: &str, root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let parent_dir = file_path.parent().unwrap_or(root);
    let src_dir = root.join("src");

    // 1. `mod foo;`
    if let Ok(re) = Regex::new(r"(?m)^\s*(?:pub\s+)?mod\s+([a-zA-Z0-9_]+)\s*;") {
        for cap in re.captures_iter(source) {
            let name = &cap[1];
            out.push(parent_dir.join(format!("{name}.rs")));
            out.push(parent_dir.join(name).join("mod.rs"));
        }
    }

    // 2. `use crate::seg1::seg2...`
    if let Ok(re) = Regex::new(r"\buse\s+crate::([a-zA-Z0-9_:]+)") {
        for cap in re.captures_iter(source) {
            let segments: Vec<&str> = cap[1].split("::").filter(|s| !s.is_empty()).collect();
            for depth in (1..=segments.len()).rev() {
                let mut base = src_dir.clone();
                for seg in &segments[..depth] {
                    base.push(seg);
                }
                out.push(base.with_extension("rs"));
                out.push(base.join("mod.rs"));
            }
        }
    }

    // 3. `use super::foo`
    if let Ok(re) = Regex::new(r"\buse\s+super::([a-zA-Z0-9_]+)") {
        if let Some(grandparent) = parent_dir.parent() {
            for cap in re.captures_iter(source) {
                let name = &cap[1];
                out.push(parent_dir.join(format!("{name}.rs")));
                out.push(grandparent.join(format!("{name}.rs")));
                out.push(grandparent.join(name).join("mod.rs"));
            }
        }
    }

    out
}

fn collect_js_ts_candidates(file_path: &Path, source: &str, canonical_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Some(parent) = file_path.parent() else {
        return out;
    };

    let patterns = [
        r#"(?:import|export)\s+[^;\n]*?\s+from\s+['"]((?:\.|@/|~/)[^'"]+)['"]"#,
        r#"require\(\s*['"]((?:\.|@/|~/)[^'"]+)['"]\s*\)"#,
    ];

    let mut alias_roots: Option<Vec<PathBuf>> = None;

    for pat in patterns {
        if let Ok(re) = Regex::new(pat) {
            for cap in re.captures_iter(source) {
                let spec = &cap[1];
                if spec.starts_with('.') {
                    push_js_ts_base_candidates(&mut out, &parent.join(spec));
                } else {
                    let subpath = spec
                        .strip_prefix("@/")
                        .or_else(|| spec.strip_prefix("~/"))
                        .unwrap_or(spec);
                    let roots = alias_roots
                        .get_or_insert_with(|| discover_alias_roots(parent, canonical_root));
                    for base_dir in roots.iter() {
                        push_js_ts_base_candidates(&mut out, &base_dir.join(subpath));
                    }
                }
            }
        }
    }

    out
}

fn push_js_ts_base_candidates(out: &mut Vec<PathBuf>, base: &Path) {
    out.push(base.to_path_buf());
    for ext in ["ts", "tsx", "js", "jsx", "mts", "mjs"] {
        out.push(base.with_extension(ext));
        out.push(base.join(format!("index.{ext}")));
    }
}

fn discover_alias_roots(start_dir: &Path, canonical_root: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let canon_start = fs::canonicalize(start_dir).unwrap_or_else(|_| start_dir.to_path_buf());
    let mut dir_opt = Some(canon_start.as_path());
    let mut nearest_subapp: Option<PathBuf> = None;

    while let Some(dir) = dir_opt {
        if !dir.starts_with(canonical_root) {
            break;
        }
        let tsconfig = dir.join("tsconfig.json");
        if tsconfig.is_file() {
            if let Ok(raw) = fs::read_to_string(&tsconfig) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(paths) = val
                        .pointer("/compilerOptions/paths")
                        .and_then(|v| v.as_object())
                    {
                        for (k, v) in paths {
                            if k.starts_with("@/") || k.starts_with("~/") {
                                if let Some(arr) = v.as_array() {
                                    for item in arr.iter().filter_map(|x| x.as_str()) {
                                        let cleaned = item.trim_end_matches("/*").trim_end_matches('*');
                                        roots.push(dir.join(cleaned));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if nearest_subapp.is_none() && dir.join("package.json").is_file() {
            nearest_subapp = Some(dir.to_path_buf());
        }
        if dir == canonical_root {
            break;
        }
        dir_opt = dir.parent();
    }

    if let Some(sub) = nearest_subapp {
        roots.push(sub.join("src"));
        roots.push(sub);
    }
    roots.push(canonical_root.join("src"));
    roots
}

fn collect_python_candidates(file_path: &Path, source: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Some(parent) = file_path.parent() else {
        return out;
    };

    if let Ok(re) = Regex::new(r"(?m)^\s*from\s+(\.+)([a-zA-Z0-9_.]*)\s+import\b") {
        for cap in re.captures_iter(source) {
            let dots = cap[1].len();
            let mut base = parent.to_path_buf();
            for _ in 1..dots {
                if let Some(up) = base.parent() {
                    base = up.to_path_buf();
                }
            }
            for seg in cap[2].split('.').filter(|s| !s.is_empty()) {
                base.push(seg);
            }
            out.push(base.with_extension("py"));
            out.push(base.join("__init__.py"));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resolves_rust_and_ts_imports_and_blocks_root_escape() {
        let outer = tempdir().unwrap();
        let outside_secret = outer.path().join("outside.ts");
        fs::write(&outside_secret, "export const secret = 1;").unwrap();

        let repo = outer.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        let helper_ts = repo.join("src").join("helper.ts");
        let entry_ts = repo.join("src").join("entry.ts");
        fs::write(&helper_ts, "export function ok() {}").unwrap();
        let ts_src = r#"
import { ok } from './helper';
import { secret } from '../../outside';
"#;
        fs::write(&entry_ts, ts_src).unwrap();

        let canon_root = fs::canonicalize(&repo).unwrap();
        let deps = resolve_local_imports(&entry_ts, ts_src, &canon_root);

        assert_eq!(deps, vec![fs::canonicalize(&helper_ts).unwrap()]);
    }

    #[test]
    fn resolves_monorepo_alias_imports_and_blocks_escape() {
        let outer = tempdir().unwrap();
        let outside = outer.path().join("evil.ts");
        fs::write(&outside, "export const nope = 1;").unwrap();

        let repo = outer.path().join("repo");
        let sub = repo.join("apps/web");
        fs::create_dir_all(sub.join("src/lib")).unwrap();
        fs::create_dir_all(sub.join("src/components")).unwrap();
        fs::write(sub.join("package.json"), r#"{"name":"web"}"#).unwrap();
        fs::write(
            sub.join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
        )
        .unwrap();
        let auth = sub.join("src/lib/auth.ts");
        fs::write(&auth, "export function check() {}\n").unwrap();
        let comp = sub.join("src/components/card.tsx");
        let src = r#"
import { check } from '@/lib/auth';
import { nope } from '@/../../../../evil';
"#;
        fs::write(&comp, src).unwrap();

        let canon_root = fs::canonicalize(&repo).unwrap();
        let deps = resolve_local_imports(&comp, src, &canon_root);
        assert_eq!(deps, vec![fs::canonicalize(&auth).unwrap()]);
    }
}
