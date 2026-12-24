use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::core::graph::is_ignored_by_patterns;
use crate::identity::normalize_canonical_path;
use crate::queue::feedback::StaticFpRule;
use crate::reporters::model::Finding;

#[derive(Debug, Default)]
pub struct StaticFilterOptions<'a> {
    pub diff_hop0_files: Option<&'a HashSet<String>>,
    pub fp_ignore_paths: &'a [String],
    pub static_fp_rules: &'a [StaticFpRule],
}

const IGNORED_DIRS: &[&str] = &[
    ".next",
    ".nuxt",
    ".svelte-kit",
    "node_modules",
    "dist",
    "build",
    "out",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".cache",
    ".turbo",
    ".vercel",
    "coverage",
];

const PUBLIC_CLIENT_KEY_PREFIXES: &[&str] = &[
    "NEXT_PUBLIC_",
    "VITE_",
    "EXPO_PUBLIC_",
    "PUBLIC_",
];

const PLACEHOLDER_MARKERS: &[&str] = &[
    "...",
    "<your",
    "your_",
    "your-secret",
    "your-key",
    "change-me",
    "secret-key-here",
    "placeholder",
    "example",
    "changeme",
    "dummy",
    "xxx",
    "0123456789",
    "1234567890",
];

/// Filters deterministic 0-token static scanner findings before they enter prompts or reports:
/// 1. Drops build/cache dirs (`.next/`, `node_modules/`, `dist/`, etc.) and `.env.local` / `.env.*.local`.
/// 2. Drops gitignored paths via a single batched `git check-ignore --stdin` (non-OSV findings).
/// 3. Enforces `--diff` Hop 0 scope (non-OSV findings).
/// 4. Drops obvious Gitleaks public client keys (`NEXT_PUBLIC_*`, `VITE_*`, etc.) and doc/example placeholders.
pub fn filter_static_findings(
    project_root: &Path,
    findings: Vec<Finding>,
    diff_hop0_files: Option<&HashSet<String>>,
) -> Vec<Finding> {
    filter_static_findings_with_options(
        project_root,
        findings,
        &StaticFilterOptions {
            diff_hop0_files,
            fp_ignore_paths: &[],
            static_fp_rules: &[],
        },
    )
}

/// Extended 0-token static finding filter supporting `.crux.toml` `fp_ignore_paths`,
/// exact SQLite static `fp` memory rules, and `--diff` OSV unchanged-lockfile tags.
pub fn filter_static_findings_with_options(
    project_root: &Path,
    mut findings: Vec<Finding>,
    opts: &StaticFilterOptions<'_>,
) -> Vec<Finding> {
    if findings.is_empty() {
        return findings;
    }

    let root_norm = normalize_root_str(project_root);
    for f in &mut findings {
        let rel = normalize_rel_path(&f.file, &root_norm);
        f.file = rel.clone();
        if let Some(ref mut ev) = f.evidence {
            ev.file = normalize_rel_path(&ev.file, &root_norm);
        }
    }

    let candidate_paths: Vec<String> = findings
        .iter()
        .filter(|f| !f.id.starts_with("OSV-"))
        .map(|f| f.file.clone())
        .collect();
    let gitignored = batch_git_check_ignore(project_root, &candidate_paths);

    findings
        .into_iter()
        .filter_map(|mut f| {
            let is_osv = f.id.starts_with("OSV-");
            let rel = f.file.as_str();
            let rel_lower = rel.to_ascii_lowercase();

            if is_ignored_build_or_local_env(rel) {
                return None;
            }
            if !opts.fp_ignore_paths.is_empty()
                && is_ignored_by_patterns(&project_root.join(rel), project_root, opts.fp_ignore_paths)
            {
                return None;
            }
            if matches_exact_static_fp_rule(&f, &rel_lower, opts.static_fp_rules) {
                return None;
            }
            if !is_osv && gitignored.contains(&rel_lower) {
                return None;
            }
            if !is_osv {
                if let Some(allowed) = opts.diff_hop0_files {
                    if !allowed.contains(&rel_lower) {
                        return None;
                    }
                }
            } else if let Some(allowed) = opts.diff_hop0_files {
                if !allowed.contains(&rel_lower)
                    && !f.description.contains("unchanged in --diff")
                {
                    f.description
                        .push_str(" [Repo-wide dependency — lockfile unchanged in --diff]");
                }
            }
            if f.id.starts_with("GITLEAKS-") && is_gitleaks_noise(project_root, rel, f.line) {
                return None;
            }
            Some(f)
        })
        .collect()
}

fn scanner_prefix_for_id(finding_id: &str) -> Option<&'static str> {
    let upper = finding_id.to_ascii_uppercase();
    if upper.starts_with("GITLEAKS-") {
        Some("gitleaks")
    } else if upper.starts_with("OSV-") {
        Some("osv")
    } else if upper.starts_with("SEMGREP-") {
        Some("semgrep")
    } else {
        None
    }
}

fn matches_exact_static_fp_rule(
    finding: &Finding,
    rel_lower: &str,
    rules: &[StaticFpRule],
) -> bool {
    if rules.is_empty() {
        return false;
    }
    let Some(prefix) = scanner_prefix_for_id(&finding.id) else {
        return false;
    };
    let id_lower = finding.id.to_ascii_lowercase();
    let rule_id_lower = finding
        .evidence
        .as_ref()
        .and_then(|e| e.rule_id.as_deref())
        .map(|s| s.trim().to_ascii_lowercase());

    rules.iter().any(|rule| {
        if rule.scanner_prefix != prefix {
            return false;
        }
        let key = rule.pattern_key.as_str();
        if key == rel_lower || key == format!("{rel_lower}::{id_lower}") {
            return true;
        }
        if let Some(ref rid) = rule_id_lower {
            if !rid.is_empty() && key == format!("{rel_lower}::{rid}") {
                return true;
            }
        }
        // Only allow basename/subpath match when pattern_key contains a concrete file extension or path separator.
        if (key.contains('.') || key.contains('/'))
            && !key.contains('*')
            && rel_lower.ends_with(&format!("/{key}"))
        {
            return true;
        }
        false
    })
}

fn normalize_root_str(project_root: &Path) -> String {
    let canon = fs::canonicalize(project_root)
        .map(|p| normalize_canonical_path(&p))
        .unwrap_or_else(|_| project_root.to_string_lossy().into_owned());
    canon.replace('\\', "/").trim_end_matches('/').to_string()
}

fn normalize_rel_path(raw: &str, root_norm: &str) -> String {
    let cleaned = raw
        .trim()
        .trim_start_matches(r"\\?\")
        .replace('\\', "/");
    let root_lower = root_norm.to_ascii_lowercase();
    let cleaned_lower = cleaned.to_ascii_lowercase();
    if let Some(stripped) = cleaned_lower.strip_prefix(&root_lower) {
        if stripped.is_empty() {
            return String::new();
        }
        if stripped.starts_with('/') {
            let offset = root_norm.len() + 1;
            return cleaned[offset..].to_string();
        }
    }
    cleaned.trim_start_matches("./").to_string()
}

fn is_ignored_build_or_local_env(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let mut parts = lower.split('/').peekable();
    while let Some(seg) = parts.next() {
        if parts.peek().is_some() && IGNORED_DIRS.contains(&seg) {
            return true;
        }
        if parts.peek().is_none() {
            if seg == ".env.local" || (seg.starts_with(".env.") && seg.ends_with(".local")) {
                return true;
            }
        }
    }
    false
}

fn find_enclosing_git_root(project_root: &Path, rel_path: &str) -> Option<PathBuf> {
    let full = project_root.join(rel_path);
    let mut cur = full.parent()?;
    while cur.starts_with(project_root) {
        if cur.join(".git").exists() {
            return Some(cur.to_path_buf());
        }
        if cur == project_root {
            break;
        }
        cur = cur.parent()?;
    }
    None
}

fn batch_git_check_ignore(project_root: &Path, paths: &[String]) -> HashSet<String> {
    let mut ignored = HashSet::new();
    if paths.is_empty() {
        return ignored;
    }

    let mut grouped: HashMap<PathBuf, Vec<(String, String)>> = HashMap::new();
    for p in paths {
        let Some(repo_root) = find_enclosing_git_root(project_root, p) else {
            continue;
        };
        let full = project_root.join(p);
        let Ok(rel_to_repo) = full.strip_prefix(&repo_root) else {
            continue;
        };
        let rel_repo_str = rel_to_repo.to_string_lossy().replace('\\', "/");
        if rel_repo_str.is_empty() {
            continue;
        }
        grouped
            .entry(repo_root)
            .or_default()
            .push((rel_repo_str, p.replace('\\', "/").to_ascii_lowercase()));
    }

    for (repo_root, entries) in grouped {
        let mut child = match Command::new("git")
            .args(["check-ignore", "--stdin"])
            .current_dir(&repo_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => continue,
        };

        let mut lookup: HashMap<String, Vec<String>> = HashMap::new();
        if let Some(mut stdin) = child.stdin.take() {
            for (rel_repo, orig_lower) in &entries {
                let _ = writeln!(stdin, "{rel_repo}");
                lookup
                    .entry(rel_repo.to_ascii_lowercase())
                    .or_default()
                    .push(orig_lower.clone());
            }
        }

        let Ok(output) = child.wait_with_output() else {
            continue;
        };
        // git check-ignore exits 0 (some ignored) or 1 (none ignored); skip other fatal errors.
        if !matches!(output.status.code(), Some(0 | 1)) {
            continue;
        }

        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let trimmed = line.trim().replace('\\', "/").to_ascii_lowercase();
            if let Some(originals) = lookup.get(&trimmed) {
                for orig in originals {
                    ignored.insert(orig.clone());
                }
            }
        }
    }
    ignored
}

fn is_gitleaks_noise(project_root: &Path, rel: &str, line_opt: Option<usize>) -> bool {
    let Some(line_no) = line_opt.filter(|&n| n > 0) else {
        return false;
    };
    let Ok(content) = fs::read_to_string(project_root.join(rel)) else {
        return false;
    };
    let Some(line) = content.lines().nth(line_no - 1) else {
        return false;
    };

    if PUBLIC_CLIENT_KEY_PREFIXES.iter().any(|p| line.contains(p)) {
        return true;
    }

    let lower_rel = rel.to_ascii_lowercase();
    let file_name = lower_rel.rsplit('/').next().unwrap_or(&lower_rel);
    let is_doc_or_example = file_name.contains(".env.example")
        || file_name.contains(".env.sample")
        || file_name.contains(".env.template")
        || file_name.contains("_example.")
        || file_name.contains(".example.")
        || file_name.contains("_sample.")
        || file_name.contains(".sample.")
        || file_name.starts_with("new text document")
        || file_name.ends_with(".md");
    if is_doc_or_example {
        let lower_line = line.to_ascii_lowercase();
        if PLACEHOLDER_MARKERS.iter().any(|m| lower_line.contains(m)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporters::model::{FindingCategory, FindingSource, Severity};
    use tempfile::tempdir;

    fn mk_finding(id: &str, file: &str, line: Option<usize>) -> Finding {
        Finding {
            id: id.to_string(),
            severity: Severity::P0,
            source: FindingSource::Static,
            category: FindingCategory::Security,
            file: file.to_string(),
            line,
            title: id.to_string(),
            description: "desc".to_string(),
            fix_suggestion: "fix".to_string(),
            evidence: None,
        }
    }

    #[test]
    fn filters_build_dirs_gitignored_diff_scope_public_keys_and_doc_placeholders() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        assert!(Command::new("git").args(["init", "-q"]).current_dir(root).status().unwrap().success());
        fs::write(root.join(".gitignore"), ".next/\n.env.local\nignored.ts\n").unwrap();
        fs::create_dir_all(root.join(".next/cache")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();

        let fake_aiza = format!("{}{}", "AIza", "SyFakePublicKey1234567890");
        let fake_real = format!("{}{}", "ghp", "_fakeRealSecret1234567890abcdef");
        let fake_pem = format!("{} {}...", "DUMMY", "KEY_HEADER");
        fs::write(root.join(".next/cache/manifest.json"), r#"{"k":"v"}"#).unwrap();
        fs::write(root.join(".env.local"), "PRIVATE_KEY=real\n").unwrap();
        fs::write(root.join("ignored.ts"), format!("const t = '{fake_real}';\n")).unwrap();
        fs::write(root.join(".env.example"), format!("PRIVATE_KEY=\"{fake_pem}\"\n")).unwrap();
        fs::write(root.join("README.md"), "token = \"placeholder...\"\n").unwrap();
        fs::write(root.join("src/client.ts"), format!("NEXT_PUBLIC_FIREBASE_API_KEY={fake_aiza}\n")).unwrap();
        fs::write(root.join("src/real.ts"), format!("const t = '{fake_real}';\n")).unwrap();
        fs::write(root.join("src/other.ts"), format!("const t = '{fake_real}';\n")).unwrap();

        let input = vec![
            mk_finding("GITLEAKS-001", ".next/cache/manifest.json", Some(1)),
            mk_finding("GITLEAKS-002", ".env.local", Some(1)),
            mk_finding("GITLEAKS-003", "ignored.ts", Some(1)),
            mk_finding("GITLEAKS-004", ".env.example", Some(1)),
            mk_finding("GITLEAKS-005", "README.md", Some(1)),
            mk_finding("GITLEAKS-006", "src/client.ts", Some(1)),
            mk_finding("GITLEAKS-007", "src/real.ts", Some(1)),
            mk_finding("GITLEAKS-008", "src/other.ts", Some(1)),
            mk_finding("OSV-001", "package-lock.json", None),
        ];

        let mut allowed = HashSet::new();
        allowed.insert(".env.example".to_string());
        allowed.insert("readme.md".to_string());
        allowed.insert("src/client.ts".to_string());
        allowed.insert("src/real.ts".to_string());

        let out = filter_static_findings(root, input, Some(&allowed));
        let ids: Vec<&str> = out.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["GITLEAKS-007", "OSV-001"]);
    }

    #[test]
    fn filters_nested_subrepo_gitignored_env_and_example_placeholders_while_keeping_real_root_secrets() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        // Workspace root has NO .git; nested backend/ HAS its own .git + .gitignore.
        let backend = root.join("backend");
        fs::create_dir_all(&backend).unwrap();
        assert!(Command::new("git")
            .args(["init", "-q"])
            .current_dir(&backend)
            .status()
            .unwrap()
            .success());
        fs::write(backend.join(".gitignore"), ".env\n").unwrap();
        fs::write(backend.join(".env"), "STRIPE_KEY=mock_test_value\n").unwrap();
        fs::write(
            root.join("caching_example.go"),
            "const key = \"0123456789abcdef0123456789abcdef\"\n",
        )
        .unwrap();
        let fake_pat = format!("{}{}", "ghp", "_mockRealRootToken1234567890abcdef");
        fs::write(root.join("token-server-git.txt"), format!("{fake_pat}\n")).unwrap();

        let input = vec![
            mk_finding("GITLEAKS-001", "backend/.env", Some(1)),
            mk_finding("GITLEAKS-002", "caching_example.go", Some(1)),
            mk_finding("GITLEAKS-003", "token-server-git.txt", Some(1)),
        ];

        let out = filter_static_findings(root, input, None);
        let ids: Vec<&str> = out.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["GITLEAKS-003"]);
    }

    #[test]
    fn applies_fp_ignore_paths_exact_static_fp_memory_and_osv_diff_tag() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("demo")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        let fake_tok = format!("{}{}", "ghp", "_mockTestSecretValue1234567890ab");
        fs::write(root.join("demo/package-lock.json"), "{}").unwrap();
        fs::write(root.join("src/tutorial_example.go"), format!("{fake_tok}\n")).unwrap();
        fs::write(root.join("src/new_real.go"), format!("{fake_tok}\n")).unwrap();
        fs::write(root.join("package-lock.json"), "{}").unwrap();
        fs::write(root.join("app-lock.json"), "{}").unwrap();

        let input = vec![
            mk_finding("OSV-001", "demo/package-lock.json", None),
            mk_finding("OSV-002", "package-lock.json", None),
            mk_finding("OSV-003", "app-lock.json", None),
            mk_finding("GITLEAKS-001", "src/tutorial_example.go", Some(1)),
            mk_finding("GITLEAKS-002", "src/new_real.go", Some(1)),
        ];
        let mut allowed = HashSet::new();
        allowed.insert("app-lock.json".to_string());
        allowed.insert("src/tutorial_example.go".to_string());
        allowed.insert("src/new_real.go".to_string());
        let ignore = vec!["demo/**".to_string()];
        let rules = vec![StaticFpRule {
            scanner_prefix: "gitleaks".to_string(),
            pattern_key: "tutorial_example.go".to_string(),
        }];

        let out = filter_static_findings_with_options(
            root,
            input,
            &StaticFilterOptions {
                diff_hop0_files: Some(&allowed),
                fp_ignore_paths: &ignore,
                static_fp_rules: &rules,
            },
        );
        let ids: Vec<&str> = out.iter().map(|f| f.id.as_str()).collect();
        // demo OSV dropped by fp_ignore_paths; tutorial_example dropped by exact fp memory; new_real KEPT!
        assert_eq!(ids, vec!["OSV-002", "OSV-003", "GITLEAKS-002"]);

        let osv_unchanged = out.iter().find(|f| f.id == "OSV-002").unwrap();
        assert!(osv_unchanged.description.contains("unchanged in --diff"));
        let osv_changed = out.iter().find(|f| f.id == "OSV-003").unwrap();
        assert!(!osv_changed.description.contains("unchanged in --diff"));
    }
}
