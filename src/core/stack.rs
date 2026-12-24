use std::fs;
use std::path::Path;

use crate::reporters::model::{Finding, FindingSource, Severity};

/// 0-Token detected tech stack manifest used to suppress common local-LLM false positives.
#[derive(Debug, Clone, Default)]
pub struct StackManifest {
    pub summary_lines: Vec<String>,
    pub has_prisma: bool,
    pub has_typed_orm: bool,
    pub has_react: bool,
    pub has_nextjs_16_plus: bool,
    pub has_nosql_sdk: bool,
    pub is_markdown_only_output: bool,
}

/// Scans root and monorepo sub-app manifest files (`package.json`, `Cargo.toml`, `go.mod`, `pyproject.toml`) at 0 tokens.
pub fn detect_stack_manifest(project_root: &Path) -> StackManifest {
    let mut m = StackManifest::default();
    let mut pkg_paths = vec![project_root.join("package.json")];
    let mut cargo_paths = vec![project_root.join("Cargo.toml")];
    let mut go_mod_paths = vec![project_root.join("go.mod")];
    let mut pyproject_paths = vec![project_root.join("pyproject.toml")];
    let mut seen_paths = std::collections::HashSet::new();
    seen_paths.insert(project_root.join("package.json"));
    seen_paths.insert(project_root.join("Cargo.toml"));
    seen_paths.insert(project_root.join("go.mod"));
    seen_paths.insert(project_root.join("pyproject.toml"));

    // Scan ALL 1-level subdirectories (e.g. `blockcert-backend/package.json`, `backend/go.mod`, `frontend/`, `apps/`)
    if let Ok(entries) = fs::read_dir(project_root) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with('.')
                || matches!(name.as_str(), "node_modules" | "target" | "dist" | "build" | "vendor")
            {
                continue;
            }
            let p = dir.join("package.json");
            if p.is_file() && seen_paths.insert(p.clone()) {
                pkg_paths.push(p);
            }
            let c = dir.join("Cargo.toml");
            if c.is_file() && seen_paths.insert(c.clone()) {
                cargo_paths.push(c);
            }
            let g = dir.join("go.mod");
            if g.is_file() && seen_paths.insert(g.clone()) {
                go_mod_paths.push(g);
            }
            let py = dir.join("pyproject.toml");
            if py.is_file() && seen_paths.insert(py.clone()) {
                pyproject_paths.push(py);
            }
        }
    }
    for container in ["apps", "packages"] {
        if let Ok(entries) = fs::read_dir(project_root.join(container)) {
            for entry in entries.flatten() {
                let p = entry.path().join("package.json");
                if p.is_file() && seen_paths.insert(p.clone()) {
                    pkg_paths.push(p);
                }
            }
        }
    }

    let push_unique = |lines: &mut Vec<String>, msg: &str| {
        if !lines.iter().any(|l| l == msg) {
            lines.push(msg.to_string());
        }
    };

    for pkg_path in pkg_paths {
        let Ok(raw) = fs::read_to_string(&pkg_path) else {
            continue;
        };
        let lower = raw.to_ascii_lowercase();
        if lower.contains("\"prisma\"") || lower.contains("\"@prisma/client\"") {
            m.has_prisma = true;
            m.has_typed_orm = true;
            push_unique(
                &mut m.summary_lines,
                "ORM: Prisma typed client (parameterized queries — DO NOT report SQLi on standard Prisma where/findMany/create calls; flag only $queryRawUnsafe or string-interpolated raw SQL).",
            );
        } else if lower.contains("\"drizzle-orm\"")
            || lower.contains("\"typeorm\"")
            || lower.contains("\"sequelize\"")
        {
            m.has_typed_orm = true;
            push_unique(
                &mut m.summary_lines,
                "ORM: Typed JS/TS ORM detected (parameterized by default — flag SQLi only on raw string-interpolated SQL).",
            );
        }

        if lower.contains("\"firebase\"")
            || lower.contains("\"firebase-admin\"")
            || lower.contains("\"@google-cloud/firestore\"")
            || lower.contains("\"mongoose\"")
            || lower.contains("\"mongodb\"")
        {
            m.has_nosql_sdk = true;
            push_unique(
                &mut m.summary_lines,
                "DB (NoSQL): Firestore/Firebase/MongoDB SDK detected — DO NOT report SQL Injection (SQLi) on typed NoSQL document methods (.set/.update/.doc/.collection/setDoc/addDoc/updateDoc).",
            );
        }

        if lower.contains("\"react\"") || lower.contains("\"next\"") {
            m.has_react = true;
        }
        if detect_nextjs_major(&raw).is_some_and(|maj| maj >= 16) {
            m.has_nextjs_16_plus = true;
            push_unique(
                &mut m.summary_lines,
                "Next.js 16+: proxy.ts (export function proxy) is the official replacement for middleware.ts — DO NOT flag proxy.ts as unused/dead or report missing middleware.ts.",
            );
        }
        if lower.contains("\"react\"")
            || lower.contains("\"next\"")
            || lower.contains("\"vue\"")
            || lower.contains("\"svelte\"")
        {
            push_unique(
                &mut m.summary_lines,
                "Frontend UI (React/Next/Vue/Svelte): JSX/templates auto-escape HTML by default — DO NOT report missing backend auth on UI components, DO NOT report XSS on {expr} text interpolation without dangerouslySetInnerHTML/v-html/innerHTML/eval/javascript:, and NEVER recommend dangerouslySetInnerHTML as a fix.",
            );
        }

        if lower.contains("@modelcontextprotocol/") {
            m.is_markdown_only_output = true;
            push_unique(
                &mut m.summary_lines,
                "Output: MCP server returns plain text/Markdown for AI clients, not browser HTML.",
            );
        }
    }

    for cargo_path in cargo_paths {
        let Ok(raw) = fs::read_to_string(&cargo_path) else {
            continue;
        };
        let lower = raw.to_ascii_lowercase();
        if lower.contains("sqlx") || lower.contains("diesel") || lower.contains("rusqlite") {
            m.has_typed_orm = true;
            push_unique(
                &mut m.summary_lines,
                "DB (Rust): Parameterized SQL crate detected — flag SQLi only on format!()/string concatenation passed to SQL execution.",
            );
        }
    }

    for go_mod_path in go_mod_paths {
        let Ok(raw) = fs::read_to_string(&go_mod_path) else {
            continue;
        };
        let lower = raw.to_ascii_lowercase();
        if lower.contains("gorm.io/gorm") {
            m.has_typed_orm = true;
            push_unique(
                &mut m.summary_lines,
                "DB (Go/GORM v2): Updates(map[string]any) resolves Go struct field names via Schema.LookUpField — DO NOT flag Go struct field names in Updates(map) as missing DB columns; flag SQLi only on raw concatenated queries (Raw/Exec with fmt.Sprintf).",
            );
        }
    }

    for pyproject_path in pyproject_paths {
        let Ok(raw) = fs::read_to_string(&pyproject_path) else {
            continue;
        };
        let lower = raw.to_ascii_lowercase();
        if lower.contains("sqlalchemy") || lower.contains("django") {
            m.has_typed_orm = true;
            push_unique(
                &mut m.summary_lines,
                "DB (Python): Parameterized ORM detected — flag SQLi only on raw text()/f-string SQL queries.",
            );
        }
    }

    // Keep injected block compact (<= 6 lines).
    m.summary_lines.truncate(6);
    m
}

fn detect_nextjs_major(raw_pkg_json: &str) -> Option<u32> {
    let val: serde_json::Value = serde_json::from_str(raw_pkg_json).ok()?;
    let ver = val
        .get("dependencies")
        .and_then(|d| d.get("next"))
        .or_else(|| val.get("devDependencies").and_then(|d| d.get("next")))
        .and_then(|v| v.as_str())?;
    let start = ver.find(|c: char| c.is_ascii_digit())?;
    let digits: String = ver[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u32>().ok()
}

pub fn format_stack_block(manifest: &StackManifest) -> String {
    if manifest.summary_lines.is_empty() {
        return String::new();
    }
    let mut out = String::from("## Detected Stack & False-Positive Guards\n");
    for line in &manifest.summary_lines {
        out.push_str("- ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Deterministic 0-token post-filter that suppresses 100%-certain stack-incompatible AI FPs
/// (React JSX auto-escape XSS without a DOM sink, NoSQL document writes mislabeled as SQLi)
/// and downgrades softer stack mismatches to `P3`. Returns the count of suppressed findings.
pub fn post_filter_findings(findings: &mut Vec<Finding>, manifest: &StackManifest) -> usize {
    let mut suppressed = 0usize;
    let mut kept = Vec::with_capacity(findings.len());

    for mut f in findings.drain(..) {
        if f.source != FindingSource::Ai {
            kept.push(f);
            continue;
        }
        let text = format!("{} {}", f.title, f.description).to_ascii_lowercase();
        let snippet_lower = f
            .evidence
            .as_ref()
            .and_then(|e| e.snippet.as_deref())
            .unwrap_or("")
            .to_ascii_lowercase();

        // 1. Suppress React/Next.js JSX Auto-Escape XSS FPs when no real DOM/XSS sink is present.
        let file_lower = f.file.to_ascii_lowercase();
        if (manifest.has_react || file_lower.ends_with(".tsx") || file_lower.ends_with(".jsx"))
            && (text.contains("xss") || text.contains("cross-site scripting"))
        {
            let has_real_xss_sink = [
                "dangerouslysetinnerhtml",
                "innerhtml",
                "outerhtml",
                "document.write",
                "eval(",
                "new function",
                "javascript:",
            ]
            .iter()
            .any(|sink| snippet_lower.contains(sink));
            if !has_real_xss_sink {
                suppressed += 1;
                continue;
            }
        }

        // 2. Suppress NoSQL document API calls (Firestore/Firebase/MongoDB) mislabeled as SQL Injection.
        if (text.contains("sql injection") || text.contains("sqli"))
            && (manifest.has_nosql_sdk || has_nosql_snippet_call(&snippet_lower))
            && !has_raw_sql_keyword(&snippet_lower)
        {
            suppressed += 1;
            continue;
        }

        // 3. Suppress typed Prisma ORM calls mislabeled as SQL Injection (flag only raw unsafe SQL).
        if (manifest.has_prisma || snippet_lower.contains("prisma."))
            && (text.contains("sql injection") || text.contains("sqli"))
            && !text.contains("queryrawunsafe")
            && !text.contains("executerawunsafe")
            && !snippet_lower.contains("$queryrawunsafe")
            && !snippet_lower.contains("$executerawunsafe")
            && !text.contains("raw sql")
            && (has_prisma_typed_method(&snippet_lower)
                || (manifest.has_prisma && !has_raw_sql_keyword(&snippet_lower)))
        {
            suppressed += 1;
            continue;
        }

        if manifest.is_markdown_only_output
            && text.contains("xss")
            && !snippet_lower.contains("innerhtml")
            && !snippet_lower.contains("dangerouslysetinnerhtml")
            && f.severity < Severity::P3
        {
            f.severity = Severity::P3;
            f.description
                .push_str(" [Auto-downgraded: MCP Markdown output is not rendered as browser HTML]");
        }

        // Frontend UI Role-Mismatch Filter: suppress false "missing backend auth/SQLi" on pure UI components.
        if crate::core::orchestrator::classify_file_role(&f.file) == "FRONTEND_UI"
            && f.severity < Severity::P3
        {
            let claims_backend_auth_or_sqli = [
                "authentication",
                "authorization",
                "access control",
                "role check",
                "rbac",
                "sql injection",
                "sqli",
            ]
            .iter()
            .any(|k| text.contains(k));
            let has_real_sink = snippet_lower.contains("dangerouslysetinnerhtml")
                || snippet_lower.contains("innerhtml")
                || snippet_lower.contains("select ");
            let is_open_redirect = text.contains("open redirect")
                || text.contains("unsafe redirect")
                || snippet_lower.contains("location.href")
                || snippet_lower.contains("window.location")
                || snippet_lower.contains("location.assign")
                || snippet_lower.contains("location.replace");
            if claims_backend_auth_or_sqli && !has_real_sink && !is_open_redirect {
                f.severity = Severity::P3;
                f.description.push_str(
                    " [Auto-downgraded: Frontend UI component — verify auth/role in enclosing middleware/backend]",
                );
            }
        }
        kept.push(f);
    }

    *findings = kept;
    suppressed
}

fn has_nosql_snippet_call(snippet_lower: &str) -> bool {
    [
        ".set(",
        ".doc(",
        ".collection(",
        "setdoc(",
        "adddoc(",
        "updatedoc(",
        "getdoc(",
        "firestore",
        "collection(",
    ]
    .iter()
    .any(|k| snippet_lower.contains(k))
}

fn has_raw_sql_keyword(snippet_lower: &str) -> bool {
    [
        "select ",
        "insert into",
        "update ",
        "delete from",
        "$queryraw",
        "$executeraw",
    ]
    .iter()
    .any(|k| snippet_lower.contains(k))
}

fn has_prisma_typed_method(snippet_lower: &str) -> bool {
    [
        ".findunique",
        ".findfirst",
        ".findmany",
        ".upsert(",
        ".create(",
        ".createmany(",
        ".update(",
        ".updatemany(",
        ".delete(",
        ".deletemany(",
        ".count(",
        ".aggregate(",
    ]
    .iter()
    .any(|k| snippet_lower.contains(k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporters::model::{Evidence, FindingCategory};
    use tempfile::tempdir;

    #[test]
    fn detects_prisma_stack_and_downgrades_typed_sqli_fp() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"@prisma/client":"^5.0.0","@modelcontextprotocol/sdk":"^1.0.0"}}"#,
        )
        .unwrap();

        let manifest = detect_stack_manifest(dir.path());
        assert!(manifest.has_prisma);
        assert!(manifest.is_markdown_only_output);
        let block = format_stack_block(&manifest);
        assert!(block.contains("Prisma typed client"));

        let mut findings = vec![
            Finding {
                id: "SEC-01".to_string(),
                severity: Severity::P1,
                source: FindingSource::Ai,
                category: FindingCategory::Security,
                file: "src/repo.ts".to_string(),
                line: Some(12),
                title: "SQL Injection risk".to_string(),
                description: "User input passed into where clause".to_string(),
                fix_suggestion: "Use ORM".to_string(),
                evidence: Some(Evidence {
                    file: "src/repo.ts".to_string(),
                    line_start: Some(12),
                    line_end: Some(12),
                    snippet: Some("prisma.user.findMany({ where: { id } })".to_string()),
                    rule_id: None,
                    verified: true,
                }),
            },
            Finding {
                id: "SEC-02".to_string(),
                severity: Severity::P1,
                source: FindingSource::Ai,
                category: FindingCategory::Security,
                file: "src/raw.ts".to_string(),
                line: Some(20),
                title: "SQL Injection via $queryRawUnsafe".to_string(),
                description: "Raw interpolated SQL".to_string(),
                fix_suggestion: "Use parameterized $queryRaw".to_string(),
                evidence: Some(Evidence {
                    file: "src/raw.ts".to_string(),
                    line_start: Some(20),
                    line_end: Some(20),
                    snippet: Some("prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`)".to_string()),
                    rule_id: None,
                    verified: true,
                }),
            },
        ];

        let suppressed = post_filter_findings(&mut findings, &manifest);
        assert_eq!(suppressed, 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "SEC-02");
        assert_eq!(findings[0].severity, Severity::P1);
    }

    #[test]
    fn detects_custom_monorepo_folder_prisma_and_suppresses_upsert_sqli() {
        let dir = tempdir().unwrap();
        let backend = dir.path().join("blockcert-backend");
        fs::create_dir_all(&backend).unwrap();
        fs::write(
            backend.join("package.json"),
            r#"{"dependencies":{"@prisma/client":"^5.0.0"}}"#,
        )
        .unwrap();
        let manifest = detect_stack_manifest(dir.path());
        assert!(manifest.has_prisma);

        let mut findings = vec![Finding {
            id: "SEC-006".to_string(),
            severity: Severity::P1,
            source: FindingSource::Ai,
            category: FindingCategory::Security,
            file: "blockcert-backend/src/user.service.ts".to_string(),
            line: Some(42),
            title: "SQL Injection".to_string(),
            description: "User input passed to upsert".to_string(),
            fix_suggestion: "Parameterize query".to_string(),
            evidence: Some(Evidence {
                file: "blockcert-backend/src/user.service.ts".to_string(),
                line_start: Some(42),
                line_end: Some(42),
                snippet: Some("prisma.user.upsert({ where: { id }, create: data, update: data })".to_string()),
                rule_id: None,
                verified: true,
            }),
        }];
        let suppressed = post_filter_findings(&mut findings, &manifest);
        assert_eq!(suppressed, 1);
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_monorepo_frontend_stack_and_downgrades_missing_auth_fp_on_ui_component() {
        let dir = tempdir().unwrap();
        let web = dir.path().join("apps/web");
        fs::create_dir_all(&web).unwrap();
        fs::write(web.join("package.json"), r#"{"dependencies":{"next":"15.0.0","react":"19.0.0"}}"#).unwrap();

        let manifest = detect_stack_manifest(dir.path());
        assert!(format_stack_block(&manifest).contains("Frontend UI"));

        let mut findings = vec![Finding {
            id: "SEC-01".to_string(),
            severity: Severity::P1,
            source: FindingSource::Ai,
            category: FindingCategory::Security,
            file: "apps/web/src/components/room-crossword-editor.tsx".to_string(),
            line: Some(1),
            title: "Missing authentication check".to_string(),
            description: "The component does not implement any authentication or authorization checks.".to_string(),
            fix_suggestion: "Add role check".to_string(),
            evidence: None,
        }];
        post_filter_findings(&mut findings, &manifest);
        assert_eq!(findings[0].severity, Severity::P3);
        assert!(findings[0].description.contains("Frontend UI component"));
    }

    #[test]
    fn downgrades_react_jsx_auto_escape_xss_fp_but_keeps_dangerously_set_inner_html() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"next":"15.0.0","react":"19.0.0"}}"#,
        )
        .unwrap();
        let manifest = detect_stack_manifest(dir.path());
        assert!(manifest.has_react);

        let mut findings = vec![
            Finding {
                id: "SEC-005".to_string(),
                severity: Severity::P1,
                source: FindingSource::Ai,
                category: FindingCategory::Security,
                file: "src/components/Table.tsx".to_string(),
                line: Some(249),
                title: "Cross-site scripting (XSS)".to_string(),
                description: "Unsanitized user text rendered in JSX".to_string(),
                fix_suggestion: "Escape output".to_string(),
                evidence: Some(Evidence {
                    file: "src/components/Table.tsx".to_string(),
                    line_start: Some(249),
                    line_end: Some(249),
                    snippet: Some("<td>{item.note}</td>".to_string()),
                    rule_id: None,
                    verified: true,
                }),
            },
            Finding {
                id: "SEC-006".to_string(),
                severity: Severity::P1,
                source: FindingSource::Ai,
                category: FindingCategory::Security,
                file: "src/components/Preview.tsx".to_string(),
                line: Some(12),
                title: "XSS via raw HTML".to_string(),
                description: "Injects raw HTML".to_string(),
                fix_suggestion: "Sanitize with DOMPurify".to_string(),
                evidence: Some(Evidence {
                    file: "src/components/Preview.tsx".to_string(),
                    line_start: Some(12),
                    line_end: Some(12),
                    snippet: Some("<div dangerouslySetInnerHTML={{ __html: html }} />".to_string()),
                    rule_id: None,
                    verified: true,
                }),
            },
        ];

        let suppressed = post_filter_findings(&mut findings, &manifest);
        assert_eq!(suppressed, 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "SEC-006");
        assert_eq!(findings[0].severity, Severity::P1);
    }

    #[test]
    fn suppresses_firestore_nosql_sqli_false_positive() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"firebase-admin":"^12.0.0"}}"#,
        )
        .unwrap();
        let manifest = detect_stack_manifest(dir.path());
        assert!(manifest.has_nosql_sdk);
        assert!(format_stack_block(&manifest).contains("NoSQL"));

        let mut findings = vec![Finding {
            id: "SEC-002".to_string(),
            severity: Severity::P1,
            source: FindingSource::Ai,
            category: FindingCategory::Security,
            file: "src/app/api/withdrawals/route.ts".to_string(),
            line: Some(149),
            title: "SQL Injection risk".to_string(),
            description: "User object written to database".to_string(),
            fix_suggestion: "Use parameterized query".to_string(),
            evidence: Some(Evidence {
                file: "src/app/api/withdrawals/route.ts".to_string(),
                line_start: Some(149),
                line_end: Some(149),
                snippet: Some("t.set(withdrawalRef, newWithdrawal);".to_string()),
                rule_id: None,
                verified: true,
            }),
        }];

        let suppressed = post_filter_findings(&mut findings, &manifest);
        assert_eq!(suppressed, 1);
        assert!(findings.is_empty());
    }

    #[test]
    fn preserves_client_open_redirect_severity_on_frontend_ui() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"next":"15.0.0","react":"19.0.0"}}"#,
        )
        .unwrap();
        let manifest = detect_stack_manifest(dir.path());
        let mut findings = vec![Finding {
            id: "SEC-004".to_string(),
            severity: Severity::P2,
            source: FindingSource::Ai,
            category: FindingCategory::Security,
            file: "src/app/(auth)/login/page.tsx".to_string(),
            line: Some(27),
            title: "Open redirect via unvalidated from parameter".to_string(),
            description: "Post-login authentication flow assigns unvalidated ?from= URL to window.location.href.".to_string(),
            fix_suggestion: "Allow only same-origin relative paths.".to_string(),
            evidence: Some(Evidence {
                file: "src/app/(auth)/login/page.tsx".to_string(),
                line_start: Some(27),
                line_end: Some(27),
                snippet: Some("window.location.href = targetUrl;".to_string()),
                rule_id: None,
                verified: true,
            }),
        }];

        post_filter_findings(&mut findings, &manifest);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::P2);
        assert!(!findings[0].description.contains("Auto-downgraded"));
    }

    #[test]
    fn detects_subdir_go_mod_gorm_v2_stack_guard() {
        let dir = tempdir().unwrap();
        let backend = dir.path().join("backend");
        fs::create_dir_all(&backend).unwrap();
        fs::write(
            backend.join("go.mod"),
            "module example.com/shop\n\nrequire gorm.io/gorm v1.31.1\n",
        )
        .unwrap();
        let manifest = detect_stack_manifest(dir.path());
        assert!(manifest.has_typed_orm);
        let block = format_stack_block(&manifest);
        assert!(block.contains("GORM v2"));
        assert!(block.contains("Schema.LookUpField"));
    }

    #[test]
    fn detects_nextjs_16_proxy_ts_guard_and_skips_nextjs_15() {
        let dir16 = tempdir().unwrap();
        fs::write(
            dir16.path().join("package.json"),
            r#"{"dependencies":{"next":"^16.1.0","react":"19.0.0"}}"#,
        )
        .unwrap();
        let m16 = detect_stack_manifest(dir16.path());
        assert!(m16.has_nextjs_16_plus);
        assert!(format_stack_block(&m16).contains("proxy.ts"));

        let dir15 = tempdir().unwrap();
        fs::write(
            dir15.path().join("package.json"),
            r#"{"dependencies":{"next":"15.2.0","react":"19.0.0"}}"#,
        )
        .unwrap();
        let m15 = detect_stack_manifest(dir15.path());
        assert!(!m15.has_nextjs_16_plus);
        assert!(!format_stack_block(&m15).contains("proxy.ts"));
    }
}
