use std::fs;
use std::path::Path;

use crate::reporters::model::{Finding, FindingSource, Severity};

/// 0-Token detected tech stack manifest used to suppress common local-LLM false positives.
#[derive(Debug, Clone, Default)]
pub struct StackManifest {
    pub summary_lines: Vec<String>,
    pub has_prisma: bool,
    pub has_typed_orm: bool,
    pub is_markdown_only_output: bool,
}

/// Scans root manifest files (`package.json`, `Cargo.toml`, `go.mod`, `pyproject.toml`) at 0 tokens.
pub fn detect_stack_manifest(project_root: &Path) -> StackManifest {
    let mut m = StackManifest::default();

    if let Ok(raw) = fs::read_to_string(project_root.join("package.json")) {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("\"prisma\"") || lower.contains("\"@prisma/client\"") {
            m.has_prisma = true;
            m.has_typed_orm = true;
            m.summary_lines.push(
                "ORM: Prisma typed client (parameterized queries — DO NOT report SQLi on standard Prisma where/findMany/create calls; flag only $queryRawUnsafe or string-interpolated raw SQL).".to_string(),
            );
        } else if lower.contains("\"drizzle-orm\"")
            || lower.contains("\"typeorm\"")
            || lower.contains("\"sequelize\"")
        {
            m.has_typed_orm = true;
            m.summary_lines.push(
                "ORM: Typed JS/TS ORM detected (parameterized by default — flag SQLi only on raw string-interpolated SQL).".to_string(),
            );
        }

        if lower.contains("\"react\"")
            || lower.contains("\"next\"")
            || lower.contains("\"vue\"")
            || lower.contains("\"svelte\"")
        {
            m.summary_lines.push(
                "Frontend: Auto-escaped templates — flag XSS only on dangerouslySetInnerHTML, v-html, innerHTML, or unvalidated javascript: hrefs.".to_string(),
            );
        }

        if lower.contains("@modelcontextprotocol/") {
            m.is_markdown_only_output = true;
            m.summary_lines.push(
                "Output: MCP server returns plain text/Markdown for AI clients, not browser HTML.".to_string(),
            );
        }
    }

    if let Ok(raw) = fs::read_to_string(project_root.join("Cargo.toml")) {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("sqlx") || lower.contains("diesel") || lower.contains("rusqlite") {
            m.has_typed_orm = true;
            m.summary_lines.push(
                "DB (Rust): Parameterized SQL crate detected — flag SQLi only on format!()/string concatenation passed to SQL execution.".to_string(),
            );
        }
    }

    if let Ok(raw) = fs::read_to_string(project_root.join("go.mod")) {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("gorm.io/gorm") {
            m.has_typed_orm = true;
            m.summary_lines.push(
                "DB (Go): GORM detected — flag SQLi only on raw concatenated queries (Raw/Exec with fmt.Sprintf).".to_string(),
            );
        }
    }

    if let Ok(raw) = fs::read_to_string(project_root.join("pyproject.toml")) {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("sqlalchemy") || lower.contains("django") {
            m.has_typed_orm = true;
            m.summary_lines.push(
                "DB (Python): Parameterized ORM detected — flag SQLi only on raw text()/f-string SQL queries.".to_string(),
            );
        }
    }

    // Keep injected block compact (<= 4 lines).
    m.summary_lines.truncate(4);
    m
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

/// Deterministic 0-token post-filter that downgrades clear stack-incompatible AI false positives.
pub fn post_filter_findings(findings: &mut [Finding], manifest: &StackManifest) {
    for f in findings.iter_mut() {
        if f.source != FindingSource::Ai {
            continue;
        }
        let text = format!("{} {}", f.title, f.description).to_ascii_lowercase();
        let snippet_lower = f
            .evidence
            .as_ref()
            .and_then(|e| e.snippet.as_deref())
            .unwrap_or("")
            .to_ascii_lowercase();

        if manifest.has_prisma
            && (text.contains("sql injection") || text.contains("sqli"))
            && !text.contains("queryrawunsafe")
            && !text.contains("executerawunsafe")
            && !snippet_lower.contains("$queryrawunsafe")
            && !snippet_lower.contains("$executerawunsafe")
            && !text.contains("raw sql")
            && f.severity < Severity::P3
        {
            f.severity = Severity::P3;
            f.description
                .push_str(" [Auto-downgraded: Prisma typed queries are parameterized]");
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
    }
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

        post_filter_findings(&mut findings, &manifest);
        assert_eq!(findings[0].severity, Severity::P3);
        assert!(findings[0].description.contains("Auto-downgraded"));
        assert_eq!(findings[1].severity, Severity::P1);
    }
}
