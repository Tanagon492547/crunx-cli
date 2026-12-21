use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::reporters::model::{Evidence, Finding, FindingCategory, FindingSource, Severity};
use crate::scanners::{ScannerRunResult, StaticScanner};

pub struct SemgrepScanner;

#[derive(Deserialize)]
struct SemgrepOutput {
    #[serde(default)]
    results: Vec<SemgrepResult>,
}

#[derive(Deserialize)]
struct SemgrepResult {
    check_id: String,
    path: String,
    start: SemgrepPos,
    extra: SemgrepExtra,
}

#[derive(Deserialize)]
struct SemgrepPos {
    line: usize,
}

#[derive(Deserialize)]
struct SemgrepExtra {
    message: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    metadata: Option<SemgrepMetadata>,
}

#[derive(Deserialize)]
struct SemgrepMetadata {
    #[serde(default)]
    category: Option<String>,
}

impl StaticScanner for SemgrepScanner {
    fn name(&self) -> &'static str {
        "semgrep"
    }

    fn detect_version(&self) -> Option<String> {
        let out = Command::new("semgrep").arg("--version").output().ok()?;
        if !out.status.success() {
            return None;
        }
        let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if ver.is_empty() { None } else { Some(ver) }
    }

    fn scan(&self, target: &Path) -> Result<ScannerRunResult> {
        let out = Command::new("semgrep")
            .args(["--json", "--metrics=off", "--quiet"])
            .arg(target)
            .output()
            .context("Failed to spawn semgrep")?;

        let stdout = String::from_utf8_lossy(&out.stdout);
        let findings = parse_semgrep_json(&stdout)?;

        Ok(ScannerRunResult {
            scanner: self.name(),
            skipped: false,
            findings,
            note: None,
        })
    }
}

pub fn parse_semgrep_json(raw: &str) -> Result<Vec<Finding>> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let parsed: SemgrepOutput =
        serde_json::from_str(raw).context("Failed to parse semgrep JSON output")?;

    let findings = parsed
        .results
        .into_iter()
        .enumerate()
        .map(|(idx, item)| {
            let severity = match item.extra.severity.to_ascii_uppercase().as_str() {
                "ERROR" => Severity::P1,
                "WARNING" => Severity::P2,
                _ => Severity::P3,
            };

            let category = match item
                .extra
                .metadata
                .as_ref()
                .and_then(|m| m.category.as_deref())
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                Some("security") => FindingCategory::Security,
                Some("performance") => FindingCategory::Perf,
                _ => FindingCategory::Bug,
            };

            let fix_suggestion = item
                .extra
                .fix
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("Address Semgrep rule `{}` at this location.", item.check_id));

            let file_norm = item.path.replace('\\', "/");
            let rule_id = item.check_id.clone();
            Finding {
                id: format!("SEMGREP-{:03}", idx + 1),
                severity,
                source: FindingSource::Static,
                category,
                file: file_norm.clone(),
                line: Some(item.start.line),
                title: item.check_id,
                description: item.extra.message,
                fix_suggestion,
                evidence: Some(Evidence {
                    file: file_norm,
                    line_start: Some(item.start.line),
                    line_end: Some(item.start.line),
                    snippet: None,
                    rule_id: Some(rule_id),
                    verified: true,
                }),
            }
        })
        .collect();

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_semgrep_json_into_static_findings() {
        let fixture = r#"{
            "results": [
                {
                    "check_id": "rust.lang.security.sql-injection",
                    "path": "src/db/query.rs",
                    "start": { "line": 28 },
                    "extra": {
                        "message": "Unsanitized SQL query string",
                        "severity": "ERROR",
                        "fix": "Use parameterized binds",
                        "metadata": { "category": "security" }
                    }
                },
                {
                    "check_id": "rust.best-practice.unwrap",
                    "path": "src/main.rs",
                    "start": { "line": 12 },
                    "extra": {
                        "message": "Avoid unwrap in production path",
                        "severity": "WARNING"
                    }
                }
            ]
        }"#;

        let findings = parse_semgrep_json(fixture).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].severity, Severity::P1);
        assert_eq!(findings[0].source, FindingSource::Static);
        assert_eq!(findings[0].category, FindingCategory::Security);
        assert_eq!(findings[0].line, Some(28));
        assert_eq!(findings[0].fix_suggestion, "Use parameterized binds");

        assert_eq!(findings[1].severity, Severity::P2);
        assert_eq!(findings[1].category, FindingCategory::Bug);
    }
}
