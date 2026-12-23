use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use chrono::Utc;
use serde::Deserialize;

use crate::reporters::model::{Evidence, Finding, FindingCategory, FindingSource, Severity};
use crate::scanners::{ScannerRunResult, StaticScanner};

pub struct GitleaksScanner;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GitleaksItem {
    #[serde(default)]
    rule_id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    file: String,
    #[serde(default)]
    start_line: usize,
    // Intentionally NOT copied into Finding to uphold Secret Shield (never echo raw secrets).
}

impl StaticScanner for GitleaksScanner {
    fn name(&self) -> &'static str {
        "gitleaks"
    }

    fn detect_version(&self) -> Option<String> {
        let out = Command::new("gitleaks").arg("version").output().ok()?;
        if !out.status.success() {
            return None;
        }
        let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if ver.is_empty() { None } else { Some(ver) }
    }

    fn scan(&self, target: &Path) -> Result<ScannerRunResult> {
        let stamp = format!("{}-{}", std::process::id(), Utc::now().timestamp_millis());
        let report_file = std::env::temp_dir().join(format!("crux-gitleaks-{stamp}.json"));
        let temp_cfg_file = if !target.join(".gitleaks.toml").is_file() {
            let p = std::env::temp_dir().join(format!("crux-gitleaks-cfg-{stamp}.toml"));
            let cfg_toml = r#"[extend]
useDefault = true

[allowlist]
description = "CRUX skip build/cache/vendor directories for fast scans"
paths = [
  '''(^|[\\/])(target|node_modules|\.next|\.nuxt|\.svelte-kit|dist|build|out|\.venv|venv|__pycache__|coverage|\.cache|\.git)([\\/]|$)''',
  '''(^|[\\/])\.env(\..+)?\.local$''',
]
"#;
            fs::write(&p, cfg_toml).ok().map(|_| p)
        } else {
            None
        };

        let mut cmd = Command::new("gitleaks");
        cmd.args(["detect", "--no-git", "--exit-code", "0", "--report-format", "json"]);
        if let Some(ref cfg_path) = temp_cfg_file {
            cmd.arg("--config").arg(cfg_path);
        }
        let status = cmd
            .arg("--source")
            .arg(target)
            .arg("--report-path")
            .arg(&report_file)
            .status()
            .context("Failed to spawn gitleaks")?;

        let raw = fs::read_to_string(&report_file).unwrap_or_default();
        let _ = fs::remove_file(&report_file);
        if let Some(cfg_path) = temp_cfg_file {
            let _ = fs::remove_file(cfg_path);
        }

        if !status.success() && raw.trim().is_empty() {
            return Ok(ScannerRunResult {
                scanner: self.name(),
                skipped: true,
                findings: Vec::new(),
                note: Some(format!("gitleaks exited with status {status}")),
            });
        }

        let findings = parse_gitleaks_json(&raw)?;
        Ok(ScannerRunResult {
            scanner: self.name(),
            skipped: false,
            findings,
            note: None,
        })
    }
}

/// Converts Gitleaks JSON into P0 Security findings while strictly omitting raw secret values.
pub fn parse_gitleaks_json(raw: &str) -> Result<Vec<Finding>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let items: Vec<GitleaksItem> =
        serde_json::from_str(trimmed).context("Failed to parse gitleaks JSON report")?;

    let findings = items
        .into_iter()
        .enumerate()
        .map(|(idx, item)| {
            let rule = if item.rule_id.is_empty() {
                "generic-secret".to_string()
            } else {
                item.rule_id
            };
            let summary = if item.description.is_empty() {
                "Potential hardcoded secret detected".to_string()
            } else {
                item.description
            };

            let file_norm = item.file.replace('\\', "/");
            let line_opt = if item.start_line > 0 {
                Some(item.start_line)
            } else {
                None
            };
            Finding {
                id: format!("GITLEAKS-{:03}", idx + 1),
                severity: Severity::P0,
                source: FindingSource::Static,
                category: FindingCategory::Security,
                file: file_norm.clone(),
                line: line_opt,
                title: format!("Hardcoded Secret ({rule})"),
                description: format!("{summary} [value redacted: ***]"),
                fix_suggestion: "Revoke/rotate this credential immediately, remove it from source code, and reference it via an environment variable (`api_key_env`).".to_string(),
                evidence: Some(Evidence {
                    file: file_norm,
                    line_start: line_opt,
                    line_end: line_opt,
                    snippet: None, // Never store raw secret snippet.
                    rule_id: Some(rule),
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
    fn parses_gitleaks_json_as_p0_without_leaking_raw_secret() {
        let dummy_credential = "DUMMY_FIXTURE_VALUE_MUST_NOT_ECHO_9999";
        let fixture = format!(
            r#"[
                {{
                    "RuleID": "generic-api-key",
                    "Description": "Hardcoded API Credential",
                    "File": "src/config/dev.rs",
                    "StartLine": 19,
                    "Secret": "{dummy_credential}",
                    "Match": "credential = \"{dummy_credential}\""
                }}
            ]"#
        );

        let findings = parse_gitleaks_json(&fixture).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::P0);
        assert_eq!(findings[0].source, FindingSource::Static);
        assert_eq!(findings[0].category, FindingCategory::Security);
        assert_eq!(findings[0].line, Some(19));

        // Secret Shield verification: raw value MUST NEVER appear anywhere in Finding!
        let serialized = serde_json::to_string(&findings[0]).unwrap();
        assert!(!serialized.contains(dummy_credential));
        assert!(findings[0].description.contains("***"));
    }
}
