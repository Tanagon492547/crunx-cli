use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::reporters::model::{Evidence, Finding, FindingCategory, FindingSource, Severity};
use crate::scanners::{ScannerRunResult, StaticScanner};

pub struct OsvScanner;

#[derive(Deserialize)]
struct OsvScannerOutput {
    #[serde(default)]
    results: Vec<OsvScannerResult>,
}

#[derive(Deserialize)]
struct OsvScannerResult {
    source: OsvSource,
    #[serde(default)]
    packages: Vec<OsvPackageResult>,
}

#[derive(Deserialize)]
struct OsvSource {
    #[serde(default)]
    path: String,
}

#[derive(Deserialize)]
struct OsvPackageResult {
    package: OsvPackageMeta,
    #[serde(default)]
    vulnerabilities: Vec<OsvVuln>,
}

#[derive(Deserialize)]
struct OsvPackageMeta {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    ecosystem: String,
}

#[derive(Deserialize)]
pub struct OsvVuln {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub details: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub database_specific: Option<OsvDbSpecific>,
    #[serde(default)]
    pub affected: Vec<OsvAffected>,
}

#[derive(Deserialize)]
pub struct OsvDbSpecific {
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub cvss_score: Option<f32>,
}

#[derive(Deserialize)]
pub struct OsvAffected {
    #[serde(default)]
    pub ranges: Vec<OsvRange>,
}

#[derive(Deserialize)]
pub struct OsvRange {
    #[serde(default)]
    pub events: Vec<OsvEvent>,
}

#[derive(Deserialize)]
pub struct OsvEvent {
    #[serde(default)]
    pub fixed: Option<String>,
}

impl StaticScanner for OsvScanner {
    fn name(&self) -> &'static str {
        "osv"
    }

    fn detect_version(&self) -> Option<String> {
        let out = Command::new("osv-scanner").arg("--version").output().ok()?;
        if !out.status.success() {
            return None;
        }
        let ver = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if ver.is_empty() { None } else { Some(ver) }
    }

    fn scan(&self, target: &Path) -> Result<ScannerRunResult> {
        let out = Command::new("osv-scanner")
            .args(["scan", "--format", "json", "-r"])
            .arg(target)
            .output()
            .context("Failed to spawn osv-scanner")?;

        let stdout = String::from_utf8_lossy(&out.stdout);
        let findings = parse_osv_scanner_json(&stdout)?;
        Ok(ScannerRunResult {
            scanner: self.name(),
            skipped: false,
            findings,
            note: Some("via osv-scanner CLI".to_string()),
        })
    }
}

/// Maps numeric CVSS score or textual severity label into CRUX P0..P3 tiers.
pub fn map_cvss_to_severity(score: Option<f32>, label: Option<&str>) -> Severity {
    if let Some(s) = score {
        return if s >= 9.0 {
            Severity::P0
        } else if s >= 7.0 {
            Severity::P1
        } else if s >= 4.0 {
            Severity::P2
        } else {
            Severity::P3
        };
    }

    match label.map(str::to_ascii_uppercase).as_deref() {
        Some("CRITICAL") => Severity::P0,
        Some("HIGH") => Severity::P1,
        Some("MEDIUM") | Some("MODERATE") => Severity::P2,
        _ => Severity::P3,
    }
}

pub fn vuln_to_finding(
    idx: usize,
    lockfile_rel: &str,
    pkg_name: &str,
    pkg_version: &str,
    ecosystem: &str,
    vuln: &OsvVuln,
) -> Finding {
    let cve_id = vuln
        .aliases
        .iter()
        .find(|a| a.starts_with("CVE-"))
        .cloned()
        .unwrap_or_else(|| vuln.id.clone());
    let score = vuln.database_specific.as_ref().and_then(|d| d.cvss_score);
    let label = vuln
        .database_specific
        .as_ref()
        .and_then(|d| d.severity.as_deref());
    let severity = map_cvss_to_severity(score, label);

    let fixed_version = vuln
        .affected
        .iter()
        .flat_map(|a| a.ranges.iter())
        .flat_map(|r| r.events.iter())
        .find_map(|e| e.fixed.clone());

    let description = vuln
        .summary
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| vuln.details.as_deref().filter(|s| !s.trim().is_empty()))
        .unwrap_or("Known vulnerability reported by OSV database.")
        .chars()
        .take(300)
        .collect::<String>();

    let fix_suggestion = match fixed_version {
        Some(ver) => format!("Upgrade `{pkg_name}` ({ecosystem}) from `{pkg_version}` to `>= {ver}`."),
        None => format!("Review advisory `{cve_id}` and upgrade or replace `{pkg_name}` (`{pkg_version}`)."),
    };

    let file_norm = lockfile_rel.replace('\\', "/");
    Finding {
        id: format!("OSV-{:03}", idx + 1),
        severity,
        source: FindingSource::Static,
        category: FindingCategory::Security,
        file: file_norm.clone(),
        line: None,
        title: format!("{cve_id} in {pkg_name}@{pkg_version}"),
        description,
        fix_suggestion,
        evidence: Some(Evidence {
            file: file_norm,
            line_start: None,
            line_end: None,
            snippet: Some(format!("{pkg_name}@{pkg_version}")),
            rule_id: Some(cve_id),
            verified: true,
        }),
    }
}

pub fn parse_osv_scanner_json(raw: &str) -> Result<Vec<Finding>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let parsed: OsvScannerOutput =
        serde_json::from_str(trimmed).context("Failed to parse osv-scanner JSON output")?;

    let mut findings = Vec::new();
    for res in parsed.results {
        for pkg in res.packages {
            for vuln in pkg.vulnerabilities {
                let idx = findings.len();
                findings.push(vuln_to_finding(
                    idx,
                    &res.source.path,
                    &pkg.package.name,
                    &pkg.package.version,
                    &pkg.package.ecosystem,
                    &vuln,
                ));
            }
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_osv_scanner_json_and_cvss_severities() {
        let fixture = r#"{
            "results": [{
                "source": { "path": "Cargo.lock" },
                "packages": [{
                    "package": { "name": "openssl", "version": "0.10.30", "ecosystem": "crates.io" },
                    "vulnerabilities": [
                        {
                            "id": "GHSA-aaaa-bbbb-cccc",
                            "aliases": ["CVE-2024-9999"],
                            "summary": "Buffer overflow in TLS parser",
                            "database_specific": { "cvss_score": 9.8, "severity": "CRITICAL" },
                            "affected": [{ "ranges": [{ "events": [{ "fixed": "0.10.66" }] }] }]
                        },
                        {
                            "id": "GHSA-1111-2222-3333",
                            "summary": "High severity DoS",
                            "database_specific": { "severity": "HIGH" }
                        },
                        {
                            "id": "GHSA-4444-5555-6666",
                            "summary": "Moderate issue",
                            "database_specific": { "cvss_score": 5.3 }
                        }
                    ]
                }]
            }]
        }"#;

        let findings = parse_osv_scanner_json(fixture).unwrap();
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].severity, Severity::P0);
        assert_eq!(findings[0].source, FindingSource::Static);
        assert_eq!(findings[0].evidence.as_ref().unwrap().rule_id.as_deref(), Some("CVE-2024-9999"));
        assert!(findings[0].evidence.as_ref().unwrap().verified);
        assert!(findings[0].fix_suggestion.contains(">= 0.10.66"));

        assert_eq!(findings[1].severity, Severity::P1);
        assert_eq!(findings[2].severity, Severity::P2);
    }
}
