pub mod filter;
pub mod gitleaks;
pub mod lockfile;
pub mod osv;
pub mod semgrep;

pub use filter::{
    filter_static_findings, filter_static_findings_with_options, StaticFilterOptions,
};

use std::path::Path;

use anyhow::Result;
use reqwest::Client;

use crate::config::project::ScannersSection;
use crate::reporters::model::Finding;
use gitleaks::GitleaksScanner;
use osv::OsvScanner;
use semgrep::SemgrepScanner;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScannerStatus {
    Available(String),
    Missing,
}

#[derive(Debug, Clone)]
pub struct ScannerRunResult {
    pub scanner: &'static str,
    pub skipped: bool,
    pub findings: Vec<Finding>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct StaticScanBatch {
    pub results: Vec<ScannerRunResult>,
}

impl StaticScanBatch {
    pub fn all_findings(&self) -> Vec<Finding> {
        self.results
            .iter()
            .flat_map(|r| r.findings.iter().cloned())
            .collect()
    }
}

pub trait StaticScanner: Send + Sync {
    fn name(&self) -> &'static str;
    fn detect_version(&self) -> Option<String>;
    fn scan(&self, target: &Path) -> Result<ScannerRunResult>;
}

fn build_scanners(enabled: &[String]) -> Vec<Box<dyn StaticScanner>> {
    let mut list: Vec<Box<dyn StaticScanner>> = Vec::new();
    for name in enabled {
        match name.trim().to_ascii_lowercase().as_str() {
            "semgrep" => list.push(Box::new(SemgrepScanner)),
            "gitleaks" => list.push(Box::new(GitleaksScanner)),
            "osv" | "osv-scanner" => list.push(Box::new(OsvScanner)),
            other => {
                tracing::warn!("Unknown static scanner '{other}' in config; ignoring.");
            }
        }
    }
    list
}

/// Probes availability of enabled static scanners (0-Token, used by `crux doctor`).
pub fn probe_scanners(enabled: &[String]) -> Vec<(&'static str, ScannerStatus)> {
    build_scanners(enabled)
        .into_iter()
        .map(|scanner| {
            let status = match scanner.detect_version() {
                Some(ver) => ScannerStatus::Available(ver),
                None => ScannerStatus::Missing,
            };
            (scanner.name(), status)
        })
        .collect()
}

/// Runs all enabled static scanners, skipping missing binaries gracefully without aborting.
pub fn run_enabled_scanners(target: &Path, enabled: &[String]) -> StaticScanBatch {
    let mut results = Vec::new();
    for scanner in build_scanners(enabled) {
        if scanner.detect_version().is_none() {
            results.push(ScannerRunResult {
                scanner: scanner.name(),
                skipped: true,
                findings: Vec::new(),
                note: Some("not installed (gracefully skipped)".to_string()),
            });
            continue;
        }

        match scanner.scan(target) {
            Ok(res) => results.push(res),
            Err(err) => results.push(ScannerRunResult {
                scanner: scanner.name(),
                skipped: true,
                findings: Vec::new(),
                note: Some(format!("execution warning: {err}")),
            }),
        }
    }
    StaticScanBatch { results }
}

/// Hybrid 0-Token scanner runner:
/// Runs local CLI scanners first; if `osv` is enabled, `osv-scanner` is missing,
/// and offline mode is not requested, falls back to built-in lockfile + OSV.dev batch API.
pub async fn run_enabled_scanners_async(
    target: &Path,
    cfg: &ScannersSection,
    ignore_patterns: &[String],
) -> StaticScanBatch {
    let mut batch = run_enabled_scanners(target, &cfg.enabled);
    let offline_env = std::env::var("CRUX_OFFLINE")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    if cfg.cve_offline_only || offline_env {
        return batch;
    }

    let osv_missing_idx = batch
        .results
        .iter()
        .position(|r| r.scanner == "osv" && r.skipped);
    let Some(idx) = osv_missing_idx else {
        return batch;
    };

    let deps = lockfile::collect_lockfile_deps_with_ignore(target, ignore_patterns);
    if deps.is_empty() {
        batch.results[idx].note = Some("no supported lockfiles found".to_string());
        return batch;
    }

    let Ok(client) = Client::builder().build() else {
        return batch;
    };
    match lockfile::query_osv_batch(&client, lockfile::DEFAULT_OSV_API_BASE, &deps).await {
        Ok(findings) => {
            batch.results[idx] = ScannerRunResult {
                scanner: "osv",
                skipped: false,
                findings,
                note: Some(format!("via built-in lockfile + OSV.dev ({} deps)", deps.len())),
            };
        }
        Err(err) => {
            batch.results[idx].note = Some(format!("OSV.dev fallback skipped: {err}"));
        }
    }

    batch
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn skips_unknown_or_empty_scanners_gracefully() {
        let dir = tempdir().unwrap();
        let batch = run_enabled_scanners(dir.path(), &["nonexistent-tool".to_string()]);
        assert!(batch.results.is_empty());
        assert!(batch.all_findings().is_empty());
    }
}
