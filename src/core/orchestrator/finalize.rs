use std::collections::{BTreeMap, HashSet};

use crate::core::distiller::DistilledBrief;
use crate::core::graph::DependencyGraph;
use crate::reporters::model::{Finding, FindingCategory, FindingSource, TestCase};

/// Computes Token Ledger metrics (Reuse >= 2: `cli/scan.rs` and `mcp/tools.rs`).
pub fn compute_token_stats(
    brief: &DistilledBrief,
    graph: &DependencyGraph,
    prompt_tokens_reported: usize,
    completion_tokens: usize,
    is_cloud_provider: bool,
) -> crate::reporters::model::TokenStats {
    let raw_context_tokens = brief.raw_tokens + graph.raw_code_tokens;
    let prompt_tokens = prompt_tokens_reported.max(brief.estimated_tokens + graph.total_code_tokens);
    let distill_saved_tokens = raw_context_tokens.saturating_sub(prompt_tokens);
    let provider_mode = if is_cloud_provider { "cloud" } else { "local" }.to_string();
    let estimated_cloud_tokens_saved = if is_cloud_provider {
        distill_saved_tokens
    } else {
        raw_context_tokens.saturating_add(completion_tokens)
    };

    crate::reporters::model::TokenStats {
        raw_context_tokens,
        prompt_tokens,
        completion_tokens,
        distill_saved_tokens,
        provider_mode,
        estimated_cloud_tokens_saved,
    }
}


pub fn merge_and_dedupe_findings(static_findings: &[Finding], ai_findings: &[Finding]) -> Vec<Finding> {
    let mut deduped: BTreeMap<(String, usize, u8, String), Finding> = BTreeMap::new();

    for finding in static_findings.iter().chain(ai_findings.iter()) {
        // Keep one highest-severity representative CVE per distinct package@version in a lockfile.
        let sub_key = if finding.source == FindingSource::Static && finding.id.starts_with("OSV-") {
            finding
                .evidence
                .as_ref()
                .and_then(|e| e.snippet.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&finding.title)
                .to_ascii_lowercase()
        } else {
            String::new()
        };
        let key = (
            finding.file.to_ascii_lowercase(),
            finding.line.unwrap_or(0) / 3,
            category_code(finding.category),
            sub_key,
        );

        match deduped.get(&key) {
            Some(existing) if !should_replace(existing, finding) => {}
            _ => {
                deduped.insert(key, finding.clone());
            }
        }
    }

    let mut out: Vec<Finding> = deduped.into_values().collect();
    out.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
    out
}

fn should_replace(existing: &Finding, candidate: &Finding) -> bool {
    if candidate.severity != existing.severity {
        return candidate.severity < existing.severity; // P0 < P1 < P2 < P3
    }
    existing.source == FindingSource::Ai && candidate.source == FindingSource::Static
}

fn category_code(cat: FindingCategory) -> u8 {
    match cat {
        FindingCategory::Security => 0,
        FindingCategory::Bug => 1,
        FindingCategory::Perf => 2,
        FindingCategory::Pdpa => 3,
    }
}

pub fn finalize_findings(findings: &mut Vec<Finding>) {
    // 1. Group identical VERIFIED non-secret AI patterns across 3+ distinct files into 1 compact entry.
    //    Never collapse [UNVERIFIED] findings or secret findings under an unrelated head file.
    let mut grouped_ai: BTreeMap<(u8, String), Vec<Finding>> = BTreeMap::new();
    let mut keep = Vec::new();
    for f in findings.drain(..) {
        let norm_title = f.title.trim().to_ascii_lowercase();
        let is_verified = f.evidence.as_ref().is_some_and(|e| e.verified);
        if f.source == FindingSource::Ai && is_verified && !is_secret_title(&norm_title) {
            grouped_ai
                .entry((category_code(f.category), norm_title))
                .or_default()
                .push(f);
        } else {
            keep.push(f);
        }
    }
    for (_, mut items) in grouped_ai {
        let distinct_files: Vec<String> = {
            let mut set = HashSet::new();
            items
                .iter()
                .filter_map(|f| {
                    let key = f.file.to_ascii_lowercase();
                    if set.insert(key) { Some(f.file.clone()) } else { None }
                })
                .collect()
        };
        if distinct_files.len() >= 3 {
            items.sort_by(|a, b| a.severity.cmp(&b.severity));
            let mut head = items.remove(0);
            let extra = distinct_files.len() - 1;
            head.file = format!("{} (+{extra} files)", distinct_files[0]);
            head.description = format!(
                "{} [Grouped across {} files: {}]",
                head.description,
                distinct_files.len(),
                distinct_files.join(", ")
            );
            keep.push(head);
        } else {
            keep.extend(items);
        }
    }

    keep.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    // 2. Assign unique sequential IDs to AI findings (preserving deterministic static IDs).
    let (mut sec_n, mut bug_n, mut perf_n, mut pdpa_n) = (0usize, 0usize, 0usize, 0usize);
    for f in &mut keep {
        if f.source == FindingSource::Ai {
            f.id = match f.category {
                FindingCategory::Security => {
                    sec_n += 1;
                    format!("SEC-{sec_n:03}")
                }
                FindingCategory::Bug => {
                    bug_n += 1;
                    format!("BUG-{bug_n:03}")
                }
                FindingCategory::Perf => {
                    perf_n += 1;
                    format!("PERF-{perf_n:03}")
                }
                FindingCategory::Pdpa => {
                    pdpa_n += 1;
                    format!("PDPA-{pdpa_n:03}")
                }
            };
        }
    }
    *findings = keep;
}

fn is_secret_title(norm_title: &str) -> bool {
    [
        "secret",
        "credential",
        "api key",
        "private key",
        "hardcoded",
        "password",
        "token",
    ]
    .iter()
    .any(|k| norm_title.contains(k))
}

pub fn dedupe_test_cases(cases: &[TestCase]) -> Vec<TestCase> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tc in cases {
        let key = format!(
            "{}::{}",
            tc.target_file.to_ascii_lowercase(),
            tc.title.trim().to_ascii_lowercase()
        );
        if seen.insert(key) {
            out.push(tc.clone());
        }
    }
    out
}
