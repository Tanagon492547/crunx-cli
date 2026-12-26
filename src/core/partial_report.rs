use std::path::Path;

use chrono::Utc;

use crate::core::orchestrator::{dedupe_test_cases, finalize_findings, merge_and_dedupe_findings};
use crate::core::stack::{detect_stack_manifest, post_filter_findings};
use crate::core::verifier::verify_receipts;
use crate::queue::model::{CheckpointRecord, JobRecord};
use crate::reporters::model::{
    Finding, FindingCategory, FindingSource, LlmScanPayload, ScanReport, Severity, TokenStats,
};

/// Shared helper to assemble a verified partial `ScanReport` from persisted SQLite checkpoints.
/// Reused by graceful `Ctrl+C` handling in `core/scan_job.rs` and checkpoint fallback in `cli/report.rs`.
pub fn assemble_partial_report(
    job: &JobRecord,
    checkpoints: &[CheckpointRecord],
    static_findings: &[Finding],
    model_override: Option<&str>,
    project_root: Option<&Path>,
) -> ScanReport {
    let mut ai_findings = Vec::new();
    let mut ai_tests = Vec::new();

    for cp in checkpoints {
        if let Ok(payload) = serde_json::from_str::<LlmScanPayload>(&cp.result_json) {
            ai_findings.extend(payload.findings);
            ai_tests.extend(payload.test_cases);
        }
    }

    let mut findings = merge_and_dedupe_findings(static_findings, &ai_findings);
    let mut test_cases = dedupe_test_cases(&ai_tests);

    if let Some(root) = project_root {
        let manifest = detect_stack_manifest(root);
        post_filter_findings(&mut findings, &manifest);
        verify_receipts(root, &mut findings, &mut test_cases);
        finalize_findings(&mut findings);
    }

    let total_chunks = job.total_chunks.max(checkpoints.len());
    let partial_notice = Finding {
        id: "CRUX-PARTIAL".to_string(),
        severity: Severity::P3,
        source: FindingSource::Static,
        category: FindingCategory::Bug,
        file: job.target.clone(),
        line: None,
        title: format!(
            "Partial report: {}/{} chunk(s) completed ({})",
            checkpoints.len(),
            total_chunks,
            job.status.as_str()
        ),
        description: "Scan was interrupted or has not finished all chunks. Results reflect completed checkpoints only.".to_string(),
        fix_suggestion: "Re-run `crux scan` on the remaining scope or narrow with `--diff` / `--focus security`.".to_string(),
        evidence: None,
    };
    findings.insert(0, partial_notice);

    let end_ms = job
        .finished_at
        .unwrap_or_else(|| Utc::now().timestamp_millis());
    let duration_ms = job
        .started_at
        .map(|s| end_ms.saturating_sub(s).max(0) as u64)
        .unwrap_or(0);

    let model = model_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown (partial)")
        .to_string();

    ScanReport {
        job_id: job.id.clone(),
        project_id: job.project_id.clone(),
        actor: job.actor.clone(),
        project_name: job.project_name.clone(),
        target_scope: job.target.clone(),
        model,
        created_at: Utc::now().to_rfc3339(),
        duration_ms,
        token_stats: TokenStats {
            provider_mode: "partial".to_string(),
            ..TokenStats::default()
        },
        findings,
        test_cases,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::model::JobStatus;
    use crate::reporters::model::{ScenarioType, TestCase};

    fn sample_job(status: JobStatus) -> JobRecord {
        JobRecord {
            id: "abcd1234".to_string(),
            project_id: "proj-1".to_string(),
            actor: "athen".to_string(),
            project_name: "demo".to_string(),
            target: "src/".to_string(),
            status,
            current_step: "cancelled".to_string(),
            total_chunks: 4,
            completed_chunks: 2,
            report_path: None,
            created_at: 1000,
            started_at: Some(2000),
            finished_at: Some(12000),
        }
    }

    #[test]
    fn assembles_findings_skips_and_tests_with_partial_notice() {
        let payload_ok = LlmScanPayload {
            findings: vec![Finding {
                id: "SEC-1".to_string(),
                severity: Severity::P1,
                source: FindingSource::Ai,
                category: FindingCategory::Security,
                file: "src/a.rs".to_string(),
                line: Some(10),
                title: "Auth bypass".to_string(),
                description: "Missing verify".to_string(),
                fix_suggestion: "Verify token".to_string(),
                evidence: None,
            }],
            test_cases: vec![TestCase {
                title: "Rejects invalid token".to_string(),
                target_file: "src/a.rs".to_string(),
                scenario_type: ScenarioType::Auth,
                steps: vec!["Call endpoint".to_string()],
                expected_result: "401".to_string(),
                code_snippet: None,
                evidence: None,
            }],
        };
        let payload_skip = LlmScanPayload {
            findings: vec![Finding {
                id: "CRUX-SKIP".to_string(),
                severity: Severity::P3,
                source: FindingSource::Static,
                category: FindingCategory::Bug,
                file: "src/b.rs".to_string(),
                line: None,
                title: "Chunk 2/4 [security] skipped after retry".to_string(),
                description: "timeout".to_string(),
                fix_suggestion: "narrow scope".to_string(),
                evidence: None,
            }],
            test_cases: Vec::new(),
        };
        let cps = vec![
            CheckpointRecord {
                job_id: "abcd1234".to_string(),
                chunk_index: 0,
                result_json: serde_json::to_string(&payload_ok).unwrap(),
                created_at: 5000,
            },
            CheckpointRecord {
                job_id: "abcd1234".to_string(),
                chunk_index: 1,
                result_json: serde_json::to_string(&payload_skip).unwrap(),
                created_at: 9000,
            },
        ];

        let report = assemble_partial_report(&sample_job(JobStatus::Cancelled), &cps, &[], None, None);
        assert_eq!(report.findings[0].id, "CRUX-PARTIAL");
        assert!(report.findings[0].title.contains("2/4 chunk(s) completed (cancelled)"));
        assert!(report.findings.iter().any(|f| f.id == "SEC-1"));
        assert!(report.findings.iter().any(|f| f.id == "CRUX-SKIP"));
        assert_eq!(report.test_cases.len(), 1);
        assert_eq!(report.duration_ms, 10000);
        assert_eq!(report.model, "unknown (partial)");
    }

    #[test]
    fn skips_malformed_checkpoint_json_gracefully() {
        let cps = vec![CheckpointRecord {
            job_id: "abcd1234".to_string(),
            chunk_index: 0,
            result_json: "{not valid json".to_string(),
            created_at: 5000,
        }];
        let report = assemble_partial_report(&sample_job(JobStatus::Cancelled), &cps, &[], Some("override-model"), None);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].id, "CRUX-PARTIAL");
        assert_eq!(report.model, "override-model");
    }
}
