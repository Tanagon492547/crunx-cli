use crate::core::graph::GraphNode;
use crate::core::orchestrator::{dedupe_test_cases, finalize_findings, merge_and_dedupe_findings, MicroTaskPlan};
use crate::reporters::model::{Finding, ScanReport, TokenStats};

#[derive(Debug, Clone)]
pub struct NodeBatch {
    pub nodes: Vec<GraphNode>,
    pub estimated_chunks: usize,
}

/// Splits a large graph's micro-task groups into fair batches respecting BOTH
/// `max_chunks_per_batch` (FIFO fairness) and `max_payload_bytes` (75% of server body limit).
pub fn split_nodes_into_batches(
    nodes: &[GraphNode],
    plan: &[MicroTaskPlan],
    tasks_per_group: usize,
    max_chunks_per_batch: usize,
    max_payload_bytes: usize,
) -> Vec<NodeBatch> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let chunk_cap = max_chunks_per_batch.max(1);
    let byte_cap = max_payload_bytes.max(64 * 1024);
    let tpg = tasks_per_group.max(1);

    // Deduplicate ordered node groups from `plan` (every group repeats `tpg` times).
    let mut groups: Vec<&[usize]> = Vec::new();
    for (idx, item) in plan.iter().enumerate() {
        if idx % tpg == 0 {
            groups.push(&item.node_indices);
        }
    }
    if groups.is_empty() {
        return vec![NodeBatch {
            nodes: nodes.to_vec(),
            estimated_chunks: plan.len().max(1),
        }];
    }

    let mut batches = Vec::new();
    let mut cur_nodes: Vec<GraphNode> = Vec::new();
    let mut cur_chunks = 0usize;
    let mut cur_bytes = 0usize;

    for group in groups {
        let group_bytes: usize = group
            .iter()
            .filter_map(|&i| nodes.get(i))
            .map(|n| n.content.len() + n.rel_path.len() + 128)
            .sum();

        let would_exceed_chunks = !cur_nodes.is_empty() && cur_chunks + tpg > chunk_cap;
        let would_exceed_bytes = !cur_nodes.is_empty() && cur_bytes + group_bytes > byte_cap;
        if would_exceed_chunks || would_exceed_bytes {
            batches.push(NodeBatch {
                nodes: cur_nodes,
                estimated_chunks: cur_chunks,
            });
            cur_nodes = Vec::new();
            cur_chunks = 0;
            cur_bytes = 0;
        }

        for &i in group {
            if let Some(n) = nodes.get(i) {
                cur_nodes.push(n.clone());
            }
        }
        cur_chunks += tpg;
        cur_bytes += group_bytes;
    }

    if !cur_nodes.is_empty() {
        batches.push(NodeBatch {
            nodes: cur_nodes,
            estimated_chunks: cur_chunks,
        });
    }

    batches
}

/// Merges multiple batch `ScanReport`s into a single deduplicated report with summed token metrics.
pub fn merge_batch_reports(
    reports: Vec<ScanReport>,
    target_scope: &str,
    static_findings: &[Finding],
) -> ScanReport {
    let first = reports.first().expect("merge_batch_reports requires >= 1 report");
    let mut merged = ScanReport {
        job_id: first.job_id.clone(),
        project_id: first.project_id.clone(),
        actor: first.actor.clone(),
        project_name: first.project_name.clone(),
        target_scope: target_scope.to_string(),
        model: first.model.clone(),
        created_at: reports.last().map(|r| r.created_at.clone()).unwrap_or_else(|| first.created_at.clone()),
        duration_ms: 0,
        token_stats: TokenStats {
            provider_mode: first.token_stats.provider_mode.clone(),
            ..TokenStats::default()
        },
        findings: Vec::new(),
        test_cases: Vec::new(),
    };

    let mut all_ai_findings = Vec::new();
    let mut all_tests = Vec::new();
    for r in reports {
        merged.duration_ms = merged.duration_ms.saturating_add(r.duration_ms);
        merged.token_stats.raw_context_tokens += r.token_stats.raw_context_tokens;
        merged.token_stats.prompt_tokens += r.token_stats.prompt_tokens;
        merged.token_stats.completion_tokens += r.token_stats.completion_tokens;
        merged.token_stats.distill_saved_tokens += r.token_stats.distill_saved_tokens;
        merged.token_stats.estimated_cloud_tokens_saved += r.token_stats.estimated_cloud_tokens_saved;
        all_ai_findings.extend(r.findings);
        all_tests.extend(r.test_cases);
    }

    let mut findings = merge_and_dedupe_findings(static_findings, &all_ai_findings);
    finalize_findings(&mut findings);
    merged.findings = findings;
    merged.test_cases = dedupe_test_cases(&all_tests);
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use crate::core::orchestrator::MicroTaskKind;
    use crate::reporters::model::{FindingCategory, FindingSource, Severity};

    #[test]
    fn splits_and_merges_fair_batches_within_limits() {
        let nodes: Vec<GraphNode> = (0..4)
            .map(|i| GraphNode {
                rel_path: format!("src/f{i}.rs"),
                abs_path: PathBuf::from(format!("src/f{i}.rs")),
                hop: 0,
                estimated_tokens: 100,
                content: "a".repeat(200),
                is_skeleton: false,
            })
            .collect();
        let plan: Vec<MicroTaskPlan> = (0..4)
            .flat_map(|i| {
                vec![
                    MicroTaskPlan { chunk_index: i * 2, kind: MicroTaskKind::Security, node_indices: vec![i], estimated_tokens: 100 },
                    MicroTaskPlan { chunk_index: i * 2 + 1, kind: MicroTaskKind::Test, node_indices: vec![i], estimated_tokens: 100 },
                ]
            })
            .collect();

        // Cap at 4 chunks per batch -> 4 groups x 2 tasks = 8 chunks => 2 batches of 4 chunks.
        let batches = split_nodes_into_batches(&nodes, &plan, 2, 4, 1024 * 1024);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].estimated_chunks, 4);
        assert_eq!(batches[1].estimated_chunks, 4);

        let r1 = ScanReport {
            job_id: "j1".into(),
            project_id: "p".into(),
            actor: "a".into(),
            project_name: "p".into(),
            target_scope: "src".into(),
            model: "m".into(),
            created_at: "t1".into(),
            duration_ms: 1000,
            token_stats: TokenStats {
                raw_context_tokens: 1000,
                prompt_tokens: 500,
                completion_tokens: 100,
                distill_saved_tokens: 500,
                provider_mode: "local".into(),
                estimated_cloud_tokens_saved: 1100,
            },
            findings: vec![Finding {
                id: "SEC-01".into(),
                severity: Severity::P2,
                source: FindingSource::Ai,
                category: FindingCategory::Security,
                file: "src/f0.rs".into(),
                line: Some(1),
                title: "Issue A".into(),
                description: "d".into(),
                fix_suggestion: "f".into(),
                evidence: None,
            }],
            test_cases: Vec::new(),
        };
        let mut r2 = r1.clone();
        r2.job_id = "j2".into();
        r2.findings[0].file = "src/f2.rs".into();

        let merged = merge_batch_reports(vec![r1, r2], "src", &[]);
        assert_eq!(merged.duration_ms, 2000);
        assert_eq!(merged.token_stats.raw_context_tokens, 2000);
        assert_eq!(merged.findings.len(), 2);
        assert_eq!(merged.findings[0].id, "SEC-001");
        assert_eq!(merged.findings[1].id, "SEC-002");
    }
}
