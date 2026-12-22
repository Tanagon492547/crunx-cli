#[cfg(test)]
#[path = "orchestrator_tests.rs"]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use anyhow::Result;

use crate::cli::ScanFocus;
use crate::core::distiller::DistilledBrief;
use crate::core::estimate_tokens;
use crate::core::graph::{DependencyGraph, GraphNode};
use crate::core::invariants::{
    extract_invariants, format_invariants_block, DEFAULT_INVARIANT_BUDGET_TOKENS,
};
use crate::providers::{LlmProvider, LlmRequest};
use crate::queue::QueueManager;
use crate::reporters::model::{
    parse_llm_scan_payload, Finding, FindingCategory, FindingSource, LlmScanPayload, TestCase,
};

const PROMPT_SAFETY_MARGIN_TOKENS: usize = 350;
const STATIC_SUMMARY_BUDGET_TOKENS: usize = 300;
const MIN_CODE_CHUNK_TOKENS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicroTaskKind {
    Security,
    Test,
    Perf,
}

impl MicroTaskKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Test => "test",
            Self::Perf => "perf",
        }
    }

    fn system_prompt(self) -> &'static str {
        match self {
            Self::Security => "You are CRUX (Micro-Task: Security & Bug Audit). Default to {\"findings\": []} unless a concrete, exploitable flaw is directly visible in these lines. NEVER speculate about missing auth/validation that may live in enclosing layouts, middleware, callers, or backend outside this chunk. On FRONTEND_UI files, check ONLY XSS sinks (dangerouslySetInnerHTML/innerHTML), leaked secrets, unsafe redirects, or broken client logic — do NOT report missing server-side auth. Static scanners cover secrets/CVEs — report a hardcoded secret ONLY if a literal non-placeholder secret value is directly visible (never flag imports or UI role/label config maps). Full Hop 0 lines are prefixed with 'N| ' (1-based line numbers): cite exact line numbers from that prefix and NEVER include the 'N| ' prefix inside evidence.snippet. Every finding MUST quote an exact 1-line verbatim evidence.snippet from the code chunk. Return ONLY compact valid JSON matching the schema with AT MOST 5 highest-impact findings (1-2 concise sentences each).",
            Self::Test => "You are CRUX (Micro-Task: Edge & Negative Test Designer). Design AT MOST 5 high-value edge, negative, auth, or concurrency test cases for the target code (concise steps, short expected_result). Return ONLY compact valid JSON matching the schema.",
            Self::Perf => "You are CRUX (Micro-Task: Performance & Resource Audit). Default to {\"findings\": []} unless a concrete allocation, N+1 query, blocking I/O, or memory leak is directly visible in these lines. Full Hop 0 lines are prefixed with 'N| ' (1-based line numbers): cite exact line numbers from that prefix and NEVER include the 'N| ' prefix inside evidence.snippet. Every finding MUST quote an exact 1-line verbatim evidence.snippet. Return ONLY compact valid JSON matching the schema with AT MOST 5 highest-impact findings (1-2 concise sentences each).",
        }
    }

    pub fn json_schema(self) -> serde_json::Value {
        let evidence_schema = serde_json::json!({
            "type": ["object", "null"],
            "properties": {
                "file": { "type": "string" },
                "line_start": { "type": ["integer", "null"] },
                "line_end": { "type": ["integer", "null"] },
                "snippet": { "type": ["string", "null"] }
            },
            "required": ["file", "line_start", "line_end", "snippet"]
        });

        match self {
            Self::Security | Self::Perf => serde_json::json!({
                "type": "object",
                "properties": {
                    "findings": {
                        "type": "array",
                        "maxItems": 5,
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "severity": { "type": "string", "enum": ["P0", "P1", "P2", "P3"] },
                                "source": { "type": "string", "enum": ["ai"] },
                                "category": { "type": "string", "enum": ["security", "bug", "perf", "pdpa"] },
                                "file": { "type": "string" },
                                "line": { "type": ["integer", "null"] },
                                "title": { "type": "string" },
                                "description": { "type": "string" },
                                "fix_suggestion": { "type": "string" },
                                "evidence": evidence_schema
                            },
                            "required": ["id", "severity", "source", "category", "file", "line", "title", "description", "fix_suggestion", "evidence"]
                        }
                    }
                },
                "required": ["findings"]
            }),
            Self::Test => serde_json::json!({
                "type": "object",
                "properties": {
                    "test_cases": {
                        "type": "array",
                        "maxItems": 5,
                        "items": {
                            "type": "object",
                            "properties": {
                                "title": { "type": "string" },
                                "target_file": { "type": "string" },
                                "scenario_type": { "type": "string", "enum": ["edge", "negative", "auth", "concurrency"] },
                                "steps": { "type": "array", "items": { "type": "string" } },
                                "expected_result": { "type": "string" },
                                "code_snippet": { "type": ["string", "null"] },
                                "evidence": evidence_schema
                            },
                            "required": ["title", "target_file", "scenario_type", "steps", "expected_result", "code_snippet", "evidence"]
                        }
                    }
                },
                "required": ["test_cases"]
            }),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MicroTaskPlan {
    pub chunk_index: usize,
    pub kind: MicroTaskKind,
    pub node_indices: Vec<usize>,
    pub estimated_tokens: usize,
}

pub struct OrchestratorInput<'a> {
    /// `None` on server-side remote jobs (client runs `verify_receipts` against local disk).
    pub project_root: Option<&'a Path>,
    pub job_id: Option<&'a str>,
    pub brief: &'a DistilledBrief,
    pub graph: &'a DependencyGraph,
    pub static_findings: &'a [Finding],
    pub focus: ScanFocus,
    pub context_budget_tokens: usize,
    pub max_output_tokens: usize,
    pub stack_manifest_block: &'a str,
    pub learned_rules_block: &'a str,
    pub on_progress: Option<&'a (dyn Fn(&str) + Send + Sync)>,
}

#[derive(Debug, Clone)]
pub struct OrchestratorOutput {
    pub model: String,
    pub findings: Vec<Finding>,
    pub test_cases: Vec<TestCase>,
    pub total_prompt_tokens: usize,
    pub total_completion_tokens: usize,
    pub unverified_count: usize,
    pub micro_tasks_planned: usize,
    pub micro_tasks_executed: usize,
    pub resumed_from_checkpoints: usize,
    pub invariants_count: usize,
}

pub fn focus_to_tasks(focus: ScanFocus) -> Vec<MicroTaskKind> {
    match focus {
        ScanFocus::Security => vec![MicroTaskKind::Security],
        ScanFocus::Test => vec![MicroTaskKind::Test],
        ScanFocus::Perf => vec![MicroTaskKind::Perf],
        ScanFocus::All => vec![MicroTaskKind::Security, MicroTaskKind::Test],
    }
}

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

/// Plans budget-safe micro-task chunks so no single prompt exceeds `context_budget_tokens`.
pub fn classify_file_role(rel_path: &str) -> &'static str {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    if lower.ends_with(".tsx")
        || lower.ends_with(".jsx")
        || lower.ends_with(".vue")
        || lower.ends_with(".svelte")
        || lower.contains("/components/")
        || lower.contains("/pages/")
        || lower.contains("/views/")
        || lower.contains("/layouts/")
    {
        "FRONTEND_UI"
    } else if lower.contains("/api/")
        || lower.contains("/routes/")
        || lower.contains("/controllers/")
        || lower.contains("/handlers/")
        || lower.contains("/middleware/")
        || lower.contains(".controller.")
        || lower.contains(".guard.")
        || lower.contains(".middleware.")
        || lower.contains("/server/")
    {
        "BACKEND_ENDPOINT"
    } else {
        "SHARED_LIB"
    }
}

pub fn is_test_or_mock_path(rel_path: &str) -> bool {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.contains("/__tests__/")
        || lower.contains("/__mocks__/")
        || lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.rs")
}

pub fn plan_micro_tasks(
    brief: &DistilledBrief,
    invariants: &[String],
    static_findings: &[Finding],
    graph: &DependencyGraph,
    focus: ScanFocus,
    context_budget_tokens: usize,
) -> Vec<MicroTaskPlan> {
    if graph.nodes.is_empty() {
        return Vec::new();
    }

    let inv_block = format_invariants_block(invariants);
    let static_block = format_static_summary(static_findings, STATIC_SUMMARY_BUDGET_TOKENS);
    let fixed_overhead = estimate_tokens(&brief.content)
        + estimate_tokens(&inv_block)
        + estimate_tokens(&static_block)
        + PROMPT_SAFETY_MARGIN_TOKENS;

    let code_budget = context_budget_tokens
        .saturating_sub(fixed_overhead)
        .max(MIN_CODE_CHUNK_TOKENS);

    let all_indices: Vec<usize> = (0..graph.nodes.len()).collect();
    let eligible_indices: Vec<usize> = if focus == ScanFocus::Security {
        let non_test: Vec<usize> = all_indices
            .iter()
            .copied()
            .filter(|&i| !is_test_or_mock_path(&graph.nodes[i].rel_path))
            .collect();
        if non_test.is_empty() { all_indices } else { non_test }
    } else {
        all_indices
    };

    let node_groups = pack_node_indices_into_chunks(&graph.nodes, &eligible_indices, code_budget);
    let tasks = focus_to_tasks(focus);

    let mut plan = Vec::with_capacity(node_groups.len() * tasks.len());
    let mut chunk_index = 0usize;

    for group in &node_groups {
        let code_tokens: usize = group
            .iter()
            .map(|&idx| graph.nodes[idx].estimated_tokens.min(code_budget))
            .sum();
        for &kind in &tasks {
            let est = (fixed_overhead + code_tokens).min(context_budget_tokens);
            plan.push(MicroTaskPlan {
                chunk_index,
                kind,
                node_indices: group.clone(),
                estimated_tokens: est,
            });
            chunk_index += 1;
        }
    }

    plan
}

/// Executes hybrid static+AI micro-tasks with Invariant Memory, SQLite checkpoints,
/// deduplication, and deterministic `P0 -> P3` sorting.
pub async fn run_hybrid_scan(
    input: OrchestratorInput<'_>,
    provider: &dyn LlmProvider,
    queue: Option<&QueueManager>,
) -> Result<OrchestratorOutput> {
    let invariants = extract_invariants(&input.brief.content, DEFAULT_INVARIANT_BUDGET_TOKENS);
    let inv_block = format_invariants_block(&invariants);
    let static_block = format_static_summary(input.static_findings, STATIC_SUMMARY_BUDGET_TOKENS);

    let plan = plan_micro_tasks(
        input.brief,
        &invariants,
        input.static_findings,
        input.graph,
        input.focus,
        input.context_budget_tokens,
    );

    let mut checkpoint_map: HashMap<usize, LlmScanPayload> = HashMap::new();
    if let (Some(qm), Some(job_id)) = (queue, input.job_id) {
        if let Ok(existing) = qm.load_checkpoints(job_id) {
            for cp in existing {
                if let Ok(payload) = serde_json::from_str::<LlmScanPayload>(&cp.result_json) {
                    checkpoint_map.insert(cp.chunk_index, payload);
                }
            }
        }
    }

    let fixed_overhead = estimate_tokens(&input.brief.content)
        + estimate_tokens(&inv_block)
        + estimate_tokens(&static_block)
        + PROMPT_SAFETY_MARGIN_TOKENS;
    let code_budget = input
        .context_budget_tokens
        .saturating_sub(fixed_overhead)
        .max(MIN_CODE_CHUNK_TOKENS);

    let mut ai_findings = Vec::new();
    let mut ai_tests = Vec::new();
    let mut total_prompt_tokens = 0usize;
    let mut total_completion_tokens = 0usize;
    let mut executed = 0usize;
    let mut resumed = 0usize;
    let mut resolved_model = provider.model().to_string();

    for task in &plan {
        if let (Some(qm), Some(job_id)) = (queue, input.job_id) {
            if qm
                .get_job(job_id)
                .ok()
                .flatten()
                .is_some_and(|j| j.status == crate::queue::model::JobStatus::Cancelled)
            {
                anyhow::bail!("Job '{job_id}' was cancelled");
            }
        }
        if let Some(cached) = checkpoint_map.get(&task.chunk_index) {
            resumed += 1;
            ai_findings.extend(cached.findings.clone());
            ai_tests.extend(cached.test_cases.clone());
            continue;
        }

        let user_prompt = build_micro_task_prompt(
            input.brief,
            &inv_block,
            input.stack_manifest_block,
            input.learned_rules_block,
            &static_block,
            input.graph,
            &task.node_indices,
            code_budget,
        );

        let req = LlmRequest {
            system_prompt: task.kind.system_prompt().to_string(),
            user_prompt,
            max_output_tokens: input.max_output_tokens,
            temperature: 0.1,
            json_schema: Some(task.kind.json_schema()),
        };

        let chunk_label = format!(
            "running {} ({}/{})",
            task.kind.label(),
            task.chunk_index + 1,
            plan.len()
        );
        if let (Some(qm), Some(job_id)) = (queue, input.job_id) {
            let _ = qm.set_current_step(job_id, &chunk_label);
        }

        let default_file = task
            .node_indices
            .first()
            .and_then(|&i| input.graph.nodes.get(i))
            .map(|n| n.rel_path.as_str())
            .unwrap_or("unknown");

        let progress_label = format!(
            "Scanning chunk {}/{} [{}]",
            task.chunk_index + 1,
            plan.len(),
            task.kind.label()
        );
        let resp = match complete_with_retry(provider, &req, input.on_progress, &progress_label).await
        {
            Ok(r) => r,
            Err(err) => {
                if executed + resumed > 0 {
                    let err_kind = crate::cli::hints::classify_provider_error(&err);
                    if let Some(cb) = input.on_progress {
                        cb(&format!(
                            "{progress_label} skipped after retry ({err_kind}) — preserving partial report..."
                        ));
                    }
                    let skip_finding = Finding {
                        id: "CRUX-SKIP".to_string(),
                        severity: crate::reporters::model::Severity::P3,
                        source: FindingSource::Static,
                        category: FindingCategory::Bug,
                        file: default_file.to_string(),
                        line: None,
                        title: format!(
                            "Chunk {}/{} [{}] skipped after retry",
                            task.chunk_index + 1,
                            plan.len(),
                            task.kind.label()
                        ),
                        description: format!(
                            "Provider error ({err_kind}): partial results preserved from completed chunks."
                        ),
                        fix_suggestion: "Increase timeout_sec in ~/.crux/config.toml, use --focus security, or narrow target scope.".to_string(),
                        evidence: None,
                    };
                    if let (Some(qm), Some(job_id)) = (queue, input.job_id) {
                        let empty = serde_json::to_string(&LlmScanPayload::default())?;
                        let step = format!(
                            "skipped {} ({}/{})",
                            task.kind.label(),
                            task.chunk_index + 1,
                            plan.len()
                        );
                        qm.save_checkpoint(job_id, task.chunk_index, &empty, &step)?;
                    }
                    ai_findings.push(skip_finding);
                    continue;
                }
                return Err(err);
            }
        };
        executed += 1;
        resolved_model = resp.model;
        total_prompt_tokens += resp.prompt_tokens.unwrap_or(task.estimated_tokens);
        total_completion_tokens += resp.completion_tokens.unwrap_or(0);

        let parsed = parse_llm_scan_payload(&resp.content, default_file);
        if let (Some(qm), Some(job_id)) = (queue, input.job_id) {
            let serialized = serde_json::to_string(&parsed)?;
            let step = format!(
                "{} ({}/{})",
                task.kind.label(),
                task.chunk_index + 1,
                plan.len()
            );
            qm.save_checkpoint(job_id, task.chunk_index, &serialized, &step)?;
        }

        ai_findings.extend(parsed.findings);
        ai_tests.extend(parsed.test_cases);
    }

    let mut findings = merge_and_dedupe_findings(input.static_findings, &ai_findings);
    let mut suppressed_count = 0usize;
    if let Some(root) = input.project_root {
        let manifest = crate::core::stack::detect_stack_manifest(root);
        suppressed_count = crate::core::stack::post_filter_findings(&mut findings, &manifest);
    }
    let mut test_cases = dedupe_test_cases(&ai_tests);
    let (unverified_count, dropped_count) = if let Some(root) = input.project_root {
        if let Some(cb) = input.on_progress {
            cb("Verifying receipts on disk (0-token)...");
        }
        let v = crate::core::verifier::verify_receipts(root, &mut findings, &mut test_cases);
        (v.unverified_count, v.dropped_hallucinated_count)
    } else {
        (0, 0)
    };
    if let Some(cb) = input.on_progress {
        if suppressed_count > 0 || dropped_count > 0 {
            cb(&format!(
                "Precision Guard: suppressed {suppressed_count} stack-incompatible FP(s), dropped {dropped_count} hallucinated finding(s)."
            ));
        }
    }
    finalize_findings(&mut findings);

    Ok(OrchestratorOutput {
        model: resolved_model,
        findings,
        test_cases,
        total_prompt_tokens,
        total_completion_tokens,
        unverified_count,
        micro_tasks_planned: plan.len(),
        micro_tasks_executed: executed,
        resumed_from_checkpoints: resumed,
        invariants_count: invariants.len(),
    })
}

async fn complete_with_retry(
    provider: &dyn LlmProvider,
    req: &LlmRequest,
    on_progress: Option<&(dyn Fn(&str) + Send + Sync)>,
    chunk_label: &str,
) -> Result<crate::providers::LlmResponse> {
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 1..=2 {
        if let Some(cb) = on_progress {
            if attempt == 1 {
                cb(&format!("{chunk_label} via {}...", provider.model()));
            } else {
                cb(&format!("{chunk_label} retrying (attempt {attempt}/2)..."));
            }
        }
        let call_res = if let Some(cb) = on_progress {
            let started = std::time::Instant::now();
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
            ticker.tick().await;
            let call = provider.complete(req);
            tokio::pin!(call);
            loop {
                tokio::select! {
                    res = &mut call => break res,
                    _ = ticker.tick() => {
                        cb(&format!("{chunk_label}... ({}s elapsed)", started.elapsed().as_secs()));
                    }
                }
            }
        } else {
            provider.complete(req).await
        };

        match call_res {
            Ok(resp) => return Ok(resp),
            Err(err) => {
                last_err = Some(err);
                if attempt == 1 {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("Provider call failed without error details")))
}

fn pack_node_indices_into_chunks(
    nodes: &[GraphNode],
    indices: &[usize],
    code_budget: usize,
) -> Vec<Vec<usize>> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    let mut current_tokens = 0usize;

    for &idx in indices {
        let cost = nodes[idx].estimated_tokens.max(1);
        if !current.is_empty() && current_tokens + cost > code_budget {
            groups.push(current);
            current = Vec::new();
            current_tokens = 0;
        }
        current.push(idx);
        current_tokens += cost;
    }

    if !current.is_empty() {
        groups.push(current);
    }
    groups
}

fn build_micro_task_prompt(
    brief: &DistilledBrief,
    inv_block: &str,
    stack_block: &str,
    learned_block: &str,
    static_block: &str,
    graph: &DependencyGraph,
    node_indices: &[usize],
    code_budget_tokens: usize,
) -> String {
    let mut prompt = String::new();
    if !brief.content.trim().is_empty() {
        prompt.push_str("## Active Project Brief\n");
        prompt.push_str(&brief.content);
        prompt.push_str("\n\n");
    }
    if !inv_block.is_empty() {
        prompt.push_str(inv_block);
        prompt.push('\n');
    }
    if !stack_block.is_empty() {
        prompt.push_str(stack_block);
        prompt.push('\n');
    }
    if !learned_block.is_empty() {
        prompt.push_str(learned_block);
        prompt.push('\n');
    }
    if !static_block.is_empty() {
        prompt.push_str(static_block);
        prompt.push('\n');
    }
    let overflow_block = crate::core::graph::format_enclosing_overflow_block(&graph.enclosing_overflow);
    if !overflow_block.is_empty() {
        prompt.push_str(&overflow_block);
        prompt.push('\n');
    }

    prompt.push_str("## Code Chunk\n");
    let max_chars = code_budget_tokens.saturating_mul(4);
    let mut used_chars = 0usize;

    for &idx in node_indices {
        let node = &graph.nodes[idx];
        let kind = if node.is_skeleton { "skeleton" } else { "full" };
        let role = classify_file_role(&node.rel_path);
        let remaining = max_chars.saturating_sub(used_chars);
        if remaining < 64 {
            break;
        }
        let body: String = if node.is_skeleton {
            node.content.chars().take(remaining).collect()
        } else {
            format_numbered_code(&node.content, remaining)
        };
        used_chars += body.chars().count();
        prompt.push_str(&format!(
            "\n### File: {} (Hop {}, {}, ROLE: {})\n```\n{}\n```\n",
            node.rel_path, node.hop, kind, role, body
        ));
    }

    prompt
}

fn format_numbered_code(content: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut used = 0usize;
    for (idx, line) in content.lines().enumerate() {
        let formatted = format!("{}| {line}\n", idx + 1);
        let len = formatted.chars().count();
        if used + len > max_chars {
            break;
        }
        out.push_str(&formatted);
        used += len;
    }
    out
}

fn format_static_summary(findings: &[Finding], max_tokens: usize) -> String {
    if findings.is_empty() {
        return String::new();
    }
    let mut out = String::from("## Static Scanner Leads (0-Token Verified)\n");
    let mut used = estimate_tokens(&out);

    for f in findings {
        let loc = match f.line {
            Some(line) => format!("{}:{}", f.file, line),
            None => f.file.clone(),
        };
        let line = format!("- [{:?}] {} ({loc}): {}\n", f.severity, f.title, f.description);
        let cost = estimate_tokens(&line);
        if used + cost > max_tokens {
            out.push_str("- ...[additional static findings omitted to fit budget]\n");
            break;
        }
        used += cost;
        out.push_str(&line);
    }
    out
}

pub fn merge_and_dedupe_findings(static_findings: &[Finding], ai_findings: &[Finding]) -> Vec<Finding> {
    let mut deduped: BTreeMap<(String, usize, u8), Finding> = BTreeMap::new();

    for finding in static_findings.iter().chain(ai_findings.iter()) {
        let key = (
            finding.file.to_ascii_lowercase(),
            finding.line.unwrap_or(0) / 3,
            category_code(finding.category),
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
