mod finalize;
mod prompt;
#[cfg(test)]
mod tests;

pub use finalize::{compute_token_stats, dedupe_test_cases, finalize_findings, merge_and_dedupe_findings};
pub use prompt::{
    classify_file_role, is_migration_or_generated_path, is_test_or_mock_path, MicroTaskKind,
};

use std::collections::HashMap;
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
    parse_llm_scan_payload_for_task, Finding, FindingCategory, FindingSource, LlmScanPayload,
    ScanTaskExpectation, TestCase,
};
use prompt::{build_micro_task_prompt, format_static_summary};

const PROMPT_SAFETY_MARGIN_TOKENS: usize = 350;
const STATIC_SUMMARY_BUDGET_TOKENS: usize = 300;
const MIN_CODE_CHUNK_TOKENS: usize = 512;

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
    pub truncated_chunks: usize,
}

pub fn focus_to_tasks(focus: ScanFocus) -> Vec<MicroTaskKind> {
    match focus {
        ScanFocus::Security => vec![MicroTaskKind::Security],
        ScanFocus::Test => vec![MicroTaskKind::Test],
        ScanFocus::Perf => vec![MicroTaskKind::Perf],
        ScanFocus::All => vec![MicroTaskKind::Security, MicroTaskKind::Test],
    }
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
    let filtered: Vec<usize> = all_indices
        .iter()
        .copied()
        .filter(|&i| {
            let path = &graph.nodes[i].rel_path;
            if is_migration_or_generated_path(path) {
                return false;
            }
            if focus == ScanFocus::Security && is_test_or_mock_path(path) {
                return false;
            }
            true
        })
        .collect();
    let eligible_indices = if filtered.is_empty() { all_indices } else { filtered };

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
    let mut truncated_chunks = 0usize;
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

        let max_items = prompt::max_items_for_output_budget(task.kind, input.max_output_tokens);
        let req = LlmRequest {
            system_prompt: task.kind.system_prompt_with_cap(max_items),
            user_prompt,
            max_output_tokens: input.max_output_tokens,
            temperature: 0.1,
            json_schema: Some(task.kind.json_schema_with_cap(max_items)),
            think_override: None,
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
        let resp = match complete_with_retry(
            provider,
            &req,
            input.on_progress,
            &progress_label,
            queue,
            input.job_id,
            &chunk_label,
        )
        .await
        {
            Ok(r) => r,
            Err(err) => {
                if crate::cli::hints::classify_provider_error(&err) == "provider_timeout"
                    && task.node_indices.len() >= 2
                {
                    let rescue = run_split_timeout_rescue(
                        &input,
                        task,
                        &inv_block,
                        &static_block,
                        code_budget,
                        plan.len(),
                        provider,
                        queue,
                        &progress_label,
                    )
                    .await;
                    if let Some((rescued_payload, prompt_tok, completion_tok, model, trunc_count)) =
                        rescue
                    {
                        executed += 1;
                        resolved_model = model;
                        total_prompt_tokens += prompt_tok;
                        total_completion_tokens += completion_tok;
                        truncated_chunks += trunc_count;
                        if let (Some(qm), Some(job_id)) = (queue, input.job_id) {
                            let serialized = serde_json::to_string(&rescued_payload)?;
                            let step = format!(
                                "{} ({}/{})",
                                task.kind.label(),
                                task.chunk_index + 1,
                                plan.len()
                            );
                            qm.save_checkpoint(job_id, task.chunk_index, &serialized, &step)?;
                        }
                        ai_findings.extend(rescued_payload.findings);
                        ai_tests.extend(rescued_payload.test_cases);
                        continue;
                    }
                }
                if executed + resumed > 0 {
                    let err_kind = crate::cli::hints::classify_provider_error(&err);
                    let short_detail = redact_and_truncate_error(&err, 120);
                    if let Some(cb) = input.on_progress {
                        cb(&format!(
                            "{progress_label} skipped after retry ({err_kind}: {short_detail}) — preserving partial report..."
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
                            "Provider error ({err_kind}: {short_detail}) — partial results preserved from completed chunks."
                        ),
                        fix_suggestion: "Increase timeout_sec in ~/.crux/config.toml, set think = \"low\", use --focus security, or narrow target scope.".to_string(),
                        evidence: None,
                    };
                    if let (Some(qm), Some(job_id)) = (queue, input.job_id) {
                        let skip_payload = LlmScanPayload {
                            findings: vec![skip_finding.clone()],
                            test_cases: Vec::new(),
                        };
                        let serialized_skip = serde_json::to_string(&skip_payload)?;
                        let step = format!(
                            "skipped {} ({}/{})",
                            task.kind.label(),
                            task.chunk_index + 1,
                            plan.len()
                        );
                        qm.save_checkpoint(job_id, task.chunk_index, &serialized_skip, &step)?;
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

        if resp.truncated {
            truncated_chunks += 1;
            if let Some(cb) = input.on_progress {
                cb(&format!(
                    "Warning: chunk {}/{} [{}] hit max_output_tokens ({}) — output was truncated! Raise [budget].max_output_tokens in ~/.crux/config.toml (e.g. 8192) or narrow target scope.",
                    task.chunk_index + 1,
                    plan.len(),
                    task.kind.label(),
                    input.max_output_tokens
                ));
            }
        }

        let expectation = match task.kind {
            MicroTaskKind::Security => ScanTaskExpectation::Findings(FindingCategory::Security),
            MicroTaskKind::Perf => ScanTaskExpectation::Findings(FindingCategory::Perf),
            MicroTaskKind::Test => ScanTaskExpectation::TestCases,
        };
        let parsed = parse_llm_scan_payload_for_task(&resp.content, default_file, expectation);
        if resp.truncated
            && parsed.findings.is_empty()
            && parsed.test_cases.is_empty()
            && !resp.content.trim().is_empty()
        {
            if let Some(cb) = input.on_progress {
                cb(&format!(
                    "Warning: chunk {}/{} [{}] truncated before any complete JSON item could be salvaged — skipped bogus AI-RAW-01 fallback.",
                    task.chunk_index + 1,
                    plan.len(),
                    task.kind.label()
                ));
            }
        }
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
        truncated_chunks,
    })
}

fn redact_and_truncate_error(err: &anyhow::Error, max_chars: usize) -> String {
    let raw = format!("{err:#}");
    let redacted = crate::core::redactor::Redactor::new(&[])
        .map(|r| r.redact(&raw).text)
        .unwrap_or(raw);
    let collapsed = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_split_timeout_rescue(
    input: &OrchestratorInput<'_>,
    task: &MicroTaskPlan,
    inv_block: &str,
    static_block: &str,
    code_budget: usize,
    total_tasks: usize,
    provider: &dyn LlmProvider,
    queue: Option<&QueueManager>,
    progress_label: &str,
) -> Option<(LlmScanPayload, usize, usize, String, usize)> {
    let mid = task.node_indices.len() / 2;
    let halves = [&task.node_indices[..mid], &task.node_indices[mid..]];
    if let Some(cb) = input.on_progress {
        cb(&format!(
            "{progress_label} timed out — splitting {} files into 2 halves with think=false...",
            task.node_indices.len()
        ));
    }

    let expectation = match task.kind {
        MicroTaskKind::Security => ScanTaskExpectation::Findings(FindingCategory::Security),
        MicroTaskKind::Perf => ScanTaskExpectation::Findings(FindingCategory::Perf),
        MicroTaskKind::Test => ScanTaskExpectation::TestCases,
    };
    let mut combined = LlmScanPayload::default();
    let mut succeeded = 0usize;
    let mut prompt_tok = 0usize;
    let mut completion_tok = 0usize;
    let mut trunc_count = 0usize;
    let mut resolved_model = provider.model().to_string();

    for (hi, half) in halves.iter().enumerate() {
        let user_prompt = build_micro_task_prompt(
            input.brief,
            inv_block,
            input.stack_manifest_block,
            input.learned_rules_block,
            static_block,
            input.graph,
            half,
            code_budget,
        );
        let req = LlmRequest {
            system_prompt: task.kind.system_prompt_with_cap(5),
            user_prompt,
            max_output_tokens: input.max_output_tokens,
            temperature: 0.1,
            json_schema: Some(task.kind.json_schema_with_cap(5)),
            think_override: Some(crate::config::machine::ThinkSetting::Enabled(false)),
        };
        let step_label = format!(
            "running {} split {}/2 ({}/{})",
            task.kind.label(),
            hi + 1,
            task.chunk_index + 1,
            total_tasks
        );
        if let (Some(qm), Some(job_id)) = (queue, input.job_id) {
            let _ = qm.set_current_step(job_id, &step_label);
        }
        let default_file = half
            .first()
            .and_then(|&i| input.graph.nodes.get(i))
            .map(|n| n.rel_path.as_str())
            .unwrap_or("unknown");
        let half_label = format!("{progress_label} [split {}/2]", hi + 1);
        match call_with_heartbeat(provider, &req, input.on_progress, &half_label, queue, input.job_id, &step_label).await {
            Ok(resp) => {
                succeeded += 1;
                resolved_model = resp.model;
                prompt_tok += resp.prompt_tokens.unwrap_or(task.estimated_tokens / 2);
                completion_tok += resp.completion_tokens.unwrap_or(0);
                if resp.truncated {
                    trunc_count += 1;
                }
                let parsed = parse_llm_scan_payload_for_task(&resp.content, default_file, expectation);
                combined.findings.extend(parsed.findings);
                combined.test_cases.extend(parsed.test_cases);
            }
            Err(sub_err) => {
                let err_kind = crate::cli::hints::classify_provider_error(&sub_err);
                let short_detail = redact_and_truncate_error(&sub_err, 120);
                combined.findings.push(Finding {
                    id: "CRUX-SKIP".to_string(),
                    severity: crate::reporters::model::Severity::P3,
                    source: FindingSource::Static,
                    category: FindingCategory::Bug,
                    file: default_file.to_string(),
                    line: None,
                    title: format!(
                        "Chunk {}/{total_tasks} [{}] split {}/2 skipped",
                        task.chunk_index + 1,
                        task.kind.label(),
                        hi + 1
                    ),
                    description: format!(
                        "Provider error ({err_kind}: {short_detail}) — partial results preserved."
                    ),
                    fix_suggestion: "Increase timeout_sec in ~/.crux/config.toml or narrow target scope.".to_string(),
                    evidence: None,
                });
            }
        }
    }

    if succeeded > 0 {
        Some((combined, prompt_tok, completion_tok, resolved_model, trunc_count))
    } else {
        None
    }
}

async fn call_with_heartbeat(
    provider: &dyn LlmProvider,
    req: &LlmRequest,
    on_progress: Option<&(dyn Fn(&str) + Send + Sync)>,
    chunk_label: &str,
    queue: Option<&QueueManager>,
    job_id: Option<&str>,
    step_label: &str,
) -> Result<crate::providers::LlmResponse> {
    if on_progress.is_none() && (queue.is_none() || job_id.is_none()) {
        return provider.complete(req).await;
    }
    let started = std::time::Instant::now();
    let mut last_step_update = started;
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
    ticker.tick().await;
    let call = provider.complete(req);
    tokio::pin!(call);
    loop {
        tokio::select! {
            res = &mut call => break res,
            _ = ticker.tick() => {
                let elapsed = started.elapsed().as_secs();
                if let Some(cb) = on_progress {
                    cb(&format!("{chunk_label}... ({elapsed}s elapsed)"));
                }
                if last_step_update.elapsed() >= std::time::Duration::from_secs(30) {
                    if let (Some(qm), Some(jid)) = (queue, job_id) {
                        let _ = qm.set_current_step(jid, &format!("{step_label} ({elapsed}s)"));
                    }
                    last_step_update = std::time::Instant::now();
                }
            }
        }
    }
}

async fn complete_with_retry(
    provider: &dyn LlmProvider,
    req: &LlmRequest,
    on_progress: Option<&(dyn Fn(&str) + Send + Sync)>,
    chunk_label: &str,
    queue: Option<&QueueManager>,
    job_id: Option<&str>,
    step_label: &str,
) -> Result<crate::providers::LlmResponse> {
    let mut active_req = req.clone();
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 1..=2 {
        if let Some(cb) = on_progress {
            if attempt == 1 {
                cb(&format!("{chunk_label} via {}...", provider.model()));
            } else {
                cb(&format!("{chunk_label} retrying (attempt {attempt}/2)..."));
            }
        }
        let call_res = call_with_heartbeat(
            provider,
            &active_req,
            on_progress,
            chunk_label,
            queue,
            job_id,
            step_label,
        )
        .await;

        match call_res {
            Ok(resp) => return Ok(resp),
            Err(err) => {
                if attempt == 1 && active_req.think_override.is_none() {
                    let err_kind = crate::cli::hints::classify_provider_error(&err);
                    if err_kind == "max_output_tokens_exceeded"
                        && err.to_string().to_ascii_lowercase().contains("during thinking")
                    {
                        active_req.think_override =
                            Some(crate::config::machine::ThinkSetting::Enabled(false));
                        if let Some(cb) = on_progress {
                            cb(&format!(
                                "{chunk_label} thinking exhausted output budget — retrying with think=false..."
                            ));
                        }
                    } else if err_kind == "provider_timeout" {
                        active_req.think_override =
                            Some(crate::config::machine::ThinkSetting::Enabled(false));
                        if let Some(cb) = on_progress {
                            cb(&format!(
                                "{chunk_label} timed out — retrying with think=false..."
                            ));
                        }
                    }
                }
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

