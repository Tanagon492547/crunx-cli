use crate::core::distiller::DistilledBrief;
use crate::core::estimate_tokens;
use crate::core::graph::DependencyGraph;
use crate::reporters::model::Finding;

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

    pub(super) fn system_prompt(self) -> &'static str {
        match self {
            Self::Security => "You are CRUX (Micro-Task: Security & Bug Audit). Default to {\"findings\": []} unless a concrete, exploitable flaw is directly visible in these lines. NEVER speculate about missing auth/validation that may live in enclosing layouts, middleware, callers, or backend outside this chunk. On FRONTEND_UI files, check ONLY XSS sinks (dangerouslySetInnerHTML/innerHTML), leaked secrets, unsafe redirects, or broken client logic — do NOT report missing server-side auth. On .sql schema files, do NOT assume columns store plaintext secrets unless application write code in this chunk writes them unencrypted. Static scanners cover secrets/CVEs — report a hardcoded secret ONLY if a literal non-placeholder secret value is directly visible (never flag imports or UI role/label config maps). Full Hop 0 lines are prefixed with 'N| ' (1-based line numbers): cite exact line numbers from that prefix and NEVER include the 'N| ' prefix inside evidence.snippet. Every finding MUST quote an exact 1-line verbatim evidence.snippet from the code chunk. Return ONLY compact valid JSON with AT MOST 5 highest-impact findings (1-2 concise sentences each). Schema: {\"findings\":[{\"id\":\"SEC-1\",\"severity\":\"P0|P1|P2|P3\",\"source\":\"ai\",\"category\":\"security|bug|perf|pdpa\",\"file\":\"path\",\"line\":1,\"title\":\"...\",\"description\":\"...\",\"fix_suggestion\":\"...\",\"evidence\":{\"file\":\"path\",\"line_start\":1,\"line_end\":1,\"snippet\":\"exact 1 line\"}}]} Respond ONLY with raw JSON starting with {\"findings\": — never greet, summarize, or ask what to do.",
            Self::Test => "You are CRUX (Micro-Task: Edge & Negative Test Designer). Design AT MOST 5 high-value edge, negative, auth, or concurrency test cases for the target code (concise steps, short expected_result). Return ONLY compact valid JSON. Schema: {\"test_cases\":[{\"title\":\"...\",\"target_file\":\"path\",\"scenario_type\":\"edge|negative|auth|concurrency\",\"steps\":[\"...\"],\"expected_result\":\"...\",\"code_snippet\":null,\"evidence\":{\"file\":\"path\",\"line_start\":1,\"line_end\":1,\"snippet\":\"exact 1 line\"}}]}",
            Self::Perf => "You are CRUX (Micro-Task: Performance & Resource Audit). Default to {\"findings\": []} unless a concrete allocation, N+1 query, blocking I/O, or memory leak is directly visible in these lines. Full Hop 0 lines are prefixed with 'N| ' (1-based line numbers): cite exact line numbers from that prefix and NEVER include the 'N| ' prefix inside evidence.snippet. Every finding MUST quote an exact 1-line verbatim evidence.snippet. Return ONLY compact valid JSON with AT MOST 5 highest-impact findings (1-2 concise sentences each). Schema: {\"findings\":[{\"id\":\"PERF-1\",\"severity\":\"P0|P1|P2|P3\",\"source\":\"ai\",\"category\":\"perf\",\"file\":\"path\",\"line\":1,\"title\":\"...\",\"description\":\"...\",\"fix_suggestion\":\"...\",\"evidence\":{\"file\":\"path\",\"line_start\":1,\"line_end\":1,\"snippet\":\"exact 1 line\"}}]} Respond ONLY with raw JSON starting with {\"findings\": — never greet, summarize, or ask what to do.",
        }
    }

    pub(super) fn system_prompt_with_cap(self, max_items: usize) -> String {
        self.system_prompt()
            .replace("AT MOST 5", &format!("AT MOST {max_items}"))
    }

    pub fn json_schema(self) -> serde_json::Value {
        self.json_schema_with_cap(5)
    }

    pub fn json_schema_with_cap(self, max_items: usize) -> serde_json::Value {
        let evidence_schema = serde_json::json!({
            "type": ["object", "null"],
            "additionalProperties": false,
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
                "additionalProperties": false,
                "properties": {
                    "findings": {
                        "type": "array",
                        "maxItems": max_items,
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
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
                "additionalProperties": false,
                "properties": {
                    "test_cases": {
                        "type": "array",
                        "maxItems": max_items,
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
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

pub fn max_items_for_output_budget(kind: MicroTaskKind, max_output_tokens: usize) -> usize {
    match kind {
        MicroTaskKind::Security | MicroTaskKind::Perf if max_output_tokens >= 4096 => 10,
        _ => 5,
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

pub fn is_migration_or_generated_path(rel_path: &str) -> bool {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    let is_migration_sql =
        (lower.contains("/migrations/") || lower.starts_with("migrations/")) && lower.ends_with(".sql");
    is_migration_sql
        || lower.ends_with(".d.ts")
        || lower.contains(".generated.")
        || lower.ends_with(".pb.go")
}


pub(super) fn build_micro_task_prompt(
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

pub(super) fn format_static_summary(findings: &[Finding], max_tokens: usize) -> String {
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

