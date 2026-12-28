use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use tempfile::tempdir;

use crate::cli::ScanFocus;
use crate::config::machine::QueueConfig;
use crate::core::distiller::DistilledBrief;
use crate::core::graph::{DependencyGraph, GraphNode};
use crate::core::orchestrator::{
    merge_and_dedupe_findings, plan_micro_tasks, run_hybrid_scan, OrchestratorInput,
};
use crate::providers::{BoxFuture, LlmProvider, LlmRequest, LlmResponse};
use crate::queue::model::NewJobRequest;
use crate::queue::QueueManager;
use crate::reporters::model::{
    Finding, FindingCategory, FindingSource, LlmScanPayload, ScenarioType, Severity, TestCase,
};

struct CountingMockProvider {
    calls: AtomicUsize,
    replies: Vec<String>,
}

impl CountingMockProvider {
    fn new(replies: Vec<String>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            replies,
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl LlmProvider for CountingMockProvider {
    fn name(&self) -> &str {
        "mock"
    }

    fn model(&self) -> &str {
        "mock-local:7b"
    }

    fn complete<'a>(&'a self, _req: &'a LlmRequest) -> BoxFuture<'a, Result<LlmResponse>> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let content = self
            .replies
            .get(idx)
            .or_else(|| self.replies.last())
            .cloned()
            .unwrap_or_else(|| r#"{"findings":[],"test_cases":[]}"#.to_string());

        Box::pin(async move {
            Ok(LlmResponse {
                content,
                prompt_tokens: Some(400),
                completion_tokens: Some(80),
                model: "mock-local:7b".to_string(),
                truncated: false,
            })
        })
    }
}

fn sample_brief() -> DistilledBrief {
    DistilledBrief {
        content: "## Non-Negotiable Rules\n- NEVER store raw API keys in config.\n".to_string(),
        raw_tokens: 40,
        estimated_tokens: 25,
        redactions_count: 0,
        sources_used: vec!["CLAUDE.md".to_string()],
        truncated: false,
    }
}

fn sample_graph(node_tokens: &[usize]) -> DependencyGraph {
    let nodes = node_tokens
        .iter()
        .enumerate()
        .map(|(i, &tok)| GraphNode {
            rel_path: format!("src/mod_{i}.rs"),
            abs_path: PathBuf::from(format!("src/mod_{i}.rs")),
            hop: if i == 0 { 0 } else { 1 },
            estimated_tokens: tok,
            content: "x".repeat(tok * 4),
            is_skeleton: i > 0,
        })
        .collect();

    let total: usize = node_tokens.iter().sum();
    DependencyGraph {
        nodes,
        raw_code_tokens: total,
        total_code_tokens: total,
        redactions_count: 0,
        skipped_files: 0,
        diff_source: None,
        enclosing_overflow: Vec::new(),
    }
}

#[test]
fn plans_multiple_chunks_when_files_exceed_context_budget() {
    let brief = sample_brief();
    let graph = sample_graph(&[900, 900, 900]);
    let plan = plan_micro_tasks(&brief, &[], &[], &graph, ScanFocus::All, 2000);

    // 3 files of 900 tokens under ~1600 code budget => 3 code groups x 2 tasks (Security + Test) = 6
    assert!(plan.len() >= 4);
    assert!(plan.iter().all(|t| t.estimated_tokens <= 2000));
}

#[test]
fn deduplicates_static_and_ai_findings_and_sorts_p0_to_p3() {
    let static_f = vec![
        Finding {
            id: "GITLEAKS-001".to_string(),
            severity: Severity::P0,
            source: FindingSource::Static,
            category: FindingCategory::Security,
            file: "src/auth.rs".to_string(),
            line: Some(10),
            title: "Hardcoded Secret".to_string(),
            description: "Redacted ***".to_string(),
            fix_suggestion: "Rotate".to_string(),
            evidence: None,
        },
        Finding {
            id: "SEMGREP-001".to_string(),
            severity: Severity::P1,
            source: FindingSource::Static,
            category: FindingCategory::Security,
            file: "src/db.rs".to_string(),
            line: Some(25),
            title: "SQLi".to_string(),
            description: "Raw SQL".to_string(),
            fix_suggestion: "Bind params".to_string(),
            evidence: None,
        },
    ];
    let ai_f = vec![
        Finding {
            id: "AI-DUP".to_string(),
            severity: Severity::P2,
            source: FindingSource::Ai,
            category: FindingCategory::Security,
            file: "src/db.rs".to_string(),
            line: Some(26), // within same 3-line bucket as static P1 -> deduplicated keeping P1!
            title: "Possible SQL issue".to_string(),
            description: "Check query".to_string(),
            fix_suggestion: "Escape".to_string(),
            evidence: None,
        },
        Finding {
            id: "AI-PERF".to_string(),
            severity: Severity::P3,
            source: FindingSource::Ai,
            category: FindingCategory::Perf,
            file: "src/loop.rs".to_string(),
            line: Some(50),
            title: "Minor clone".to_string(),
            description: "Extra clone".to_string(),
            fix_suggestion: "Borrow".to_string(),
            evidence: None,
        },
    ];

    let merged = merge_and_dedupe_findings(&static_f, &ai_f);
    assert_eq!(merged.len(), 3);
    assert_eq!(merged[0].severity, Severity::P0);
    assert_eq!(merged[1].severity, Severity::P1);
    assert_eq!(merged[1].source, FindingSource::Static);
    assert_eq!(merged[2].severity, Severity::P3);
}

#[tokio::test]
async fn resumes_from_sqlite_checkpoint_and_combines_static_plus_ai() {
    let dir = tempdir().unwrap();
    let qm = QueueManager::open(&dir.path().join("queue.db"), QueueConfig::default()).unwrap();
    let enq = qm
        .enqueue(&NewJobRequest {
            project_id: "demo-12345678".to_string(),
            actor: "athen".to_string(),
            project_name: "demo".to_string(),
            target: "src/mod_0.rs".to_string(),
            total_chunks: 2,
        })
        .unwrap();
    let job_id = enq.ticket().job_id.clone();

    // Ensure target file exists on disk so the Receipt Verifier confirms AI-CACHED.
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/mod_0.rs"),
        "pub fn demo() {\n    let a = 1;\n    let b = 2;\n    let c = a + b;\n    let _ = c;\n}\n",
    )
    .unwrap();

    // Pre-seed checkpoint for chunk 0 (Security pass) so orchestrator skips LLM call #0.
    let cached_payload = LlmScanPayload {
        findings: vec![Finding {
            id: "AI-CACHED".to_string(),
            severity: Severity::P1,
            source: FindingSource::Ai,
            category: FindingCategory::Bug,
            file: "src/mod_0.rs".to_string(),
            line: Some(4),
            title: "Cached bug finding".to_string(),
            description: "Restored from checkpoint".to_string(),
            fix_suggestion: "Fix bounds".to_string(),
            evidence: Some(crate::reporters::model::Evidence {
                file: "src/mod_0.rs".to_string(),
                line_start: Some(4),
                line_end: Some(4),
                snippet: Some("let c = a + b;".to_string()),
                rule_id: None,
                verified: false,
            }),
        }],
        test_cases: Vec::new(),
    };
    qm.save_checkpoint(
        &job_id,
        0,
        &serde_json::to_string(&cached_payload).unwrap(),
        "security (1/2)",
    )
    .unwrap();

    // Provider only gets called once (for chunk 1: Test pass).
    let test_reply = serde_json::to_string(&LlmScanPayload {
        findings: Vec::new(),
        test_cases: vec![TestCase {
            title: "Rejects empty input".to_string(),
            target_file: "src/mod_0.rs".to_string(),
            scenario_type: ScenarioType::Edge,
            steps: vec!["Pass empty string".to_string()],
            expected_result: "Returns Err".to_string(),
            code_snippet: None,
            evidence: None,
        }],
    })
    .unwrap();

    let provider = CountingMockProvider::new(vec![test_reply]);
    let brief = sample_brief();
    let graph = sample_graph(&[100]);
    let static_lead = vec![Finding {
        id: "GITLEAKS-001".to_string(),
        severity: Severity::P0,
        source: FindingSource::Static,
        category: FindingCategory::Security,
        file: "src/mod_0.rs".to_string(),
        line: Some(12),
        title: "Hardcoded Secret".to_string(),
        description: "Redacted ***".to_string(),
        fix_suggestion: "Rotate".to_string(),
        evidence: None,
    }];

    let out = run_hybrid_scan(
        OrchestratorInput {
            project_root: Some(dir.path()),
            job_id: Some(&job_id),
            brief: &brief,
            graph: &graph,
            static_findings: &static_lead,
            focus: ScanFocus::All,
            context_budget_tokens: 4096,
            max_output_tokens: 512,
            stack_manifest_block: "",
            learned_rules_block: "",
            on_progress: None,
        },
        &provider,
        Some(&qm),
    )
    .await
    .unwrap();

    assert_eq!(out.micro_tasks_planned, 2);
    assert_eq!(out.resumed_from_checkpoints, 1);
    assert_eq!(out.micro_tasks_executed, 1);
    assert_eq!(provider.call_count(), 1);
    assert_eq!(out.findings.len(), 2);
    assert_eq!(out.findings[0].severity, Severity::P0);
    assert_eq!(out.findings[1].severity, Severity::P1);
    assert_eq!(out.test_cases.len(), 1);
    assert_eq!(qm.load_checkpoints(&job_id).unwrap().len(), 2);
}

struct FlakyChunkProvider {
    calls: AtomicUsize,
}

impl LlmProvider for FlakyChunkProvider {
    fn name(&self) -> &str {
        "flaky"
    }

    fn model(&self) -> &str {
        "mock-flaky:7b"
    }

    fn complete<'a>(&'a self, _req: &'a LlmRequest) -> BoxFuture<'a, Result<LlmResponse>> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            // Chunk 0 succeeds on call #0; chunk 1 fails both retry attempts (#1 and #2).
            if idx == 0 {
                Ok(LlmResponse {
                    content: r#"{"findings":[{"id":"SEC-OK","severity":"P2","source":"ai","category":"security","file":"src/mod_0.rs","line":1,"title":"Real finding","description":"d","fix_suggestion":"f","evidence":null}],"test_cases":[]}"#.to_string(),
                    prompt_tokens: Some(100),
                    completion_tokens: Some(25),
                    model: "mock-flaky:7b".to_string(),
                    truncated: false,
                })
            } else {
                Err(anyhow::anyhow!("request timed out after 600s"))
            }
        })
    }
}

#[tokio::test]
async fn retries_failed_chunk_and_returns_partial_report_when_later_chunk_fails() {
    let dir = tempdir().unwrap();
    let qm = QueueManager::open(&dir.path().join("queue.db"), QueueConfig::default()).unwrap();
    let enq = qm
        .enqueue(&NewJobRequest {
            project_id: "demo-12345678".to_string(),
            actor: "athen".to_string(),
            project_name: "demo".to_string(),
            target: "src/mod_0.rs".to_string(),
            total_chunks: 2,
        })
        .unwrap();
    let job_id = enq.ticket().job_id.clone();

    let provider = FlakyChunkProvider {
        calls: AtomicUsize::new(0),
    };
    let brief = sample_brief();
    let graph = sample_graph(&[100]);
    let out = run_hybrid_scan(
        OrchestratorInput {
            project_root: None,
            job_id: Some(&job_id),
            brief: &brief,
            graph: &graph,
            static_findings: &[],
            focus: ScanFocus::All,
            context_budget_tokens: 4096,
            max_output_tokens: 512,
            stack_manifest_block: "",
            learned_rules_block: "",
            on_progress: None,
        },
        &provider,
        Some(&qm),
    )
    .await
    .expect("should return partial report when chunk 2 fails after chunk 1 succeeded");

    assert_eq!(provider.calls.load(Ordering::SeqCst), 3); // 1 success + 2 attempts
    assert!(out.findings.iter().any(|f| f.id == "SEC-001" && f.title == "Real finding"));
    assert!(out.findings.iter().any(|f| f.id == "CRUX-SKIP" && f.description.contains("provider_timeout")));
    assert_eq!(qm.load_checkpoints(&job_id).unwrap().len(), 2);
}

#[test]
fn assigns_unique_finding_ids_and_groups_multi_file_patterns() {
    let make = |file: &str, title: &str, verified: bool| Finding {
        id: "SEC-01".into(),
        severity: Severity::P2,
        source: FindingSource::Ai,
        category: FindingCategory::Security,
        file: file.into(),
        line: Some(1),
        title: title.into(),
        description: "desc".into(),
        fix_suggestion: "fix".into(),
        evidence: Some(crate::reporters::model::Evidence {
            file: file.into(),
            line_start: Some(1),
            line_end: Some(1),
            snippet: Some("handler()".into()),
            rule_id: None,
            verified,
        }),
    };

    let mut findings = vec![
        make("src/a.ts", "Missing rate limit", true),
        make("src/b.ts", "Missing rate limit", true),
        make("src/c.ts", "Missing rate limit", true),
        make("src/d.ts", "Weak entropy", true),
        // Secret findings across 3 files must NEVER be collapsed into 1 entry.
        make("src/s1.ts", "Hardcoded Secret", true),
        make("src/s2.ts", "Hardcoded Secret", true),
        make("src/s3.ts", "Hardcoded Secret", true),
        // Unverified findings across 3 files must NEVER be collapsed either.
        make("src/u1.ts", "Unverified issue", false),
        make("src/u2.ts", "Unverified issue", false),
        make("src/u3.ts", "Unverified issue", false),
    ];

    crate::core::orchestrator::finalize_findings(&mut findings);
    assert_eq!(findings.len(), 8);
    assert_eq!(findings[0].id, "SEC-001");
    assert_eq!(findings[7].id, "SEC-008");
    assert_eq!(
        findings.iter().filter(|f| f.file.contains("(+2 files)")).count(),
        1
    );
}

#[test]
fn task_specific_json_schemas_split_findings_and_test_cases_with_max_items() {
    let sec = crate::core::orchestrator::MicroTaskKind::Security.json_schema();
    assert_eq!(sec["required"], serde_json::json!(["findings"]));
    assert_eq!(sec["properties"]["findings"]["maxItems"], 5);
    assert!(sec["properties"].get("test_cases").is_none());

    let tst = crate::core::orchestrator::MicroTaskKind::Test.json_schema();
    assert_eq!(tst["required"], serde_json::json!(["test_cases"]));
    assert_eq!(tst["properties"]["test_cases"]["maxItems"], 5);
    assert!(tst["properties"].get("findings").is_none());
}

#[test]
fn classifies_file_roles_and_skips_test_files_for_security_focus() {
    use crate::core::orchestrator::{classify_file_role, is_test_or_mock_path};

    assert_eq!(
        classify_file_role("apps/web/src/components/room-crossword-editor.tsx"),
        "FRONTEND_UI"
    );
    assert_eq!(classify_file_role("src/app/api/rooms/route.ts"), "BACKEND_ENDPOINT");
    assert_eq!(classify_file_role("src/lib/math.ts"), "SHARED_LIB");

    assert!(is_test_or_mock_path("src/auth.test.ts"));
    assert!(is_test_or_mock_path("src/__mocks__/db.ts"));
    assert!(!is_test_or_mock_path("src/auth.ts"));

    let brief = sample_brief();
    let graph = DependencyGraph {
        nodes: vec![
            GraphNode {
                rel_path: "src/auth.ts".to_string(),
                abs_path: PathBuf::from("src/auth.ts"),
                hop: 0,
                estimated_tokens: 100,
                content: "export function login() {}".to_string(),
                is_skeleton: false,
            },
            GraphNode {
                rel_path: "src/auth.test.ts".to_string(),
                abs_path: PathBuf::from("src/auth.test.ts"),
                hop: 0,
                estimated_tokens: 100,
                content: "test('login', () => {})".to_string(),
                is_skeleton: false,
            },
        ],
        raw_code_tokens: 200,
        total_code_tokens: 200,
        redactions_count: 0,
        skipped_files: 0,
        diff_source: None,
        enclosing_overflow: Vec::new(),
    };
    let sec_plan = plan_micro_tasks(&brief, &[], &[], &graph, ScanFocus::Security, 4096);
    assert_eq!(sec_plan.len(), 1);
    assert_eq!(sec_plan[0].node_indices, vec![0]);

    let test_plan = plan_micro_tasks(&brief, &[], &[], &graph, ScanFocus::Test, 4096);
    assert_eq!(test_plan[0].node_indices.len(), 2);
}

struct ThinkFallbackProvider {
    calls: AtomicUsize,
}

impl LlmProvider for ThinkFallbackProvider {
    fn name(&self) -> &str {
        "think-fallback"
    }

    fn model(&self) -> &str {
        "qwen4:35b-a3b"
    }

    fn complete<'a>(&'a self, req: &'a LlmRequest) -> BoxFuture<'a, Result<LlmResponse>> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let override_val = req.think_override.clone();
        Box::pin(async move {
            if idx == 0 {
                assert!(override_val.is_none());
                Err(anyhow::anyhow!(
                    "Ollama reasoning model 'qwen4:35b-a3b' exhausted max_output_tokens (8192) during thinking before producing JSON output (max_output_tokens_exceeded)"
                ))
            } else {
                assert_eq!(
                    override_val,
                    Some(crate::config::machine::ThinkSetting::Enabled(false))
                );
                Ok(LlmResponse {
                    content: r#"{"findings":[],"test_cases":[]}"#.to_string(),
                    prompt_tokens: Some(120),
                    completion_tokens: Some(20),
                    model: "qwen4:35b-a3b".to_string(),
                    truncated: false,
                })
            }
        })
    }
}

#[tokio::test]
async fn retries_with_think_override_false_when_thinking_exhausts_output_budget() {
    let provider = ThinkFallbackProvider {
        calls: AtomicUsize::new(0),
    };
    let brief = sample_brief();
    let graph = sample_graph(&[100]);
    let out = run_hybrid_scan(
        OrchestratorInput {
            project_root: None,
            job_id: None,
            brief: &brief,
            graph: &graph,
            static_findings: &[],
            focus: ScanFocus::Security,
            context_budget_tokens: 4096,
            max_output_tokens: 8192,
            stack_manifest_block: "",
            learned_rules_block: "",
            on_progress: None,
        },
        &provider,
        None,
    )
    .await
    .unwrap();

    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
    assert!(out.findings.iter().all(|f| f.id != "CRUX-SKIP"));
}

#[test]
fn crux_skip_error_detail_is_redacted_and_truncated_to_120_chars() {
    let fake_tok = format!("{}{}", "sk", "-secret1234567890abcdef");
    let err = anyhow::anyhow!(
        "HTTP 500 calling 192.168.1.99 with token {fake_tok}\n{}",
        "x".repeat(200)
    );
    let sanitized = crate::core::orchestrator::redact_and_truncate_error(&err, 120);
    assert!(!sanitized.contains(&fake_tok));
    assert!(!sanitized.contains("192.168.1.99"));
    assert!(sanitized.contains("[REDACTED:SECRET]"));
    assert!(sanitized.contains("[REDACTED:IP]"));
    assert!(!sanitized.contains('\n'));
    assert!(sanitized.ends_with("..."));
    assert!(sanitized.chars().count() <= 123);
}

#[test]
fn merge_and_dedupe_keeps_distinct_osv_packages_per_lockfile() {
    let mk_osv = |id: &str, sev: Severity, pkg: &str, cve: &str| Finding {
        id: id.to_string(),
        severity: sev,
        source: FindingSource::Static,
        category: FindingCategory::Security,
        file: "ts-nextjs/package-lock.json".to_string(),
        line: None,
        title: format!("{cve} in {pkg}"),
        description: "vuln".to_string(),
        fix_suggestion: "upgrade".to_string(),
        evidence: Some(crate::reporters::model::Evidence {
            file: "ts-nextjs/package-lock.json".to_string(),
            line_start: None,
            line_end: None,
            snippet: Some(pkg.to_string()),
            rule_id: Some(cve.to_string()),
            verified: true,
        }),
    };
    let statics = vec![
        mk_osv("OSV-001", Severity::P3, "axios@0.21.0", "GHSA-low"),
        mk_osv("OSV-002", Severity::P1, "axios@0.21.0", "GHSA-high"),
        mk_osv("OSV-003", Severity::P2, "lodash@4.17.15", "GHSA-proto"),
    ];
    let merged = merge_and_dedupe_findings(&statics, &[]);
    assert_eq!(merged.len(), 2);
    assert!(merged.iter().any(|f| f.title.contains("axios@0.21.0") && f.severity == Severity::P1));
    assert!(merged.iter().any(|f| f.title.contains("lodash@4.17.15") && f.severity == Severity::P2));
}

#[test]
fn scales_security_max_items_from_5_to_10_for_large_output_budgets() {
    use crate::core::orchestrator::prompt::{max_items_for_output_budget, MicroTaskKind};

    assert_eq!(max_items_for_output_budget(MicroTaskKind::Security, 2048), 5);
    assert_eq!(max_items_for_output_budget(MicroTaskKind::Security, 4096), 10);
    assert_eq!(max_items_for_output_budget(MicroTaskKind::Security, 8192), 10);
    assert_eq!(max_items_for_output_budget(MicroTaskKind::Perf, 4096), 10);
    assert_eq!(max_items_for_output_budget(MicroTaskKind::Test, 8192), 5);

    assert!(MicroTaskKind::Security.system_prompt_with_cap(10).contains("AT MOST 10"));
    assert_eq!(
        MicroTaskKind::Security.json_schema_with_cap(5)["properties"]["findings"]["maxItems"],
        5
    );
    assert_eq!(
        MicroTaskKind::Security.json_schema_with_cap(10)["properties"]["findings"]["maxItems"],
        10
    );
}

struct SplitTimeoutProvider {
    calls: AtomicUsize,
}

impl LlmProvider for SplitTimeoutProvider {
    fn name(&self) -> &str {
        "split-timeout"
    }

    fn model(&self) -> &str {
        "mimo-v2.6:9b-q4_K_M"
    }

    fn complete<'a>(&'a self, req: &'a LlmRequest) -> BoxFuture<'a, Result<LlmResponse>> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let override_val = req.think_override.clone();
        let prompt = req.user_prompt.clone();
        Box::pin(async move {
            if idx == 0 {
                assert!(override_val.is_none());
                Err(anyhow::anyhow!("Ollama stream timed out (no chunk for 90s)"))
            } else if idx == 1 {
                assert_eq!(
                    override_val,
                    Some(crate::config::machine::ThinkSetting::Enabled(false))
                );
                Err(anyhow::anyhow!("Ollama stream timed out (no chunk for 90s)"))
            } else {
                assert_eq!(
                    override_val,
                    Some(crate::config::machine::ThinkSetting::Enabled(false))
                );
                let file = if prompt.contains("src/mod_0.rs") {
                    "src/mod_0.rs"
                } else {
                    "src/mod_1.rs"
                };
                let body = serde_json::json!({
                    "findings": [{
                        "id": format!("SEC-{idx}"),
                        "severity": "P1",
                        "source": "ai",
                        "category": "security",
                        "file": file,
                        "line": 1,
                        "title": format!("Issue in {file}"),
                        "description": "Concrete flaw",
                        "fix_suggestion": "Fix it",
                        "evidence": null
                    }]
                })
                .to_string();
                Ok(LlmResponse {
                    content: body,
                    prompt_tokens: Some(80),
                    completion_tokens: Some(40),
                    model: "mimo-v2.6:9b-q4_K_M".to_string(),
                    truncated: false,
                })
            }
        })
    }
}

#[tokio::test]
async fn splits_multi_file_chunk_with_think_false_after_timeout() {
    let provider = SplitTimeoutProvider {
        calls: AtomicUsize::new(0),
    };
    let brief = sample_brief();
    let graph = sample_graph(&[100, 100]);
    let out = run_hybrid_scan(
        OrchestratorInput {
            project_root: None,
            job_id: None,
            brief: &brief,
            graph: &graph,
            static_findings: &[],
            focus: ScanFocus::Security,
            context_budget_tokens: 4096,
            max_output_tokens: 8192,
            stack_manifest_block: "",
            learned_rules_block: "",
            on_progress: None,
        },
        &provider,
        None,
    )
    .await
    .unwrap();

    assert_eq!(provider.calls.load(Ordering::SeqCst), 4);
    assert!(out.findings.iter().all(|f| f.id != "CRUX-SKIP"));
    assert!(out.findings.iter().any(|f| f.file == "src/mod_0.rs"));
    assert!(out.findings.iter().any(|f| f.file == "src/mod_1.rs"));
}

#[test]
fn skips_migration_and_generated_files_in_multi_file_plans() {
    let brief = sample_brief();
    let graph = DependencyGraph {
        nodes: vec![
            GraphNode {
                abs_path: PathBuf::from("src/auth.ts"),
                rel_path: "src/auth.ts".to_string(),
                hop: 0,
                estimated_tokens: 100,
                content: "export function login() {}".to_string(),
                is_skeleton: false,
            },
            GraphNode {
                abs_path: PathBuf::from("prisma/migrations/20260101_init/migration.sql"),
                rel_path: "prisma/migrations/20260101_init/migration.sql".to_string(),
                hop: 0,
                estimated_tokens: 100,
                content: "CREATE TABLE users (id INT);".to_string(),
                is_skeleton: false,
            },
            GraphNode {
                abs_path: PathBuf::from("src/types.d.ts"),
                rel_path: "src/types.d.ts".to_string(),
                hop: 0,
                estimated_tokens: 100,
                content: "export type User = { id: string };".to_string(),
                is_skeleton: false,
            },
        ],
        raw_code_tokens: 300,
        total_code_tokens: 300,
        redactions_count: 0,
        skipped_files: 0,
        diff_source: None,
        enclosing_overflow: Vec::new(),
    };

    let plan = plan_micro_tasks(&brief, &[], &[], &graph, ScanFocus::Security, 4096);
    assert_eq!(plan.len(), 1);
    assert_eq!(plan[0].node_indices, vec![0]);

    // Explicit single migration file scan still runs (fallback to all_indices).
    let single_mig = DependencyGraph {
        nodes: vec![graph.nodes[1].clone()],
        raw_code_tokens: 100,
        total_code_tokens: 100,
        redactions_count: 0,
        skipped_files: 0,
        diff_source: None,
        enclosing_overflow: Vec::new(),
    };
    let single_plan = plan_micro_tasks(&brief, &[], &[], &single_mig, ScanFocus::Security, 4096);
    assert_eq!(single_plan.len(), 1);
    assert_eq!(single_plan[0].node_indices, vec![0]);
}
