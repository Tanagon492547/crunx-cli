use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::cli::ScanFocus;
use crate::config::{load_effective_for_root, EffectiveConfig};
use crate::core::distiller::{distill_state_files, DistilledBrief};
use crate::core::drift::check_state_drift;
use crate::core::graph::{build_dependency_graph, DependencyGraph};
use crate::core::invariants::{extract_invariants, DEFAULT_INVARIANT_BUDGET_TOKENS};
use crate::core::orchestrator::{
    compute_token_stats, plan_micro_tasks, run_hybrid_scan, OrchestratorInput,
};
use crate::identity::{compute_project_id, resolve_actor};
use crate::mcp::guardrails::{
    evaluate_start_scan_guardrails, find_nearby_git_repos, validate_target_within_root,
    GuardrailDecision, GuardrailInput,
};
use crate::mcp::protocol::wrap_tool_json;
use crate::providers::build_provider;
use crate::queue::model::NewJobRequest;
use crate::queue::QueueManager;
use crate::reporters::fs_guard::{resolve_report_path, write_isolated_report};
use crate::reporters::markdown::MarkdownReporter;
use crate::reporters::model::ScanReport;
use crate::reporters::Reporter;
use crate::scanners::run_enabled_scanners_async;

#[derive(Debug, Clone)]
pub struct McpContext {
    pub root: Option<PathBuf>,
    pub actor: Option<String>,
    /// Allows unit tests to disable spawning background LLM tasks while testing guardrails/queue.
    pub spawn_workers: bool,
}

impl McpContext {
    pub fn new(root: Option<PathBuf>, actor: Option<String>) -> Self {
        Self {
            root,
            actor,
            spawn_workers: true,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct StartScanArgs {
    target: Option<String>,
    #[serde(default)]
    diff: bool,
    #[serde(default)]
    focus: Option<String>,
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    dry_run_token: Option<String>,
    #[serde(default)]
    ephemeral: bool,
}

#[derive(Debug, Deserialize)]
struct StatusArgs {
    job_id: String,
}

#[derive(Debug, Default, Deserialize)]
struct ReportArgs {
    #[serde(default)]
    job_id: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

pub async fn dispatch_tool(ctx: &McpContext, name: &str, args: Value) -> Value {
    match name {
        "get_project_brief" => handle_get_project_brief(ctx),
        "start_scan" => handle_start_scan(ctx, args).await,
        "get_scan_status" => handle_get_scan_status(ctx, args),
        "get_report" => handle_get_report(ctx, args),
        other => wrap_tool_json(
            json!({
                "status": "ERROR",
                "reason": format!("Unknown MCP tool '{other}'")
            }),
            true,
        ),
    }
}

fn handle_get_project_brief(ctx: &McpContext) -> Value {
    let Ok((project_root, effective)) = load_effective_for_root(ctx.root.clone()) else {
        return wrap_tool_json(json!({ "status": "ERROR", "reason": "Failed to load config" }), true);
    };
    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(ctx.actor.as_deref(), &project_root, &effective.project);
    let brief = match distill_state_files(&project_root, &effective.project) {
        Ok(b) => b,
        Err(e) => {
            return wrap_tool_json(
                json!({ "status": "ERROR", "reason": format!("Distiller error: {e}") }),
                true,
            )
        }
    };
    let invariants = extract_invariants(&brief.content, DEFAULT_INVARIANT_BUDGET_TOKENS);
    let drift = check_state_drift(
        &project_root,
        &effective.project.project.state_files,
        effective.machine.mcp.stale_state_days,
    );
    let has_git = project_root.join(".git").exists();
    let nearby_git_repos = if has_git {
        Vec::new()
    } else {
        find_nearby_git_repos(&project_root)
    };

    wrap_tool_json(
        json!({
            "status": "OK",
            "project_id": project_id,
            "actor": actor.name,
            "has_git": has_git,
            "nearby_git_repos": nearby_git_repos,
            "estimated_tokens": brief.estimated_tokens,
            "redactions_count": brief.redactions_count,
            "invariants": invariants,
            "drift_status": format!("{:?}", drift.status),
            "drift_advisory": drift.advisory,
            "brief": brief.content
        }),
        false,
    )
}

async fn handle_start_scan(ctx: &McpContext, raw_args: Value) -> Value {
    let args: StartScanArgs = match serde_json::from_value(raw_args) {
        Ok(a) => a,
        Err(e) => {
            return wrap_tool_json(
                json!({ "status": "ERROR", "reason": format!("Invalid arguments: {e}") }),
                true,
            )
        }
    };

    let (project_root, effective) = match load_effective_for_root(ctx.root.clone()) {
        Ok(res) => res,
        Err(e) => {
            return wrap_tool_json(
                json!({ "status": "ERROR", "reason": format!("Config error: {e}") }),
                true,
            )
        }
    };

    // Layer 1 (UE-02): Strict root boundary validation before reading anything.
    if let Err(err_json) = validate_target_within_root(&project_root, args.target.as_deref()) {
        return wrap_tool_json(err_json, true);
    }

    let focus = parse_focus(args.focus.as_deref());
    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(ctx.actor.as_deref(), &project_root, &effective.project);
    let brief = match distill_state_files(&project_root, &effective.project) {
        Ok(b) => b,
        Err(e) => return wrap_tool_json(json!({ "status": "ERROR", "reason": e.to_string() }), true),
    };
    let invariants = extract_invariants(&brief.content, DEFAULT_INVARIANT_BUDGET_TOKENS);
    let drift = check_state_drift(
        &project_root,
        &effective.project.project.state_files,
        effective.machine.mcp.stale_state_days,
    );

    let target_path = args.target.as_deref().map(PathBuf::from);
    let graph = match build_dependency_graph(
        &project_root,
        target_path.as_deref(),
        args.diff,
        &effective.project,
    ) {
        Ok(g) => g,
        Err(e) => return wrap_tool_json(json!({ "status": "ACCESS_DENIED", "reason": e.to_string() }), true),
    };

    let budget = effective.machine.budget.default_context_tokens;
    let plan = plan_micro_tasks(&brief, &invariants, &[], &graph, focus, budget);

    match evaluate_start_scan_guardrails(&GuardrailInput {
        project_root: &project_root,
        project_id: &project_id,
        target: args.target.as_deref(),
        diff: args.diff,
        focus,
        ephemeral: args.ephemeral,
        confirmed: args.confirmed,
        dry_run_token: args.dry_run_token.as_deref(),
        effective: &effective,
        brief: &brief,
        drift: &drift,
        graph: &graph,
        plan: &plan,
    }) {
        GuardrailDecision::Block { code, reason, guidance } => {
            return wrap_tool_json(
                json!({
                    "status": "ACCESS_DENIED",
                    "code": code,
                    "reason": reason,
                    "guidance": guidance
                }),
                true,
            );
        }
        GuardrailDecision::ConfirmationRequired {
            codes,
            dry_run_token,
            dry_run,
            nearby_git_repos,
            guidance,
        } => {
            return wrap_tool_json(
                json!({
                    "status": "CONFIRMATION_REQUIRED",
                    "codes": codes,
                    "dry_run_token": dry_run_token,
                    "dry_run": dry_run,
                    "nearby_git_repos": nearby_git_repos,
                    "guidance": guidance
                }),
                false,
            );
        }
        GuardrailDecision::Allow => {}
    }

    if graph.nodes.is_empty() {
        return wrap_tool_json(
            json!({ "status": "ERROR", "reason": "No supported source files matched the scan scope." }),
            true,
        );
    }

    let qm = match QueueManager::open(&effective.db_path, effective.machine.queue.clone()) {
        Ok(q) => q,
        Err(e) => return wrap_tool_json(json!({ "status": "ERROR", "reason": e.to_string() }), true),
    };

    let project_name = effective
        .project
        .project
        .name
        .clone()
        .unwrap_or_else(|| project_id.clone());
    let target_scope = args
        .target
        .clone()
        .unwrap_or_else(|| if args.diff { "--diff".to_string() } else { ".".to_string() });

    let outcome = match qm.enqueue(&NewJobRequest {
        project_id: project_id.clone(),
        actor: actor.name.clone(),
        project_name: project_name.clone(),
        target: target_scope.clone(),
        total_chunks: plan.len().max(1),
    }) {
        Ok(o) => o,
        Err(e) => return wrap_tool_json(json!({ "status": "ERROR", "reason": e.to_string() }), true),
    };

    let ticket = outcome.ticket().clone();
    let is_deduped = outcome.is_deduplicated();

    if !is_deduped && ctx.spawn_workers {
        spawn_background_scan(BackgroundScanJob {
            job_id: ticket.job_id.clone(),
            project_root,
            project_id: project_id.clone(),
            project_name,
            actor: actor.name.clone(),
            target_scope,
            target_path,
            focus,
            ephemeral: args.ephemeral,
            effective,
            brief,
            graph,
        });
    }

    wrap_tool_json(
        json!({
            "status": if is_deduped { "DEDUPLICATED" } else { "QUEUED" },
            "job_id": ticket.job_id,
            "project_id": project_id,
            "actor": actor.name,
            "queue_position": ticket.position,
            "ahead_actors": ticket.ahead_actors,
            "estimated_wait_sec": ticket.estimated_wait_sec,
            "micro_tasks": plan.len(),
            "next_step": "Poll `get_scan_status` with this `job_id`, then fetch with `get_report`."
        }),
        false,
    )
}

fn handle_get_scan_status(ctx: &McpContext, raw_args: Value) -> Value {
    let args: StatusArgs = match serde_json::from_value(raw_args) {
        Ok(a) => a,
        Err(e) => return wrap_tool_json(json!({ "status": "ERROR", "reason": e.to_string() }), true),
    };
    let Ok((project_root, effective)) = load_effective_for_root(ctx.root.clone()) else {
        return wrap_tool_json(json!({ "status": "ERROR", "reason": "Failed to load config" }), true);
    };
    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(ctx.actor.as_deref(), &project_root, &effective.project);
    let Ok(qm) = QueueManager::open(&effective.db_path, effective.machine.queue.clone()) else {
        return wrap_tool_json(json!({ "status": "ERROR", "reason": "Failed to open queue DB" }), true);
    };

    let Some(job) = qm.get_job(&args.job_id).ok().flatten() else {
        return wrap_tool_json(
            json!({ "status": "NOT_FOUND", "reason": format!("Job '{}' not found", args.job_id) }),
            true,
        );
    };

    // UE-02: Strict project_id + actor ownership check.
    if job.project_id != project_id || job.actor != actor.name {
        return wrap_tool_json(
            json!({
                "status": "ACCESS_DENIED",
                "code": "UE-02",
                "reason": "Job belongs to a different project or actor."
            }),
            true,
        );
    }

    wrap_tool_json(
        json!({
            "status": job.status.as_str(),
            "job_id": job.id,
            "project_id": job.project_id,
            "actor": job.actor,
            "current_step": job.current_step,
            "completed_chunks": job.completed_chunks,
            "total_chunks": job.total_chunks,
            "report_ready": job.report_path.is_some()
        }),
        false,
    )
}

fn handle_get_report(ctx: &McpContext, raw_args: Value) -> Value {
    let args: ReportArgs = serde_json::from_value(raw_args).unwrap_or_default();
    let Ok((project_root, effective)) = load_effective_for_root(ctx.root.clone()) else {
        return wrap_tool_json(json!({ "status": "ERROR", "reason": "Failed to load config" }), true);
    };
    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(ctx.actor.as_deref(), &project_root, &effective.project);
    let target = args.job_id.as_deref().unwrap_or("latest");
    let ext = match args.format.as_deref() {
        Some("json") => "json",
        _ => "md",
    };

    // UE-02: If a specific job_id is requested, verify ownership in SQLite first!
    if target != "latest" {
        if let Ok(qm) = QueueManager::open(&effective.db_path, effective.machine.queue.clone()) {
            if let Ok(Some(job)) = qm.get_job(target) {
                if job.project_id != project_id || job.actor != actor.name {
                    return wrap_tool_json(
                        json!({
                            "status": "ACCESS_DENIED",
                            "code": "UE-02",
                            "reason": "Cross-project or cross-actor report access is strictly forbidden."
                        }),
                        true,
                    );
                }
            }
        }
    }

    let path = match resolve_report_path(&effective.reports_dir, &project_id, &actor.name, target, ext)
    {
        Ok(p) => p,
        Err(e) => return wrap_tool_json(json!({ "status": "NOT_FOUND", "reason": e.to_string() }), true),
    };

    match fs::read_to_string(&path) {
        Ok(content) => wrap_tool_json(
            json!({
                "status": "OK",
                "project_id": project_id,
                "actor": actor.name,
                "format": ext,
                "content": content
            }),
            false,
        ),
        Err(e) => wrap_tool_json(json!({ "status": "NOT_FOUND", "reason": e.to_string() }), true),
    }
}

struct BackgroundScanJob {
    job_id: String,
    project_root: PathBuf,
    project_id: String,
    project_name: String,
    actor: String,
    target_scope: String,
    target_path: Option<PathBuf>,
    focus: ScanFocus,
    ephemeral: bool,
    effective: EffectiveConfig,
    brief: DistilledBrief,
    graph: DependencyGraph,
}

fn spawn_background_scan(job: BackgroundScanJob) {
    tokio::spawn(async move {
        let started = Instant::now();
        let Ok(qm) = QueueManager::open(&job.effective.db_path, job.effective.machine.queue.clone())
        else {
            return;
        };
        let guard = job.effective.build_resource_guard();
        let _ = qm.dequeue_next(&guard);

        let static_target = job
            .target_path
            .as_ref()
            .map(|p| if p.is_absolute() { p.clone() } else { job.project_root.join(p) })
            .unwrap_or_else(|| job.project_root.clone());
        let static_findings =
            run_enabled_scanners_async(&static_target, &job.effective.project.scanners)
                .await
                .all_findings();

        let provider_key = &job.effective.machine.routing.scan;
        let Some(provider_cfg) = job.effective.machine.providers.get(provider_key) else {
            let _ = qm.mark_failed(&job.job_id, "missing_provider");
            return;
        };
        let is_cloud = provider_cfg.api_key_env.is_some();
        let Ok(provider) = build_provider(provider_key, provider_cfg) else {
            let _ = qm.mark_failed(&job.job_id, "provider_init_failed");
            return;
        };

        let orch = match run_hybrid_scan(
            OrchestratorInput {
                project_root: &job.project_root,
                job_id: Some(&job.job_id),
                brief: &job.brief,
                graph: &job.graph,
                static_findings: &static_findings,
                focus: job.focus,
                context_budget_tokens: job.effective.machine.budget.default_context_tokens,
                max_output_tokens: job.effective.machine.budget.max_output_tokens,
            },
            provider.as_ref(),
            Some(&qm),
        )
        .await
        {
            Ok(out) => out,
            Err(_) => {
                let _ = qm.mark_failed(&job.job_id, "provider_error");
                return;
            }
        };

        let token_stats = compute_token_stats(
            &job.brief,
            &job.graph,
            orch.total_prompt_tokens,
            orch.total_completion_tokens,
            is_cloud,
        );
        let report = ScanReport {
            job_id: job.job_id.clone(),
            project_id: job.project_id,
            actor: job.actor,
            project_name: job.project_name,
            target_scope: job.target_scope,
            model: orch.model,
            created_at: Utc::now().to_rfc3339(),
            duration_ms: started.elapsed().as_millis() as u64,
            token_stats,
            findings: orch.findings,
            test_cases: orch.test_cases,
        };

        let markdown = MarkdownReporter.render(&report);
        match write_isolated_report(
            &job.effective.reports_dir,
            &job.project_root,
            &report,
            &markdown,
            job.ephemeral,
            job.effective.machine.queue.retention_days,
        ) {
            Ok(saved) => {
                let _ = qm.record_token_usage(&job.job_id, &report.token_stats);
                let path_str = saved.map(|s| s.markdown_path.to_string_lossy().into_owned());
                let _ = qm.mark_completed(&job.job_id, path_str.as_deref());
            }
            Err(_) => {
                let _ = qm.mark_failed(&job.job_id, "report_write_failed");
            }
        }
    });
}

fn parse_focus(raw: Option<&str>) -> ScanFocus {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("security") => ScanFocus::Security,
        Some("test") => ScanFocus::Test,
        Some("perf") => ScanFocus::Perf,
        _ => ScanFocus::All,
    }
}
