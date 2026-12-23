use std::fs;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::cli::ScanFocus;
use crate::config::{load_effective_for_root, EffectiveConfig};
use crate::core::distiller::{distill_state_files, distill_state_files_with_extras, DistilledBrief};
use crate::core::drift::check_state_drift;
use crate::core::graph::DependencyGraph;
use crate::core::invariants::{extract_invariants, DEFAULT_INVARIANT_BUDGET_TOKENS};
use crate::core::orchestrator::plan_micro_tasks;
use crate::core::scan_job::{execute_scan_job, ScanJobSpec};
use crate::identity::{compute_project_id, resolve_actor};
use crate::mcp::guardrails::{
    evaluate_start_scan_guardrails, find_nearby_git_repos, validate_target_within_root,
    GuardrailDecision, GuardrailInput,
};
use crate::mcp::protocol::wrap_tool_json;
use crate::providers::routing::RoutingRole;
use crate::queue::model::NewJobRequest;
use crate::queue::QueueManager;
use crate::reporters::fs_guard::resolve_report_path;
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
    base: Option<String>,
    #[serde(default)]
    spec_files: Vec<String>,
    #[serde(default)]
    focus: Option<String>,
    #[serde(default)]
    route: Option<String>,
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
        "submit_feedback" => handle_submit_feedback(ctx, args).await,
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
    let mut extra_specs = Vec::with_capacity(args.spec_files.len());
    for s in &args.spec_files {
        if let Err(err_json) = validate_target_within_root(&project_root, Some(s.as_str())) {
            return wrap_tool_json(err_json, true);
        }
        extra_specs.push(PathBuf::from(s));
    }

    let focus = ScanFocus::parse_lenient(args.focus.as_deref());
    let route = RoutingRole::parse_lenient(args.route.as_deref());
    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(ctx.actor.as_deref(), &project_root, &effective.project);
    let brief = match distill_state_files_with_extras(&project_root, &effective.project, &extra_specs) {
        Ok(b) => b,
        Err(e) => return wrap_tool_json(json!({ "status": "ERROR", "reason": e.to_string() }), true),
    };
    let invariants = extract_invariants(&brief.content, DEFAULT_INVARIANT_BUDGET_TOKENS);
    let drift = check_state_drift(
        &project_root,
        &effective.project.project.state_files,
        effective.machine.mcp.stale_state_days,
    );

    let budget = if let Some(ref server_url) = effective
        .machine
        .server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        crate::cli::remote::fetch_server_limits(server_url)
            .await
            .context_budget_tokens
            .unwrap_or(effective.machine.budget.default_context_tokens)
    } else {
        effective.machine.budget.default_context_tokens
    };
    let target_path = args.target.as_deref().map(PathBuf::from);
    let graph = match crate::core::graph::build_dependency_graph_with_budget(
        &project_root,
        target_path.as_deref(),
        args.diff,
        args.base.as_deref(),
        &effective.project,
        budget,
    ) {
        Ok(g) => g,
        Err(e) => return wrap_tool_json(json!({ "status": "ACCESS_DENIED", "reason": e.to_string() }), true),
    };

    let plan = plan_micro_tasks(&brief, &invariants, &[], &graph, focus, budget);

    match evaluate_start_scan_guardrails(&GuardrailInput {
        project_root: &project_root,
        project_id: &project_id,
        target: args.target.as_deref(),
        diff: args.diff,
        focus,
        route,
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

    let spec_advisory = if brief.sources_used.is_empty() {
        Some("No project spec/flow docs found in state_files — CRUX will test only what is visible in code. Add spec/flow docs in .crux.toml for higher accuracy.")
    } else {
        None
    };

    if !is_deduped && ctx.spawn_workers {
        spawn_background_scan(BackgroundScanJob {
            job_id: ticket.job_id.clone(),
            project_root,
            project_id: project_id.clone(),
            project_name,
            actor: actor.name.clone(),
            target_scope,
            target_path,
            diff: args.diff,
            focus,
            route,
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
            "spec_advisory": spec_advisory,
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

    let guidance = if job.status.as_str() == "failed"
        || job.current_step.starts_with("waiting_resources")
    {
        Some(crate::cli::hints::recovery_hint(&job.current_step))
    } else {
        None
    };

    let mut payload = json!({
        "status": job.status.as_str(),
        "job_id": job.id,
        "project_id": job.project_id,
        "actor": job.actor,
        "current_step": job.current_step,
        "completed_chunks": job.completed_chunks,
        "total_chunks": job.total_chunks,
        "report_ready": job.report_path.is_some()
    });
    if let Some(hint) = guidance {
        payload["guidance"] = json!(hint);
    }

    wrap_tool_json(payload, false)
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
                "content": content,
                "disclaimer": "CRUX is a baseline pre-check built to cut Cloud AI token spend and provide offline/urgent fallback — it does not replace expert/senior review. For flow-accurate tests, configure spec/flow docs under state_files in .crux.toml (without docs, CRUX tests only what is visible in code).",
                "feedback_instruction": "After verifying findings against real code, call `submit_feedback` for every item you check (`finding_id`, `job_id`, `verdict`: 'fp' | 'valid' | 'wontfix', `pattern_key`, concise `reason`) so CRUX avoids repeating false positives and tracks model precision."
            }),
            false,
        ),
        Err(e) => wrap_tool_json(json!({ "status": "NOT_FOUND", "reason": e.to_string() }), true),
    }
}

#[derive(Debug, Deserialize)]
struct SubmitFeedbackArgs {
    finding_id: String,
    verdict: String,
    reason: String,
    #[serde(default)]
    job_id: Option<String>,
    #[serde(default)]
    pattern_key: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

async fn handle_submit_feedback(ctx: &McpContext, raw_args: Value) -> Value {
    let args: SubmitFeedbackArgs = match serde_json::from_value(raw_args) {
        Ok(a) => a,
        Err(e) => {
            return wrap_tool_json(
                json!({ "status": "ERROR", "reason": format!("Invalid arguments: {e}") }),
                true,
            )
        }
    };
    let Ok((project_root, effective)) = load_effective_for_root(ctx.root.clone()) else {
        return wrap_tool_json(json!({ "status": "ERROR", "reason": "Failed to load config" }), true);
    };
    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(ctx.actor.as_deref(), &project_root, &effective.project);
    let scope = args.scope.unwrap_or_else(|| "project".to_string());
    let pattern_key = args
        .pattern_key
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| args.finding_id.clone());

    if let Some(ref server_url) = effective.machine.server_url {
        let Ok(token) = crate::config::machine::resolve_client_token(&effective.machine.server) else {
            return wrap_tool_json(
                json!({ "status": "ERROR", "reason": "Not logged in to remote CRUX Host." }),
                true,
            );
        };
        let res = crate::cli::remote::submit_remote_feedback(
            server_url,
            &token,
            &crate::server::dto::FeedbackRequest {
                project_id,
                job_id: args.job_id,
                finding_id: args.finding_id.clone(),
                model: args.model,
                actor: actor.name,
                verdict: args.verdict.clone(),
                pattern_key,
                reason: args.reason,
                scope,
            },
        )
        .await;
        return match res {
            Ok(r) => wrap_tool_json(json!({ "status": "RECORDED", "id": r.id, "finding_id": args.finding_id }), false),
            Err(e) => wrap_tool_json(json!({ "status": "ERROR", "reason": e.to_string() }), true),
        };
    }

    let explicit_model = args.model.filter(|m| !m.trim().is_empty());
    let Ok(qm) = QueueManager::open(&effective.db_path, effective.machine.queue.clone()) else {
        return wrap_tool_json(json!({ "status": "ERROR", "reason": "Failed to open queue DB" }), true);
    };
    let resolved_model = explicit_model.or_else(|| {
        crate::providers::routing::resolve_route(&effective.machine, RoutingRole::Scan)
            .ok()
            .map(|r| r.config.model.clone())
    });
    match qm.record_feedback(&crate::queue::feedback::FeedbackInput {
        project_id,
        job_id: args.job_id,
        finding_id: args.finding_id.clone(),
        model: resolved_model,
        actor: actor.name,
        verdict: args.verdict,
        pattern_key,
        reason: args.reason,
        scope,
    }) {
        Ok(id) => wrap_tool_json(json!({ "status": "RECORDED", "id": id, "finding_id": args.finding_id }), false),
        Err(e) => wrap_tool_json(json!({ "status": "ERROR", "reason": e.to_string() }), true),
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
    diff: bool,
    focus: ScanFocus,
    route: RoutingRole,
    ephemeral: bool,
    effective: EffectiveConfig,
    brief: DistilledBrief,
    graph: DependencyGraph,
}

fn spawn_background_scan(job: BackgroundScanJob) {
    tokio::spawn(async move {
        let Ok(qm) = QueueManager::open(&job.effective.db_path, job.effective.machine.queue.clone())
        else {
            return;
        };

        let static_target = job
            .target_path
            .as_ref()
            .map(|p| if p.is_absolute() { p.clone() } else { job.project_root.join(p) })
            .unwrap_or_else(|| job.project_root.clone());
        let raw_static = run_enabled_scanners_async(
            &static_target,
            &job.effective.project.scanners,
            &job.effective.project.graph.ignore,
        )
        .await
        .all_findings();
        let diff_hop0_set: Option<std::collections::HashSet<String>> = if job.diff {
            Some(
                job.graph
                    .nodes
                    .iter()
                    .filter(|n| n.hop == 0)
                    .map(|n| n.rel_path.to_ascii_lowercase())
                    .collect(),
            )
        } else {
            None
        };
        let static_findings = crate::scanners::filter_static_findings(
            &job.project_root,
            raw_static,
            diff_hop0_set.as_ref(),
        );

        let remote_url = job
            .effective
            .machine
            .server_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if let Some(server_url) = remote_url {
            let token = match crate::config::machine::resolve_client_token(&job.effective.machine.server) {
                Ok(t) => t,
                Err(_) => {
                    let _ = qm.mark_failed(&job.job_id, "not_logged_in_remote");
                    return;
                }
            };
            let _ = qm.mark_running_step(&job.job_id, "remote_submitted");
            let stack_manifest = crate::core::stack::detect_stack_manifest(&job.project_root);
            let stack_block = crate::core::stack::format_stack_block(&stack_manifest);
            let overflow_block =
                crate::core::graph::format_enclosing_overflow_block(&job.graph.enclosing_overflow);
            let mut brief_content = String::new();
            if !stack_block.is_empty() {
                brief_content.push_str(&stack_block);
                brief_content.push('\n');
            }
            if !overflow_block.is_empty() {
                brief_content.push_str(&overflow_block);
                brief_content.push('\n');
            }
            brief_content.push_str(&job.brief.content);

            let remote_req = crate::server::dto::SubmitJobRequest {
                project_id: job.project_id.clone(),
                actor: job.actor.clone(),
                project_name: job.project_name.clone(),
                target_scope: job.target_scope.clone(),
                focus: job.focus.as_str().to_string(),
                route: Some(job.route.as_str().to_string()),
                ephemeral: job.ephemeral,
                brief_content,
                brief_raw_tokens: job.brief.raw_tokens,
                brief_tokens: job.brief.estimated_tokens,
                graph_raw_code_tokens: job.graph.raw_code_tokens,
                nodes: job
                    .graph
                    .nodes
                    .into_iter()
                    .map(|n| crate::server::dto::RemoteCodeNode {
                        rel_path: n.rel_path,
                        hop: n.hop,
                        is_skeleton: n.is_skeleton,
                        content: n.content,
                        estimated_tokens: n.estimated_tokens,
                    })
                    .collect(),
                static_findings,
            };

            match crate::cli::remote::submit_and_wait(
                &server_url,
                &token,
                &remote_req,
                job.effective.machine.queue.job_timeout_sec,
                true,
            )
            .await
            {
                Ok(mut report) => {
                    crate::core::stack::post_filter_findings(&mut report.findings, &stack_manifest);
                    crate::core::verifier::verify_receipts(
                        &job.project_root,
                        &mut report.findings,
                        &mut report.test_cases,
                    );
                    crate::core::orchestrator::finalize_findings(&mut report.findings);
                    let markdown = crate::reporters::Reporter::render(
                        &crate::reporters::markdown::MarkdownReporter,
                        &report,
                    );
                    match crate::reporters::fs_guard::write_isolated_report(
                        &job.effective.reports_dir,
                        &job.project_root,
                        &report,
                        &markdown,
                        job.ephemeral,
                        job.effective.machine.queue.retention_days,
                    ) {
                        Ok(saved) => {
                            let _ = qm.record_token_usage(&job.job_id, &report.token_stats);
                            let saved_path = saved
                                .as_ref()
                                .map(|s| s.markdown_path.to_string_lossy().to_string());
                            let _ = qm.mark_completed(&job.job_id, saved_path.as_deref());
                        }
                        Err(_) => {
                            let _ = qm.mark_failed(&job.job_id, "report_write_failed");
                        }
                    }
                }
                Err(err) => {
                    let reason = crate::cli::hints::classify_provider_error(&err);
                    let _ = qm.mark_failed(&job.job_id, reason);
                }
            }
            return;
        }

        let _ = execute_scan_job(
            ScanJobSpec {
                job_id: job.job_id,
                project_id: job.project_id,
                project_name: job.project_name,
                actor: job.actor,
                target_scope: job.target_scope,
                focus: job.focus,
                route: job.route,
                ephemeral: job.ephemeral,
                quiet: true,
                brief: job.brief,
                graph: job.graph,
                static_findings,
                verify_root: Some(job.project_root.clone()),
                report_root: job.project_root,
            },
            &job.effective,
            Some(&qm),
        )
        .await;
    });
}
