use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::Utc;

use crate::cli::ScanFocus;
use crate::config::EffectiveConfig;
use crate::core::distiller::DistilledBrief;
use crate::core::graph::DependencyGraph;
use crate::core::orchestrator::{compute_token_stats, run_hybrid_scan, OrchestratorInput};
use crate::providers::routing::RoutingRole;
use crate::queue::QueueManager;
use crate::reporters::fs_guard::{write_isolated_report, SavedReportPaths};
use crate::reporters::markdown::MarkdownReporter;
use crate::reporters::model::{Finding, ScanReport};
use crate::reporters::Reporter;

/// Shared scan execution specification (Reuse >= 3: `cli/scan.rs`, `mcp/tools.rs`, `server/routes.rs`).
pub struct ScanJobSpec {
    pub job_id: String,
    pub project_id: String,
    pub project_name: String,
    pub actor: String,
    pub target_scope: String,
    pub focus: ScanFocus,
    pub route: RoutingRole,
    pub ephemeral: bool,
    pub quiet: bool,
    pub brief: DistilledBrief,
    pub graph: DependencyGraph,
    pub static_findings: Vec<Finding>,
    /// `Some(path)` runs 0-Token Receipt Verifier against local disk; `None` skips on remote server.
    pub verify_root: Option<PathBuf>,
    /// Root path used solely for the `UE-06` safe `reports_dir` check when persisting to disk.
    pub report_root: PathBuf,
}

pub struct ScanJobOutcome {
    pub report: ScanReport,
    pub markdown: String,
    pub saved: Option<SavedReportPaths>,
}

/// Runs the shared FIFO turn-claim -> hybrid orchestrator -> report -> Token Ledger pipeline.
pub async fn execute_scan_job(
    spec: ScanJobSpec,
    effective: &EffectiveConfig,
    queue: Option<&QueueManager>,
) -> Result<ScanJobOutcome> {
    let started = Instant::now();

    if let Some(qm) = queue {
        if !spec.quiet {
            eprintln!("[crux] Waiting for FIFO / GPU slot (job {})...", spec.job_id);
        }
        let guard = effective.build_resource_guard();
        let timeout = Duration::from_secs(effective.machine.queue.job_timeout_sec);
        qm.acquire_turn(&spec.job_id, &guard, timeout).await?;
    }

    let (provider_key, is_cloud, resolved_model_name, provider) = match prepare_provider_for_scan(
        &effective.machine,
        spec.route,
        spec.quiet,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            if let Some(qm) = queue {
                let _ = qm.mark_failed(&spec.job_id, "provider_init_failed");
            }
            return Err(err).context("Failed to initialize LLM provider");
        }
    };

    let progress_cb = |msg: &str| {
        eprintln!("[crux] {msg}");
    };
    let on_progress: Option<&(dyn Fn(&str) + Send + Sync)> = if spec.quiet {
        None
    } else {
        Some(&progress_cb)
    };

    let stack_block = spec
        .verify_root
        .as_deref()
        .map(|root| {
            let m = crate::core::stack::detect_stack_manifest(root);
            crate::core::stack::format_stack_block(&m)
        })
        .unwrap_or_default();
    let learned_block = queue
        .and_then(|qm| qm.load_learned_rules(&spec.project_id, 10, 250).ok())
        .map(|rules| crate::queue::feedback::format_learned_rules_block(&rules))
        .unwrap_or_default();

    let orch = match run_hybrid_scan(
        OrchestratorInput {
            project_root: spec.verify_root.as_deref(),
            job_id: Some(&spec.job_id),
            brief: &spec.brief,
            graph: &spec.graph,
            static_findings: &spec.static_findings,
            focus: spec.focus,
            context_budget_tokens: effective.machine.budget.default_context_tokens,
            max_output_tokens: effective.machine.budget.max_output_tokens,
            stack_manifest_block: &stack_block,
            learned_rules_block: &learned_block,
            on_progress,
        },
        provider.as_ref(),
        queue,
    )
    .await
    {
        Ok(out) => {
            maybe_unload_ollama(effective, &provider_key, &resolved_model_name).await;
            out
        }
        Err(err) => {
            maybe_unload_ollama(effective, &provider_key, &resolved_model_name).await;
            if let Some(qm) = queue {
                let reason = crate::cli::hints::classify_provider_error(&err);
                let _ = qm.mark_failed(&spec.job_id, reason);
            }
            return Err(err);
        }
    };

    let token_stats = compute_token_stats(
        &spec.brief,
        &spec.graph,
        orch.total_prompt_tokens,
        orch.total_completion_tokens,
        is_cloud,
    );
    let report = ScanReport {
        job_id: spec.job_id.clone(),
        project_id: spec.project_id,
        actor: spec.actor,
        project_name: spec.project_name,
        target_scope: spec.target_scope,
        model: orch.model,
        created_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        token_stats,
        findings: orch.findings,
        test_cases: orch.test_cases,
    };

    let markdown = MarkdownReporter.render(&report);
    let saved = match write_isolated_report(
        &effective.reports_dir,
        &spec.report_root,
        &report,
        &markdown,
        spec.ephemeral,
        effective.machine.queue.retention_days,
    ) {
        Ok(s) => s,
        Err(err) => {
            if let Some(qm) = queue {
                let _ = qm.mark_failed(&spec.job_id, "report_write_failed");
            }
            return Err(err);
        }
    };

    if let Some(qm) = queue {
        let _ = qm.record_token_usage_with_model(&spec.job_id, &report.token_stats, &report.model);
        let saved_str = saved
            .as_ref()
            .map(|s| s.markdown_path.to_string_lossy().into_owned());
        let _ = qm.mark_completed(&spec.job_id, saved_str.as_deref());
    }

    Ok(ScanJobOutcome {
        report,
        markdown,
        saved,
    })
}

async fn prepare_provider_for_scan(
    machine: &crate::config::machine::MachineConfig,
    role: RoutingRole,
    quiet: bool,
) -> Result<(String, bool, String, Box<dyn crate::providers::LlmProvider>)> {
    let route = crate::providers::routing::resolve_route(machine, role)?;
    let mut cfg = route.config.clone();
    let is_local_ollama = !route.is_cloud
        && cfg.provider_type == crate::config::machine::ProviderType::OpenaiCompatible;

    if is_local_ollama {
        let snap = crate::hardware::scanner::probe_live_resources();
        if crate::providers::ollama_fit::provider_model_is_auto(&cfg) {
            cfg = crate::providers::ollama::resolve_auto_model_for_provider(
                &cfg,
                snap.vram_total_mb,
                snap.total_ram_mb,
            )
            .await?;
            if !quiet {
                eprintln!(
                    "[crux] Auto-selected local model '{}' for {:.1}/{:.1} GiB RAM free.",
                    cfg.model,
                    snap.available_ram_mb as f64 / 1024.0,
                    snap.total_ram_mb as f64 / 1024.0
                );
            }
        } else if !quiet {
            let base = cfg
                .base_url
                .as_deref()
                .unwrap_or("http://127.0.0.1:11434/v1");
            if crate::providers::ollama::is_likely_ollama_url(base) || cfg.num_ctx.is_some() {
                let infos = crate::providers::ollama::probe_ollama_model_infos(base).await;
                if let Some(info) = infos.iter().find(|i| {
                    crate::providers::ollama::model_matches_installed(
                        &cfg.model,
                        std::slice::from_ref(&i.name),
                    )
                }) {
                    let num_ctx = cfg
                        .num_ctx
                        .unwrap_or(crate::providers::ollama::DEFAULT_OLLAMA_NUM_CTX);
                    if let crate::providers::ollama_fit::ModelFitStatus::ExceedsSafeRam {
                        size_mb,
                        safe_ram_mb,
                        total_ram_mb,
                    } = crate::providers::ollama_fit::assess_model_hardware_fit(
                        info.size_bytes,
                        snap.vram_total_mb,
                        snap.total_ram_mb,
                        num_ctx,
                    ) {
                        eprintln!(
                            "[crux] Warning: model '{}' ({:.1} GiB) exceeds safe RAM ({:.1}/{:.1} GiB total, {:.1} GiB free) — running manual override (may swap to SSD).",
                            cfg.model,
                            size_mb as f64 / 1024.0,
                            safe_ram_mb as f64 / 1024.0,
                            total_ram_mb as f64 / 1024.0,
                            snap.available_ram_mb as f64 / 1024.0
                        );
                    }
                }
            }
        }
    }

    let resolved_model_name = cfg.model.clone();
    let provider = crate::providers::build_provider(route.provider_name, &cfg)?;
    Ok((route.provider_name.to_string(), route.is_cloud, resolved_model_name, provider))
}

async fn maybe_unload_ollama(effective: &EffectiveConfig, provider_key: &str, model_name: &str) {
    let Some(cfg) = effective.machine.providers.get(provider_key) else {
        return;
    };
    if cfg.provider_type == crate::config::machine::ProviderType::OpenaiCompatible
        && cfg.unload_after_scan
    {
        let base_url = cfg
            .base_url
            .as_deref()
            .unwrap_or("http://127.0.0.1:11434/v1");
        let _ = crate::providers::ollama::unload_ollama_model(base_url, model_name).await;
    }
}
