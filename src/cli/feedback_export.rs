use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{Local, Utc};
use owo_colors::OwoColorize;
use serde::{Deserialize, Serialize};

use crate::cli::remote;
use crate::config::machine::resolve_client_token;
use crate::config::{crux_home_dir, expand_tilde, EffectiveConfig};
use crate::core::graph::compute_enclosing_guard_cap;
use crate::core::redactor::Redactor;
use crate::fs_perm::{enforce_owner_only_dir, enforce_owner_only_file};
use crate::hardware::scanner::scan_hardware_default;
use crate::providers::routing::{resolve_route, RoutingRole};
use crate::queue::feedback::{FeedbackEntry, ModelPrecisionRow};
use crate::queue::model::JobTelemetryRow;
use crate::queue::QueueManager;
use crate::reporters::fs_guard::ensure_safe_reports_dir;
use crate::scanners::{probe_scanners, ScannerStatus};

const MAX_EXPORT_FEEDBACK: usize = 200;
const MAX_EXPORT_JOBS: usize = 25;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportEnvironment {
    pub crux_version: String,
    pub mode: String,
    pub os: String,
    pub cpu_cores: usize,
    pub total_ram_mb: u64,
    pub gpu_name: Option<String>,
    pub vram_total_mb: Option<u64>,
    pub active_model: Option<String>,
    pub context_budget_tokens: usize,
    pub enclosing_guard_cap: (usize, usize),
    pub scanners: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedFeedbackItem {
    pub id: i64,
    pub project_id: String,
    pub job_id: Option<String>,
    pub finding_id: String,
    pub model: Option<String>,
    pub actor: String,
    pub verdict: String,
    pub pattern_key: String,
    pub reason: String,
    pub scope: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedJobTelemetry {
    pub id: String,
    pub project_id: String,
    pub actor: String,
    pub target: String,
    pub status: String,
    pub current_step: String,
    pub total_chunks: usize,
    pub completed_chunks: usize,
    pub raw_context_tokens: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub distill_saved_tokens: u64,
    pub provider_mode: String,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackExportBundle {
    pub schema_version: u32,
    pub exported_at: String,
    pub anonymized: bool,
    pub scope: String,
    pub environment: ExportEnvironment,
    pub model_precision: Vec<ModelPrecisionRow>,
    pub feedback: Vec<ExportedFeedbackItem>,
    pub recent_jobs: Vec<ExportedJobTelemetry>,
}

pub struct ExportRequest<'a> {
    pub project_root: &'a Path,
    pub project_id: &'a str,
    pub effective: &'a EffectiveConfig,
    pub remote_url: Option<&'a str>,
    pub all: bool,
    pub out_path: Option<PathBuf>,
    pub include_names: bool,
    pub quiet: bool,
}

pub async fn execute_export(req: ExportRequest<'_>) -> Result<()> {
    let scope_filter = if req.all { None } else { Some(req.project_id) };
    let hw = scan_hardware_default();
    let mut active_model = resolve_route(&req.effective.machine, RoutingRole::Scan)
        .ok()
        .map(|r| r.config.model.clone());
    let mut context_budget = req.effective.machine.budget.default_context_tokens;

    let (mode, feedback, model_precision, recent_jobs) = if let Some(server_url) = req.remote_url {
        let token = resolve_client_token(&req.effective.machine.server)?;
        if let Some(health) = remote::fetch_server_health(server_url).await {
            if let Some(m) = health.active_model {
                active_model = Some(m);
            }
            if let Some(b) = health.context_budget_tokens {
                context_budget = b;
            }
        }
        let entries = remote::fetch_remote_feedback_list(
            server_url,
            &token,
            scope_filter,
            req.all,
            MAX_EXPORT_FEEDBACK,
        )
        .await?;
        let precision = compute_precision_from_entries(&entries);
        ("remote_client".to_string(), entries, precision, Vec::new())
    } else {
        let qm = QueueManager::open(&req.effective.db_path, req.effective.machine.queue.clone())?;
        let entries = qm.list_feedback(scope_filter, MAX_EXPORT_FEEDBACK)?;
        let precision = qm.get_model_precision(scope_filter, None)?;
        let jobs = qm.list_recent_jobs_telemetry(scope_filter, MAX_EXPORT_JOBS)?;
        ("host_or_local".to_string(), entries, precision, jobs)
    };

    let cap = compute_enclosing_guard_cap(context_budget);
    let scanners = probe_scanners(&req.effective.project.scanners.enabled)
        .into_iter()
        .map(|(name, status)| {
            let label = match status {
                ScannerStatus::Available(ver) => format!("available ({ver})"),
                ScannerStatus::Missing => "missing".to_string(),
            };
            (name.to_string(), label)
        })
        .collect();

    let environment = ExportEnvironment {
        crux_version: env!("CARGO_PKG_VERSION").to_string(),
        mode,
        os: std::env::consts::OS.to_string(),
        cpu_cores: hw.cpu_cores,
        total_ram_mb: hw.total_ram_mb,
        gpu_name: hw.gpu_name,
        vram_total_mb: hw.vram_total_mb,
        active_model,
        context_budget_tokens: context_budget,
        enclosing_guard_cap: (cap.max_files, cap.max_tokens),
        scanners,
    };

    let redactor = Redactor::new(&req.effective.project.scanners.redact_patterns)?;
    let bundle = build_bundle(
        req.all,
        req.include_names,
        environment,
        model_precision,
        &feedback,
        &recent_jobs,
        &redactor,
    );

    let final_path = resolve_export_path(req.out_path, req.project_root)?;
    write_bundle_safely(&final_path, req.project_root, &bundle)?;

    if req.quiet {
        println!("{}", final_path.display());
    } else {
        println!(
            "{} {}\n  Feedback: {} item(s) | Jobs: {} item(s) | Models: {} | Anonymized: {}",
            "CRUX Diagnostic Export Saved:".bold().green(),
            final_path.display(),
            bundle.feedback.len(),
            bundle.recent_jobs.len(),
            bundle.model_precision.len(),
            bundle.anonymized
        );
    }

    Ok(())
}

pub fn build_bundle(
    all: bool,
    include_names: bool,
    environment: ExportEnvironment,
    model_precision: Vec<ModelPrecisionRow>,
    feedback: &[FeedbackEntry],
    recent_jobs: &[JobTelemetryRow],
    redactor: &Redactor,
) -> FeedbackExportBundle {
    let mut actor_map: BTreeMap<String, String> = BTreeMap::new();
    let mut project_map: BTreeMap<String, String> = BTreeMap::new();

    let exported_feedback = feedback
        .iter()
        .map(|entry| {
            let actor = map_identity(&entry.actor, "dev", include_names, &mut actor_map);
            let project_id = map_identity(&entry.project_id, "proj", include_names, &mut project_map);
            ExportedFeedbackItem {
                id: entry.id,
                project_id,
                job_id: entry.job_id.clone(),
                finding_id: entry.finding_id.clone(),
                model: entry.model.clone(),
                actor,
                verdict: entry.verdict.clone(),
                pattern_key: redactor.redact(&entry.pattern_key).text,
                reason: redactor.redact(&entry.reason).text,
                scope: entry.scope.clone(),
                created_at: entry.created_at,
            }
        })
        .collect();

    let exported_jobs = recent_jobs
        .iter()
        .map(|job| {
            let actor = map_identity(&job.actor, "dev", include_names, &mut actor_map);
            let project_id = map_identity(&job.project_id, "proj", include_names, &mut project_map);
            let target = if include_names {
                redactor.redact(&job.target).text
            } else {
                sanitize_target(&job.target)
            };
            ExportedJobTelemetry {
                id: job.id.clone(),
                project_id,
                actor,
                target,
                status: job.status.clone(),
                current_step: redactor.redact(&job.current_step).text,
                total_chunks: job.total_chunks,
                completed_chunks: job.completed_chunks,
                raw_context_tokens: job.raw_context_tokens,
                prompt_tokens: job.prompt_tokens,
                completion_tokens: job.completion_tokens,
                distill_saved_tokens: job.distill_saved_tokens,
                provider_mode: job.provider_mode.clone(),
                created_at: job.created_at,
                started_at: job.started_at,
                finished_at: job.finished_at,
            }
        })
        .collect();

    FeedbackExportBundle {
        schema_version: 1,
        exported_at: Utc::now().to_rfc3339(),
        anonymized: !include_names,
        scope: if all { "all" } else { "project" }.to_string(),
        environment,
        model_precision,
        feedback: exported_feedback,
        recent_jobs: exported_jobs,
    }
}

fn map_identity(
    raw: &str,
    prefix: &str,
    include_names: bool,
    table: &mut BTreeMap<String, String>,
) -> String {
    if include_names {
        return raw.to_string();
    }
    if let Some(existing) = table.get(raw) {
        return existing.clone();
    }
    let next_idx = table.len() + 1;
    let alias = format!("{prefix}-{next_idx:02}");
    table.insert(raw.to_string(), alias.clone());
    alias
}

fn sanitize_target(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "--diff" {
        return trimmed.to_string();
    }
    if let Some(ext) = Path::new(trimmed).extension().and_then(|e| e.to_str()) {
        if !ext.is_empty() && ext.len() <= 12 && ext.chars().all(|c| c.is_ascii_alphanumeric()) {
            return format!("<path>/*.{ext}");
        }
    }
    "<dir>".to_string()
}

fn compute_precision_from_entries(entries: &[FeedbackEntry]) -> Vec<ModelPrecisionRow> {
    let mut map: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for entry in entries {
        let model = entry
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown")
            .to_string();
        let counts = map.entry(model).or_insert((0, 0, 0));
        match entry.verdict.trim().to_ascii_lowercase().as_str() {
            "valid" => counts.0 += 1,
            "fp" => counts.1 += 1,
            "wontfix" => counts.2 += 1,
            _ => {}
        }
    }
    map.into_iter()
        .map(|(model, (valid, fp, wontfix))| {
            let denom = valid + fp;
            let precision_pct = if denom == 0 {
                0.0
            } else {
                (valid as f64 / denom as f64) * 100.0
            };
            ModelPrecisionRow {
                model,
                valid_count: valid,
                fp_count: fp,
                wontfix_count: wontfix,
                precision_pct,
            }
        })
        .collect()
}

fn resolve_export_path(out_path: Option<PathBuf>, project_root: &Path) -> Result<PathBuf> {
    if let Some(raw) = out_path {
        let expanded = expand_tilde(&raw);
        if expanded.is_absolute() {
            return Ok(expanded);
        }
        return Ok(std::env::current_dir()
            .unwrap_or_else(|_| project_root.to_path_buf())
            .join(expanded));
    }
    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    Ok(crux_home_dir()?
        .join("exports")
        .join(format!("crux-feedback-{stamp}.json")))
}

fn write_bundle_safely(
    final_path: &Path,
    project_root: &Path,
    bundle: &FeedbackExportBundle,
) -> Result<()> {
    let parent = final_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_reports_dir(parent, project_root)?;
    fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create export directory {}", parent.display()))?;
    enforce_owner_only_dir(parent);
    let json = serde_json::to_string_pretty(bundle)
        .context("Failed to serialize feedback export bundle as JSON")?;
    fs::write(final_path, json)
        .with_context(|| format!("Failed to write export file {}", final_path.display()))?;
    enforce_owner_only_file(final_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::machine::QueueConfig;
    use crate::queue::feedback::FeedbackInput;
    use crate::queue::model::NewJobRequest;
    use std::process::Command;
    use tempfile::tempdir;

    fn sample_env() -> ExportEnvironment {
        ExportEnvironment {
            crux_version: "0.2.6".to_string(),
            mode: "host_or_local".to_string(),
            os: "windows".to_string(),
            cpu_cores: 8,
            total_ram_mb: 16384,
            gpu_name: None,
            vram_total_mb: Some(4096),
            active_model: Some("qwen3:4b".to_string()),
            context_budget_tokens: 6144,
            enclosing_guard_cap: (6, 800),
            scanners: BTreeMap::new(),
        }
    }

    #[test]
    fn export_anonymizes_and_redacts_secrets_by_default() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("queue.db");
        let export_path = dir.path().join("exports").join("bundle.json");
        let qm = QueueManager::open(&db_path, QueueConfig::default()).unwrap();

        let ticket = qm
            .enqueue(&NewJobRequest {
                project_id: "acme-app-12345678".to_string(),
                actor: "alice".to_string(),
                project_name: "acme-app".to_string(),
                target: "apps/secret-svc/src/editor.tsx".to_string(),
                total_chunks: 2,
            })
            .unwrap()
            .ticket()
            .clone();

        let fake_token = format!("{}{}", "sk", "-1234567890abcdefghij");
        qm.record_feedback(&FeedbackInput {
            project_id: "acme-app-12345678".to_string(),
            job_id: Some(ticket.job_id),
            finding_id: "SEC-001".to_string(),
            model: Some("qwen3:4b".to_string()),
            actor: "alice".to_string(),
            verdict: "fp".to_string(),
            pattern_key: "ui-auth".to_string(),
            reason: format!("Leaked test token {fake_token} should be scrubbed"),
            scope: "project".to_string(),
        })
        .unwrap();

        let feedback = qm.list_feedback(None, 50).unwrap();
        let precision = qm.get_model_precision(None, None).unwrap();
        let jobs = qm.list_recent_jobs_telemetry(None, 25).unwrap();
        let redactor = Redactor::new(&[]).unwrap();

        let anon_bundle =
            build_bundle(true, false, sample_env(), precision.clone(), &feedback, &jobs, &redactor);
        write_bundle_safely(&export_path, dir.path(), &anon_bundle).unwrap();
        let raw = fs::read_to_string(&export_path).unwrap();
        let parsed: FeedbackExportBundle = serde_json::from_str(&raw).unwrap();

        assert_eq!(parsed.schema_version, 1);
        assert!(parsed.anonymized);
        assert_eq!(parsed.feedback[0].actor, "dev-01");
        assert_eq!(parsed.feedback[0].project_id, "proj-01");
        assert_eq!(parsed.recent_jobs[0].actor, "dev-01");
        assert_eq!(parsed.recent_jobs[0].project_id, "proj-01");
        assert_eq!(parsed.recent_jobs[0].target, "<path>/*.tsx");
        assert!(!raw.contains(&fake_token));
        assert!(parsed.feedback[0].reason.contains("[REDACTED:SECRET]"));
        assert!(!raw.contains("acme-app"));

        let named_bundle =
            build_bundle(true, true, sample_env(), precision, &feedback, &jobs, &redactor);
        assert!(!named_bundle.anonymized);
        assert_eq!(named_bundle.feedback[0].actor, "alice");
        assert!(!named_bundle.feedback[0].reason.contains(&fake_token));
        assert!(named_bundle.feedback[0].reason.contains("[REDACTED:SECRET]"));
    }

    #[test]
    fn export_blocks_tracked_git_repo_path() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(repo)
            .status()
            .unwrap();
        assert!(status.success());

        let out_inside_repo = repo.join("feedback-export.json");
        let bundle = build_bundle(
            false,
            false,
            sample_env(),
            Vec::new(),
            &[],
            &[],
            &Redactor::new(&[]).unwrap(),
        );
        let err = write_bundle_safely(&out_inside_repo, repo, &bundle).unwrap_err();
        assert!(
            err.to_string().contains("UE-06"),
            "expected UE-06 guard error, got: {err}"
        );
    }
}
