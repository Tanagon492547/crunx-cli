use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::cli::ScanFocus;
use crate::config::EffectiveConfig;
use crate::core::distiller::DistilledBrief;
use crate::core::drift::{DriftStatus, StateDriftReport};
use crate::core::graph::DependencyGraph;
use crate::core::orchestrator::MicroTaskPlan;
use crate::providers::routing::{resolve_route, RoutingRole};
use crate::reporters::fs_guard::ensure_safe_reports_dir;

#[derive(Debug, Clone, Serialize)]
pub struct DryRunPreview {
    pub files_count: usize,
    pub micro_tasks_count: usize,
    pub total_tokens_est: usize,
    pub context_budget_tokens: usize,
    pub route: String,
    pub provider: String,
    pub model: String,
    pub is_cloud_provider: bool,
}

#[derive(Debug, Clone)]
pub enum GuardrailDecision {
    Allow,
    Block {
        code: &'static str,
        reason: String,
        guidance: String,
    },
    ConfirmationRequired {
        codes: Vec<&'static str>,
        dry_run_token: String,
        dry_run: DryRunPreview,
        nearby_git_repos: Vec<String>,
        guidance: String,
    },
}

pub struct GuardrailInput<'a> {
    pub project_root: &'a Path,
    pub project_id: &'a str,
    pub target: Option<&'a str>,
    pub diff: bool,
    pub focus: ScanFocus,
    pub route: RoutingRole,
    pub ephemeral: bool,
    pub confirmed: bool,
    pub dry_run_token: Option<&'a str>,
    pub effective: &'a EffectiveConfig,
    pub brief: &'a DistilledBrief,
    pub drift: &'a StateDriftReport,
    pub graph: &'a DependencyGraph,
    pub plan: &'a [MicroTaskPlan],
}

/// Layer 1 pre-check: validates target stays strictly inside `canonical_root` (UE-02)
/// before touching the filesystem or building a dependency graph.
pub fn validate_target_within_root(project_root: &Path, target: Option<&str>) -> Result<(), Value> {
    let Some(raw) = target.filter(|s| !s.trim().is_empty()) else {
        return Ok(());
    };
    let canonical_root = match fs::canonicalize(project_root) {
        Ok(p) => p,
        Err(e) => {
            return Err(json!({
                "status": "ACCESS_DENIED",
                "code": "UE-02",
                "reason": format!("Invalid project root: {e}"),
                "guidance": "Restart CRUX MCP with a valid `--root` project directory."
            }));
        }
    };

    let candidate = {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            p
        } else {
            canonical_root.join(p)
        }
    };

    let Ok(canon_target) = fs::canonicalize(&candidate) else {
        // Also catch obvious parent-escape strings even if non-existent.
        if raw.contains("..") {
            return Err(json!({
                "status": "ACCESS_DENIED",
                "code": "UE-02",
                "reason": format!("Target '{raw}' attempts to traverse outside project root."),
                "guidance": "Provide a path inside the active project root."
            }));
        }
        return Err(json!({
            "status": "ERROR",
            "code": "TARGET_NOT_FOUND",
            "reason": format!("Target path '{raw}' was not found inside the project root."),
            "guidance": "Verify the relative file or directory path and retry."
        }));
    };

    if !canon_target.starts_with(&canonical_root) {
        return Err(json!({
            "status": "ACCESS_DENIED",
            "code": "UE-02",
            "reason": format!("Target '{raw}' resolves outside locked project root."),
            "guidance": "Cross-project reads are blocked. Open a separate MCP session rooted in that project."
        }));
    }

    Ok(())
}

/// Evaluates 3-Layer MCP Guardrails (UE-01..UE-06).
/// Normal safe scans return `Allow` immediately; risky conditions return `CONFIRMATION_REQUIRED`.
pub fn evaluate_start_scan_guardrails(input: &GuardrailInput<'_>) -> GuardrailDecision {
    // Layer 1 (UE-06): Hard-block unignored reports_dir inside a Git working tree.
    if !input.ephemeral {
        if let Err(err) = ensure_safe_reports_dir(&input.effective.reports_dir, input.project_root) {
            return GuardrailDecision::Block {
                code: "UE-06",
                reason: err.to_string(),
                guidance: "Move `reports_dir` outside the Git repo (default `~/.crux/reports`) or add it to `.gitignore`."
                    .to_string(),
            };
        }
    }

    let resolved = match resolve_route(&input.effective.machine, input.route) {
        Ok(r) => r,
        Err(err) => {
            return GuardrailDecision::Block {
                code: "CONFIG_ERROR",
                reason: err.to_string(),
                guidance: "Fix `[routing]` or `[providers]` in `~/.crux/config.toml` and verify with `crux doctor`."
                    .to_string(),
            };
        }
    };
    let is_cloud = resolved.is_cloud;
    let total_tokens_est = input.brief.estimated_tokens + input.graph.total_code_tokens;
    let dry_run = DryRunPreview {
        files_count: input.graph.nodes.len(),
        micro_tasks_count: input.plan.len(),
        total_tokens_est,
        context_budget_tokens: input.effective.machine.budget.default_context_tokens,
        route: input.route.as_str().to_string(),
        provider: resolved.provider_name.to_string(),
        model: resolved.config.model.clone(),
        is_cloud_provider: is_cloud,
    };

    let mut codes: Vec<&'static str> = Vec::new();
    let mut questions: Vec<String> = Vec::new();
    let mut nearby_git_repos: Vec<String> = Vec::new();

    // UE-01: Missing `.git` in root (e.g. opened at `/opt/projects`)
    if !input.project_root.join(".git").exists() {
        nearby_git_repos = find_nearby_git_repos(input.project_root);
        codes.push("UE-01");
        if nearby_git_repos.is_empty() {
            questions.push(
                "This folder has no `.git` repository — confirm you want to scan this directory."
                    .to_string(),
            );
        } else {
            questions.push(format!(
                "No `.git` found here; nearby Git repos detected: [{}]. Confirm scanning here or pick a repo.",
                nearby_git_repos.join(", ")
            ));
        }
    }

    // UE-03: Oversized scan exceeding confirm_chunks_threshold or max_chunks_per_job
    let threshold = input.effective.machine.mcp.confirm_chunks_threshold;
    let max_chunks = input.effective.machine.queue.max_chunks_per_job;
    if input.plan.len() > max_chunks {
        return GuardrailDecision::Block {
            code: "UE-03",
            reason: format!(
                "Scan scope requires {} micro-tasks, exceeding max_chunks_per_job ({}).",
                input.plan.len(),
                max_chunks
            ),
            guidance: "Narrow the `target` folder or pass `diff: true` so the scan stays within queue limits."
                .to_string(),
        };
    }
    if input.plan.len() > threshold {
        codes.push("UE-03");
        questions.push(format!(
            "Scope spans {} files ({} micro-tasks, ~{} tokens) — confirm full scan or narrow via `diff: true`.",
            dry_run.files_count, dry_run.micro_tasks_count, dry_run.total_tokens_est
        ));
    }

    // UE-04: Cloud provider cost gate
    if is_cloud && input.effective.machine.mcp.confirm_on_cloud_provider {
        codes.push("UE-04");
        questions.push(format!(
            "Routing uses Cloud provider '{}' (model `{}`, ~{} tokens) — confirm paid API usage.",
            dry_run.provider, dry_run.model, dry_run.total_tokens_est
        ));
    }

    // UE-05: Stale state_files drift gate
    if let DriftStatus::Stale { days_behind } = input.drift.status {
        if !input.diff {
            codes.push("UE-05");
            questions.push(format!(
                "Project state docs lag {days_behind} day(s) behind git log — confirm or retry with `diff: true`."
            ));
        }
    }

    if codes.is_empty() {
        return GuardrailDecision::Allow;
    }

    let expected_token = compute_dry_run_token(
        input.project_id,
        input.target.unwrap_or("."),
        input.diff,
        input.focus,
        input.route,
    );

    if input.confirmed && input.dry_run_token == Some(expected_token.as_str()) {
        return GuardrailDecision::Allow;
    }

    GuardrailDecision::ConfirmationRequired {
        codes,
        dry_run_token: expected_token,
        dry_run,
        nearby_git_repos,
        guidance: questions.join(" "),
    }
}

pub fn compute_dry_run_token(
    project_id: &str,
    target: &str,
    diff: bool,
    focus: ScanFocus,
    route: RoutingRole,
) -> String {
    let seed = format!("{project_id}|{target}|{diff}|{focus:?}|{}", route.as_str());
    let digest = Sha256::digest(seed.as_bytes());
    format!(
        "dry_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    )
}

pub fn find_nearby_git_repos(dir: &Path) -> Vec<String> {
    let mut repos = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return repos;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.join(".git").exists() {
            if let Some(name) = path.file_name() {
                repos.push(name.to_string_lossy().into_owned());
            }
        }
    }
    repos.sort();
    repos.truncate(10);
    repos
}
