use std::path::PathBuf;

use anyhow::{bail, Result};
use owo_colors::OwoColorize;

use crate::cli::remote;
use crate::config::load_effective_for_root;
use crate::config::machine::resolve_client_token;
use crate::identity::{compute_project_id, resolve_actor};
use crate::providers::routing::{resolve_route, RoutingRole};
use crate::queue::feedback::FeedbackInput;
use crate::queue::QueueManager;
use crate::server::dto::FeedbackRequest;

pub struct FeedbackOptions {
    pub finding_id: Option<String>,
    pub verdict: Option<String>,
    pub reason: Option<String>,
    pub scope: String,
    pub job_id: Option<String>,
    pub pattern_key: Option<String>,
    pub model: Option<String>,
    pub list: bool,
    pub delete_id: Option<i64>,
    pub export: bool,
    pub merge_dir: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub include_names: bool,
    pub all: bool,
    pub quiet: bool,
    pub actor: Option<String>,
    pub root: Option<PathBuf>,
}

pub async fn execute(opts: FeedbackOptions) -> Result<()> {
    let (project_root, effective) = load_effective_for_root(opts.root)?;
    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(opts.actor.as_deref(), &project_root, &effective.project);
    let remote_url = effective
        .machine
        .server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(ref merge_dir) = opts.merge_dir {
        return crate::cli::feedback_merge::execute_merge(
            merge_dir,
            opts.out,
            &project_root,
            opts.quiet,
        );
    }

    if opts.export {
        return crate::cli::feedback_export::execute_export(
            crate::cli::feedback_export::ExportRequest {
                project_root: &project_root,
                project_id: &project_id,
                effective: &effective,
                remote_url,
                all: opts.all,
                out_path: opts.out,
                include_names: opts.include_names,
                quiet: opts.quiet,
            },
        )
        .await;
    }

    if opts.list {
        let entries = if let Some(server_url) = remote_url {
            let token = resolve_client_token(&effective.machine.server)?;
            remote::fetch_remote_feedback_list(
                server_url,
                &token,
                if opts.all { None } else { Some(&project_id) },
                opts.all,
                50,
            )
            .await?
        } else {
            let qm = QueueManager::open(&effective.db_path, effective.machine.queue.clone())?;
            qm.list_feedback(if opts.all { None } else { Some(&project_id) }, 50)?
        };
        if entries.is_empty() {
            if !opts.quiet {
                println!("No feedback entries saved.");
            }
            return Ok(());
        }
        if !opts.quiet {
            println!("{}", "CRUX Saved Feedback Memory".bold().cyan());
        }
        for e in entries {
            let model = e.model.as_deref().unwrap_or("unknown");
            if opts.quiet {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    e.id, e.verdict, e.scope, model, e.pattern_key, e.reason
                );
            } else {
                println!(
                    "  #{:<4} {:<7} | {:<7} | {:<18} | {:<16} | {}",
                    e.id, e.verdict, e.scope, model, e.pattern_key, e.reason
                );
            }
        }
        return Ok(());
    }

    if let Some(id) = opts.delete_id {
        if remote_url.is_some() && opts.all {
            bail!(
                "ACCESS_DENIED (UE-02): `--all` override for feedback deletion is only allowed locally on the Host machine."
            );
        }
        if let Some(server_url) = remote_url {
            let token = resolve_client_token(&effective.machine.server)?;
            remote::delete_remote_feedback(server_url, &token, id, &project_id, &actor.name)
                .await?;
        } else {
            let qm = QueueManager::open(&effective.db_path, effective.machine.queue.clone())?;
            let owner = if opts.all {
                None
            } else {
                Some((project_id.as_str(), actor.name.as_str()))
            };
            if !qm.delete_feedback(id, owner)? {
                bail!("Feedback entry #{id} not found or owned by another user.");
            }
        }
        if !opts.quiet {
            println!("{} #{id} deleted.", "CRUX Feedback Removed:".bold().green());
        } else {
            println!("{id}\tdeleted");
        }
        return Ok(());
    }

    let finding_id = opts
        .finding_id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Missing FINDING_ID. Usage: `crux feedback SEC-001 --verdict fp --reason \"...\"` (or `--list` / `--delete <ID>` / `--export`)"
            )
        })?;
    let verdict = opts.verdict.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        anyhow::anyhow!("Missing `--verdict` (expected `fp`, `valid`, or `wontfix`).")
    })?;
    let reason = opts.reason.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        anyhow::anyhow!("Missing `--reason`.")
    })?;

    let pattern_key = opts
        .pattern_key
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| finding_id.clone());

    let explicit_model = opts.model.filter(|s| !s.trim().is_empty());

    let id = if let Some(server_url) = remote_url {
        let token = resolve_client_token(&effective.machine.server)?;
        let resp = remote::submit_remote_feedback(
            server_url,
            &token,
            &FeedbackRequest {
                project_id: project_id.clone(),
                job_id: opts.job_id.clone(),
                finding_id: finding_id.clone(),
                model: explicit_model,
                actor: actor.name.clone(),
                verdict: verdict.clone(),
                pattern_key: pattern_key.clone(),
                reason: reason.clone(),
                scope: opts.scope.clone(),
            },
        )
        .await?;
        resp.id
    } else {
        let resolved_model = explicit_model.or_else(|| {
            resolve_route(&effective.machine, RoutingRole::Scan)
                .ok()
                .map(|r| r.config.model.clone())
        });
        let qm = QueueManager::open(&effective.db_path, effective.machine.queue.clone())?;
        qm.record_feedback(&FeedbackInput {
            project_id: project_id.clone(),
            job_id: opts.job_id.clone(),
            finding_id: finding_id.clone(),
            model: resolved_model,
            actor: actor.name.clone(),
            verdict: verdict.clone(),
            pattern_key: pattern_key.clone(),
            reason: reason.clone(),
            scope: opts.scope.clone(),
        })?
    };

    if !opts.quiet {
        println!(
            "{} #{id} ({}, scope={}) for `{}` — saved to team memory.",
            "CRUX Feedback Recorded:".bold().green(),
            verdict,
            opts.scope,
            finding_id
        );
    } else {
        println!("{id}\t{verdict}\t{finding_id}");
    }
    Ok(())
}
