use std::path::PathBuf;

use anyhow::Result;
use owo_colors::OwoColorize;

use crate::cli::remote;
use crate::config::load_effective_for_root;
use crate::config::machine::resolve_client_token;
use crate::identity::{compute_project_id, resolve_actor};
use crate::queue::feedback::FeedbackInput;
use crate::queue::QueueManager;
use crate::server::dto::FeedbackRequest;

pub struct FeedbackOptions {
    pub finding_id: String,
    pub verdict: String,
    pub reason: String,
    pub scope: String,
    pub job_id: Option<String>,
    pub pattern_key: Option<String>,
    pub model: Option<String>,
    pub quiet: bool,
    pub actor: Option<String>,
    pub root: Option<PathBuf>,
}

pub async fn execute(opts: FeedbackOptions) -> Result<()> {
    let (project_root, effective) = load_effective_for_root(opts.root)?;
    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(opts.actor.as_deref(), &project_root, &effective.project);
    let pattern_key = opts
        .pattern_key
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| opts.finding_id.clone());

    let id = if let Some(ref server_url) = effective.machine.server_url {
        let token = resolve_client_token(&effective.machine.server)?;
        let resp = remote::submit_remote_feedback(
            server_url,
            &token,
            &FeedbackRequest {
                project_id: project_id.clone(),
                job_id: opts.job_id.clone(),
                finding_id: opts.finding_id.clone(),
                model: opts.model.clone(),
                actor: actor.name.clone(),
                verdict: opts.verdict.clone(),
                pattern_key: pattern_key.clone(),
                reason: opts.reason.clone(),
                scope: opts.scope.clone(),
            },
        )
        .await?;
        resp.id
    } else {
        let qm = QueueManager::open(&effective.db_path, effective.machine.queue.clone())?;
        qm.record_feedback(&FeedbackInput {
            project_id: project_id.clone(),
            job_id: opts.job_id.clone(),
            finding_id: opts.finding_id.clone(),
            model: opts.model.clone(),
            actor: actor.name.clone(),
            verdict: opts.verdict.clone(),
            pattern_key: pattern_key.clone(),
            reason: opts.reason.clone(),
            scope: opts.scope.clone(),
        })?
    };

    if !opts.quiet {
        println!(
            "{} #{id} ({}, scope={}) for `{}` — saved to team memory.",
            "CRUX Feedback Recorded:".bold().green(),
            opts.verdict,
            opts.scope,
            opts.finding_id
        );
    } else {
        println!("{id}\t{}\t{}", opts.verdict, opts.finding_id);
    }
    Ok(())
}
