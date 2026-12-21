use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::{
    default_machine_config_path, load_machine_config, load_project_config, merge_configs,
    EffectiveConfig,
};
use crate::hardware::scanner::scan_hardware_default;
use crate::identity::{compute_project_id, resolve_actor};
use crate::queue::model::JobRecord;
use crate::queue::QueueManager;

fn load_context(root: Option<PathBuf>) -> Result<(PathBuf, EffectiveConfig, String)> {
    let project_root = match root {
        Some(path) => path,
        None => std::env::current_dir().context("Unable to determine current directory")?,
    };
    let machine_cfg = load_machine_config(&default_machine_config_path()?)?;
    let project_cfg = load_project_config(&project_root)?;
    let hw = scan_hardware_default();
    let effective = merge_configs(machine_cfg, project_cfg, &hw)?;
    let project_id = compute_project_id(&project_root);
    Ok((project_root, effective, project_id))
}

pub fn execute_queue(all: bool, quiet: bool, actor_override: Option<String>, root: Option<PathBuf>) -> Result<()> {
    let (project_root, effective, project_id) = load_context(root)?;
    let current_actor = resolve_actor(actor_override.as_deref(), &project_root, &effective.project);
    let qm = QueueManager::open(&effective.db_path, effective.machine.queue.clone())?;
    let _ = qm.reclaim_timed_out_jobs();

    let scope = if all { None } else { Some(project_id.as_str()) };
    let jobs = qm.list_queue(scope, false)?;

    if quiet {
        for job in &jobs {
            println!("{}\t{}\t{}\t{}", job.id, job.status, job.project_id, job.target);
        }
        return Ok(());
    }

    let header = if all {
        "CRUX FIFO Queue (All Projects)".to_string()
    } else {
        format!("CRUX FIFO Queue ({project_id})")
    };
    println!("{}", header.bold().cyan());

    if jobs.is_empty() {
        println!("  Queue is empty.");
        return Ok(());
    }

    for (idx, job) in jobs.iter().enumerate() {
        let actor_label = if qm.show_actor_names() || job.actor == current_actor.name {
            job.actor.as_str()
        } else {
            "teammate"
        };
        println!(
            "  #{:<2} [{}] {:<8} | {:<14} | {:<20} | {}/{} chunks ({})",
            idx + 1,
            job.status,
            job.id,
            actor_label,
            job.target,
            job.completed_chunks,
            job.total_chunks,
            job.current_step
        );
    }

    Ok(())
}

pub fn execute_status(job_id: Option<String>, root: Option<PathBuf>) -> Result<()> {
    let (_project_root, effective, project_id) = load_context(root)?;
    let qm = QueueManager::open(&effective.db_path, effective.machine.queue.clone())?;

    let job = match job_id {
        Some(ref id) => qm.get_job(id)?,
        None => qm.latest_job_for_project(&project_id)?,
    };

    let Some(job) = job else {
        println!("No matching job found for project '{project_id}'.");
        return Ok(());
    };

    print_job_detail(&job);
    Ok(())
}

pub fn execute_cancel(job_id: String, root: Option<PathBuf>) -> Result<()> {
    let (_project_root, effective, project_id) = load_context(root)?;
    let qm = QueueManager::open(&effective.db_path, effective.machine.queue.clone())?;

    if qm.cancel_job(&job_id, Some(&project_id))? {
        println!("Cancelled job '{}' in project '{}'.", job_id, project_id);
        Ok(())
    } else {
        bail!(
            "Unable to cancel job '{}' in project '{}' (not found, already finished, or belongs to another project).",
            job_id,
            project_id
        )
    }
}

fn print_job_detail(job: &JobRecord) {
    println!("{}", format!("CRUX Job Status — {}", job.id).bold().cyan());
    println!("  Project  : {} ({})", job.project_name, job.project_id);
    println!("  Actor    : {}", job.actor);
    println!("  Target   : {}", job.target);
    println!("  Status   : {}", job.status);
    println!("  Step     : {}", job.current_step);
    println!("  Progress : {}/{} chunks", job.completed_chunks, job.total_chunks);
    if let Some(ref report) = job.report_path {
        println!("  Report   : {}", report);
    }
}
