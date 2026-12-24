pub mod feedback;
mod lifecycle;
pub mod model;
mod query;
pub mod sessions;
pub mod store;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use anyhow::{bail, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::config::machine::QueueConfig;
use crate::reporters::model::TokenStats;
use model::{CheckpointRecord, EnqueueOutcome, JobRecord, NewJobRequest, QueueTicket};
use store::{open_and_migrate, row_to_checkpoint, row_to_job};

const EST_SECS_PER_CHUNK: u64 = 15;
static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct QueueManager {
    conn: Mutex<Connection>,
    cfg: QueueConfig,
}

impl QueueManager {
    pub fn open(db_path: &Path, cfg: QueueConfig) -> Result<Self> {
        let conn = open_and_migrate(db_path)?;
        Ok(Self {
            conn: Mutex::new(conn),
            cfg,
        })
    }

    pub(crate) fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn cfg(&self) -> &QueueConfig {
        &self.cfg
    }

    pub fn show_actor_names(&self) -> bool {
        self.cfg.show_actor_names
    }

    pub fn enqueue(&self, req: &NewJobRequest) -> Result<EnqueueOutcome> {
        let _ = self.reclaim_timed_out_jobs();
        let _ = self.reclaim_stale_queued_jobs();
        let _ = self.prune_expired_jobs();

        let chunks = req.total_chunks.max(1);
        if chunks > self.cfg.max_chunks_per_job {
            bail!(
                "UE-03 Fairness Guard: job requires {} chunks, exceeding max_chunks_per_job ({}). Narrow scope or use `--diff`.",
                chunks,
                self.cfg.max_chunks_per_job
            );
        }

        // UE-07 Dedupe: return existing active job if (project_id, actor, target) matches.
        let existing: Option<JobRecord> = self
            .lock_conn()
            .query_row(
                "SELECT * FROM jobs
                 WHERE project_id = ?1 AND actor = ?2 AND target = ?3
                   AND status IN ('queued', 'running')
                 ORDER BY created_at ASC, rowid ASC
                 LIMIT 1",
                params![req.project_id, req.actor, req.target],
                row_to_job,
            )
            .optional()?;

        if let Some(job) = existing {
            let ticket = self.build_ticket(&job)?;
            return Ok(EnqueueOutcome::Deduplicated(ticket));
        }

        let now_ms = Utc::now().timestamp_millis();
        let job_id = generate_job_id(&req.project_id, &req.actor, &req.target, now_ms);

        self.lock_conn().execute(
            "INSERT INTO jobs (
                id, project_id, actor, project_name, target, status,
                current_step, total_chunks, completed_chunks, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'queued', 'queued', ?6, 0, ?7)",
            params![
                job_id,
                req.project_id,
                req.actor,
                req.project_name,
                req.target,
                chunks as i64,
                now_ms
            ],
        )?;

        let job = self
            .get_job(&job_id)?
            .expect("inserted job must be readable immediately");
        let ticket = self.build_ticket(&job)?;
        Ok(EnqueueOutcome::Enqueued(ticket))
    }

    pub fn save_checkpoint(
        &self,
        job_id: &str,
        chunk_index: usize,
        result_json: &str,
        step_label: &str,
    ) -> Result<()> {
        let now_ms = Utc::now().timestamp_millis();
        let conn = self.lock_conn();
        conn.execute(
            "INSERT OR REPLACE INTO checkpoints (job_id, chunk_index, result_json, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![job_id, chunk_index as i64, result_json, now_ms],
        )?;

        let completed: i64 = conn.query_row(
            "SELECT COUNT(*) FROM checkpoints WHERE job_id = ?1",
            params![job_id],
            |r| r.get(0),
        )?;
        conn.execute(
            "UPDATE jobs SET completed_chunks = ?1, current_step = ?2 WHERE id = ?3",
            params![completed, step_label, job_id],
        )?;
        Ok(())
    }

    pub fn set_current_step(&self, job_id: &str, step_label: &str) -> Result<()> {
        self.lock_conn().execute(
            "UPDATE jobs SET current_step = ?1 WHERE id = ?2 AND status = 'running'",
            params![step_label, job_id],
        )?;
        Ok(())
    }

    pub fn load_checkpoints(&self, job_id: &str) -> Result<Vec<CheckpointRecord>> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT job_id, chunk_index, result_json, created_at
             FROM checkpoints
             WHERE job_id = ?1
             ORDER BY chunk_index ASC",
        )?;
        let rows = stmt.query_map(params![job_id], row_to_checkpoint)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn record_token_usage(&self, job_id: &str, stats: &TokenStats) -> Result<()> {
        self.record_token_usage_with_model(job_id, stats, "")
    }

    pub fn record_token_usage_with_model(
        &self,
        job_id: &str,
        stats: &TokenStats,
        model: &str,
    ) -> Result<()> {
        self.lock_conn().execute(
            "UPDATE jobs
             SET raw_context_tokens = ?1,
                 prompt_tokens = ?2,
                 completion_tokens = ?3,
                 distill_saved_tokens = ?4,
                 provider_mode = ?5,
                 estimated_cloud_tokens_saved = ?6,
                 model = ?7
             WHERE id = ?8",
            params![
                stats.raw_context_tokens as i64,
                stats.prompt_tokens as i64,
                stats.completion_tokens as i64,
                stats.distill_saved_tokens as i64,
                stats.provider_mode,
                stats.estimated_cloud_tokens_saved as i64,
                model.trim(),
                job_id
            ],
        )?;
        Ok(())
    }

    fn build_ticket(&self, target_job: &JobRecord) -> Result<QueueTicket> {
        let active = self.list_queue(None, false)?;
        let mut position = 1usize;
        let mut ahead_actors = Vec::new();
        let mut ahead_chunks = 0usize;

        for item in &active {
            if item.id == target_job.id {
                break;
            }
            position += 1;
            ahead_chunks += item.total_chunks.saturating_sub(item.completed_chunks).max(1);
            let label = if self.cfg.show_actor_names || item.actor == target_job.actor {
                item.actor.clone()
            } else {
                "teammate".to_string()
            };
            ahead_actors.push(label);
        }

        Ok(QueueTicket {
            job_id: target_job.id.clone(),
            position,
            ahead_actors,
            estimated_wait_sec: (ahead_chunks as u64) * EST_SECS_PER_CHUNK,
            status: target_job.status,
        })
    }
}

fn generate_job_id(project_id: &str, actor: &str, target: &str, now_ms: i64) -> String {
    let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let seed = format!("{project_id}:{actor}:{target}:{now_ms}:{seq}");
    let digest = Sha256::digest(seed.as_bytes());
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}
