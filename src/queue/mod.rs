pub mod model;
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
use crate::hardware::ResourceGuard;
use crate::reporters::model::TokenStats;
use model::{
    ActorStatsRow, CheckpointRecord, EnqueueOutcome, JobRecord, JobStatus, LeaderboardRow,
    NewJobRequest, QueueTicket,
};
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

    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn show_actor_names(&self) -> bool {
        self.cfg.show_actor_names
    }

    pub fn enqueue(&self, req: &NewJobRequest) -> Result<EnqueueOutcome> {
        let _ = self.reclaim_timed_out_jobs();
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

    /// Strict FIFO dequeue (`ORDER BY created_at ASC, rowid ASC`) gated by `ResourceGuard`.
    pub fn dequeue_next(&self, guard: &dyn ResourceGuard) -> Result<Option<JobRecord>> {
        let _ = self.reclaim_timed_out_jobs();

        let running: i64 = self.lock_conn().query_row(
            "SELECT COUNT(*) FROM jobs WHERE status = 'running'",
            [],
            |r| r.get(0),
        )?;
        if !guard.can_accept(running.max(0) as usize) {
            return Ok(None);
        }

        let next: Option<JobRecord> = self
            .lock_conn()
            .query_row(
                "SELECT * FROM jobs WHERE status = 'queued'
                 ORDER BY created_at ASC, rowid ASC
                 LIMIT 1",
                [],
                row_to_job,
            )
            .optional()?;

        let Some(mut job) = next else {
            return Ok(None);
        };

        let now_ms = Utc::now().timestamp_millis();
        self.lock_conn().execute(
            "UPDATE jobs
             SET status = 'running', current_step = 'running', started_at = COALESCE(started_at, ?1)
             WHERE id = ?2",
            params![now_ms, job.id],
        )?;
        job.status = JobStatus::Running;
        job.current_step = "running".to_string();
        job.started_at = Some(job.started_at.unwrap_or(now_ms));

        Ok(Some(job))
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

    pub fn mark_completed(&self, job_id: &str, report_path: Option<&str>) -> Result<()> {
        let now_ms = Utc::now().timestamp_millis();
        self.lock_conn().execute(
            "UPDATE jobs
             SET status = 'completed', current_step = 'done', report_path = ?1, finished_at = ?2
             WHERE id = ?3",
            params![report_path, now_ms, job_id],
        )?;
        Ok(())
    }

    pub fn record_token_usage(&self, job_id: &str, stats: &TokenStats) -> Result<()> {
        self.lock_conn().execute(
            "UPDATE jobs
             SET raw_context_tokens = ?1,
                 prompt_tokens = ?2,
                 completion_tokens = ?3,
                 distill_saved_tokens = ?4,
                 provider_mode = ?5,
                 estimated_cloud_tokens_saved = ?6
             WHERE id = ?7",
            params![
                stats.raw_context_tokens as i64,
                stats.prompt_tokens as i64,
                stats.completion_tokens as i64,
                stats.distill_saved_tokens as i64,
                stats.provider_mode,
                stats.estimated_cloud_tokens_saved as i64,
                job_id
            ],
        )?;
        Ok(())
    }

    pub fn get_actor_stats(
        &self,
        project_scope: Option<&str>,
        actor: &str,
        since_ms: Option<i64>,
    ) -> Result<ActorStatsRow> {
        let min_ts = since_ms.unwrap_or(0);
        let conn = self.lock_conn();
        let row = match project_scope {
            Some(pid) => conn.query_row(
                "SELECT COUNT(*),
                        COALESCE(SUM(raw_context_tokens), 0),
                        COALESCE(SUM(prompt_tokens), 0),
                        COALESCE(SUM(completion_tokens), 0),
                        COALESCE(SUM(distill_saved_tokens), 0),
                        COALESCE(SUM(estimated_cloud_tokens_saved), 0)
                 FROM jobs
                 WHERE project_id = ?1 AND actor = ?2 AND status = 'completed' AND created_at >= ?3",
                params![pid, actor, min_ts],
                |r| {
                    Ok(ActorStatsRow {
                        actor: actor.to_string(),
                        jobs_count: r.get::<_, i64>(0)?.max(0) as usize,
                        raw_context_tokens: r.get::<_, i64>(1)?.max(0) as u64,
                        prompt_tokens: r.get::<_, i64>(2)?.max(0) as u64,
                        completion_tokens: r.get::<_, i64>(3)?.max(0) as u64,
                        distill_saved_tokens: r.get::<_, i64>(4)?.max(0) as u64,
                        estimated_cloud_tokens_saved: r.get::<_, i64>(5)?.max(0) as u64,
                    })
                },
            )?,
            None => conn.query_row(
                "SELECT COUNT(*),
                        COALESCE(SUM(raw_context_tokens), 0),
                        COALESCE(SUM(prompt_tokens), 0),
                        COALESCE(SUM(completion_tokens), 0),
                        COALESCE(SUM(distill_saved_tokens), 0),
                        COALESCE(SUM(estimated_cloud_tokens_saved), 0)
                 FROM jobs
                 WHERE actor = ?1 AND status = 'completed' AND created_at >= ?2",
                params![actor, min_ts],
                |r| {
                    Ok(ActorStatsRow {
                        actor: actor.to_string(),
                        jobs_count: r.get::<_, i64>(0)?.max(0) as usize,
                        raw_context_tokens: r.get::<_, i64>(1)?.max(0) as u64,
                        prompt_tokens: r.get::<_, i64>(2)?.max(0) as u64,
                        completion_tokens: r.get::<_, i64>(3)?.max(0) as u64,
                        distill_saved_tokens: r.get::<_, i64>(4)?.max(0) as u64,
                        estimated_cloud_tokens_saved: r.get::<_, i64>(5)?.max(0) as u64,
                    })
                },
            )?,
        };
        Ok(row)
    }

    pub fn get_leaderboard(
        &self,
        project_scope: Option<&str>,
        since_ms: Option<i64>,
    ) -> Result<Vec<LeaderboardRow>> {
        let min_ts = since_ms.unwrap_or(0);
        let conn = self.lock_conn();
        let sql = if project_scope.is_some() {
            "SELECT actor,
                    COUNT(*),
                    COALESCE(SUM(raw_context_tokens), 0),
                    COALESCE(SUM(prompt_tokens), 0),
                    COALESCE(SUM(completion_tokens), 0),
                    COALESCE(SUM(distill_saved_tokens), 0),
                    COALESCE(SUM(estimated_cloud_tokens_saved), 0)
             FROM jobs
             WHERE project_id = ?1 AND status = 'completed' AND created_at >= ?2
             GROUP BY actor
             ORDER BY SUM(estimated_cloud_tokens_saved) DESC, SUM(distill_saved_tokens) DESC"
        } else {
            "SELECT actor,
                    COUNT(*),
                    COALESCE(SUM(raw_context_tokens), 0),
                    COALESCE(SUM(prompt_tokens), 0),
                    COALESCE(SUM(completion_tokens), 0),
                    COALESCE(SUM(distill_saved_tokens), 0),
                    COALESCE(SUM(estimated_cloud_tokens_saved), 0)
             FROM jobs
             WHERE status = 'completed' AND created_at >= ?1
             GROUP BY actor
             ORDER BY SUM(estimated_cloud_tokens_saved) DESC, SUM(distill_saved_tokens) DESC"
        };

        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok(LeaderboardRow {
                actor: r.get(0)?,
                jobs_count: r.get::<_, i64>(1)?.max(0) as usize,
                raw_context_tokens: r.get::<_, i64>(2)?.max(0) as u64,
                prompt_tokens: r.get::<_, i64>(3)?.max(0) as u64,
                completion_tokens: r.get::<_, i64>(4)?.max(0) as u64,
                distill_saved_tokens: r.get::<_, i64>(5)?.max(0) as u64,
                estimated_cloud_tokens_saved: r.get::<_, i64>(6)?.max(0) as u64,
            })
        };

        let rows = if let Some(pid) = project_scope {
            stmt.query_map(params![pid, min_ts], map_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            stmt.query_map(params![min_ts], map_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        Ok(rows)
    }

    pub fn mark_failed(&self, job_id: &str, reason: &str) -> Result<()> {
        let now_ms = Utc::now().timestamp_millis();
        self.lock_conn().execute(
            "UPDATE jobs
             SET status = 'failed', current_step = ?1, finished_at = ?2
             WHERE id = ?3",
            params![reason, now_ms, job_id],
        )?;
        Ok(())
    }

    pub fn cancel_job(&self, job_id: &str, project_scope: Option<&str>) -> Result<bool> {
        let now_ms = Utc::now().timestamp_millis();
        let conn = self.lock_conn();
        let affected = match project_scope {
            Some(pid) => conn.execute(
                "UPDATE jobs
                 SET status = 'cancelled', current_step = 'cancelled', finished_at = ?1
                 WHERE id = ?2 AND project_id = ?3 AND status IN ('queued', 'running')",
                params![now_ms, job_id, pid],
            )?,
            None => conn.execute(
                "UPDATE jobs
                 SET status = 'cancelled', current_step = 'cancelled', finished_at = ?1
                 WHERE id = ?2 AND status IN ('queued', 'running')",
                params![now_ms, job_id],
            )?,
        };
        Ok(affected > 0)
    }

    pub fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>> {
        let job = self
            .lock_conn()
            .query_row("SELECT * FROM jobs WHERE id = ?1", params![job_id], row_to_job)
            .optional()?;
        Ok(job)
    }

    pub fn latest_job_for_project(&self, project_id: &str) -> Result<Option<JobRecord>> {
        let job = self
            .lock_conn()
            .query_row(
                "SELECT * FROM jobs WHERE project_id = ?1
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT 1",
                params![project_id],
                row_to_job,
            )
            .optional()?;
        Ok(job)
    }

    pub fn list_queue(
        &self,
        project_scope: Option<&str>,
        include_finished: bool,
    ) -> Result<Vec<JobRecord>> {
        let sql = match (project_scope.is_some(), include_finished) {
            (true, false) => {
                "SELECT * FROM jobs WHERE project_id = ?1 AND status IN ('queued', 'running')
                 ORDER BY created_at ASC, rowid ASC"
            }
            (true, true) => {
                "SELECT * FROM jobs WHERE project_id = ?1
                 ORDER BY created_at DESC, rowid DESC LIMIT 25"
            }
            (false, false) => {
                "SELECT * FROM jobs WHERE status IN ('queued', 'running')
                 ORDER BY created_at ASC, rowid ASC"
            }
            (false, true) => {
                "SELECT * FROM jobs ORDER BY created_at DESC, rowid DESC LIMIT 25"
            }
        };

        let conn = self.lock_conn();
        let mut stmt = conn.prepare(sql)?;
        let jobs = if let Some(pid) = project_scope {
            stmt.query_map(params![pid], row_to_job)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            stmt.query_map([], row_to_job)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        Ok(jobs)
    }

    pub fn reclaim_timed_out_jobs(&self) -> Result<usize> {
        let cutoff_ms = Utc::now().timestamp_millis() - (self.cfg.job_timeout_sec as i64 * 1000);
        let now_ms = Utc::now().timestamp_millis();
        let affected = self.lock_conn().execute(
            "UPDATE jobs
             SET status = 'failed', current_step = 'timed_out', finished_at = ?1
             WHERE status = 'running' AND started_at IS NOT NULL AND started_at < ?2",
            params![now_ms, cutoff_ms],
        )?;
        Ok(affected)
    }

    pub fn prune_expired_jobs(&self) -> Result<usize> {
        if self.cfg.retention_days == 0 {
            return Ok(0);
        }
        let cutoff_ms =
            Utc::now().timestamp_millis() - (i64::from(self.cfg.retention_days) * 86_400 * 1000);
        let affected = self.lock_conn().execute(
            "DELETE FROM jobs
             WHERE status IN ('completed', 'failed', 'cancelled')
               AND finished_at IS NOT NULL AND finished_at < ?1",
            params![cutoff_ms],
        )?;
        Ok(affected)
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
