use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use chrono::Utc;
use rusqlite::{params, OptionalExtension};

use crate::hardware::{PreflightDecision, ResourceGuard};
use crate::queue::model::{JobRecord, JobStatus};
use crate::queue::store::row_to_job;
use crate::queue::QueueManager;

const TURN_POLL_INTERVAL: Duration = Duration::from_millis(150);

impl QueueManager {
    /// Strict FIFO dequeue (`ORDER BY created_at ASC, rowid ASC`) gated by `ResourceGuard`.
    pub fn dequeue_next(&self, guard: &dyn ResourceGuard) -> Result<Option<JobRecord>> {
        let _ = self.reclaim_timed_out_jobs();

        let running: i64 = self.lock_conn().query_row(
            "SELECT COUNT(*) FROM jobs WHERE status = 'running'",
            [],
            |r| r.get(0),
        )?;
        // Run pre-flight resource checks OUTSIDE the SQLite lock.
        if !guard.check_preflight(running.max(0) as usize).is_allowed() {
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

    /// Waits strictly until **this specific `job_id`** reaches the head of the FIFO queue
    /// and live pre-flight resource checks pass, then atomically transitions it to `running`
    /// inside a `BEGIN IMMEDIATE` transaction so concurrent workers never steal another job's slot.
    pub async fn acquire_turn(
        &self,
        job_id: &str,
        guard: &dyn ResourceGuard,
        timeout: Duration,
    ) -> Result<()> {
        let mut deadline = Instant::now() + timeout;

        loop {
            let _ = self.reclaim_timed_out_jobs();
            let _ = self.reclaim_stale_queued_jobs();

            match self.peek_turn_state(job_id)? {
                PeekState::AlreadyRunning => return Ok(()),
                PeekState::Aborted(reason) => bail!("{reason}"),
                PeekState::HeadReady { running } => {
                    if running > 0 {
                        deadline = Instant::now() + timeout;
                    }
                    // Run dynamic RAM/VRAM pre-flight OUTSIDE SQLite locks.
                    match guard.check_preflight(running) {
                        PreflightDecision::Allow => {
                            match self.try_claim_turn_atomic(job_id, guard.max_concurrency())? {
                                TurnOutcome::Claimed => return Ok(()),
                                TurnOutcome::Aborted(reason) => bail!("{reason}"),
                                TurnOutcome::Waiting => {}
                            }
                        }
                        PreflightDecision::Defer { reason } => {
                            let _ = self.set_waiting_resources_step(job_id, &reason);
                            tracing::debug!(job_id = %job_id, reason = %reason, "Pre-flight guard deferred job");
                        }
                    }
                }
                PeekState::NotHead => {
                    if self.has_running_jobs() {
                        deadline = Instant::now() + timeout;
                    }
                }
            }

            if Instant::now() >= deadline {
                let _ = self.mark_failed(job_id, "queue_wait_timeout");
                bail!("Job '{job_id}' timed out waiting for its turn in the FIFO queue");
            }
            tokio::time::sleep(TURN_POLL_INTERVAL).await;
        }
    }

    fn has_running_jobs(&self) -> bool {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM jobs WHERE status = 'running')",
            [],
            |r| r.get::<_, bool>(0),
        )
        .unwrap_or(false)
    }

    fn peek_turn_state(&self, job_id: &str) -> Result<PeekState> {
        let conn = self.lock_conn();
        let status_opt: Option<String> = conn
            .query_row(
                "SELECT status FROM jobs WHERE id = ?1",
                params![job_id],
                |r| r.get(0),
            )
            .optional()?;

        let Some(status) = status_opt else {
            return Ok(PeekState::Aborted(format!("Job '{job_id}' not found in queue")));
        };
        match status.as_str() {
            "running" => return Ok(PeekState::AlreadyRunning),
            "cancelled" | "failed" | "completed" => {
                return Ok(PeekState::Aborted(format!(
                    "Job '{job_id}' is already '{status}' while waiting in queue"
                )));
            }
            _ => {}
        }

        let head_id: Option<String> = conn
            .query_row(
                "SELECT id FROM jobs WHERE status = 'queued'
                 ORDER BY created_at ASC, rowid ASC
                 LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;

        if head_id.as_deref() != Some(job_id) {
            return Ok(PeekState::NotHead);
        }

        let running: i64 = conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE status = 'running'",
            [],
            |r| r.get(0),
        )?;
        Ok(PeekState::HeadReady {
            running: running.max(0) as usize,
        })
    }

    fn set_waiting_resources_step(&self, job_id: &str, reason: &str) -> Result<()> {
        let short_reason: String = reason.chars().take(96).collect();
        let step = format!("waiting_resources ({short_reason})");
        self.lock_conn().execute(
            "UPDATE jobs
             SET current_step = ?1
             WHERE id = ?2 AND status = 'queued' AND current_step != ?1",
            params![step, job_id],
        )?;
        Ok(())
    }

    pub fn mark_running_step(&self, job_id: &str, step_label: &str) -> Result<()> {
        let now_ms = Utc::now().timestamp_millis();
        self.lock_conn().execute(
            "UPDATE jobs
             SET status = 'running', current_step = ?1, started_at = COALESCE(started_at, ?2)
             WHERE id = ?3 AND status IN ('queued', 'running')",
            params![step_label, now_ms, job_id],
        )?;
        Ok(())
    }

    fn try_claim_turn_atomic(&self, job_id: &str, max_concurrency: usize) -> Result<TurnOutcome> {
        let conn = self.lock_conn();
        conn.execute_batch("BEGIN IMMEDIATE")?;

        let result = (|| -> Result<TurnOutcome> {
            let status_opt: Option<String> = conn
                .query_row(
                    "SELECT status FROM jobs WHERE id = ?1",
                    params![job_id],
                    |r| r.get(0),
                )
                .optional()?;

            let Some(status) = status_opt else {
                return Ok(TurnOutcome::Aborted(format!("Job '{job_id}' not found in queue")));
            };
            match status.as_str() {
                "running" => return Ok(TurnOutcome::Claimed),
                "cancelled" | "failed" | "completed" => {
                    return Ok(TurnOutcome::Aborted(format!(
                        "Job '{job_id}' is already '{status}' while waiting in queue"
                    )));
                }
                _ => {}
            }

            let running: i64 = conn.query_row(
                "SELECT COUNT(*) FROM jobs WHERE status = 'running'",
                [],
                |r| r.get(0),
            )?;
            if running.max(0) as usize >= max_concurrency {
                return Ok(TurnOutcome::Waiting);
            }

            let head_id: Option<String> = conn
                .query_row(
                    "SELECT id FROM jobs WHERE status = 'queued'
                     ORDER BY created_at ASC, rowid ASC
                     LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;

            if head_id.as_deref() == Some(job_id) {
                let now_ms = Utc::now().timestamp_millis();
                let updated = conn.execute(
                    "UPDATE jobs
                     SET status = 'running', current_step = 'running', started_at = COALESCE(started_at, ?1)
                     WHERE id = ?2 AND status = 'queued'",
                    params![now_ms, job_id],
                )?;
                if updated > 0 {
                    return Ok(TurnOutcome::Claimed);
                }
            }

            Ok(TurnOutcome::Waiting)
        })();

        match result {
            Ok(outcome) => {
                let _ = conn.execute_batch("COMMIT");
                Ok(outcome)
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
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

    pub fn reclaim_timed_out_jobs(&self) -> Result<usize> {
        let cutoff_ms = Utc::now().timestamp_millis() - (self.cfg().job_timeout_sec as i64 * 1000);
        let now_ms = Utc::now().timestamp_millis();
        let affected = self.lock_conn().execute(
            "UPDATE jobs
             SET status = 'failed', current_step = 'timed_out', finished_at = ?1
             WHERE status = 'running'
               AND started_at IS NOT NULL
               AND COALESCE(
                     (SELECT MAX(c.created_at) FROM checkpoints c WHERE c.job_id = jobs.id),
                     started_at
                   ) < ?2",
            params![now_ms, cutoff_ms],
        )?;
        Ok(affected)
    }

    /// Reclaims `queued` jobs abandoned past `job_timeout_sec` ONLY when no other job is actively running,
    /// so teammates waiting behind a long legitimate scan are never falsely marked `queued_stale`.
    pub fn reclaim_stale_queued_jobs(&self) -> Result<usize> {
        let cutoff_ms = Utc::now().timestamp_millis() - (self.cfg().job_timeout_sec as i64 * 1000);
        let now_ms = Utc::now().timestamp_millis();
        let affected = self.lock_conn().execute(
            "UPDATE jobs
             SET status = 'failed', current_step = 'queued_stale', finished_at = ?1
             WHERE status = 'queued'
               AND created_at < ?2
               AND NOT EXISTS (SELECT 1 FROM jobs r WHERE r.status = 'running')",
            params![now_ms, cutoff_ms],
        )?;
        Ok(affected)
    }

    /// Clears stranded `queued`/`running` jobs when the standalone Team Daemon restarts.
    pub fn fail_all_active(&self, reason: &str) -> Result<usize> {
        let now_ms = Utc::now().timestamp_millis();
        let affected = self.lock_conn().execute(
            "UPDATE jobs
             SET status = 'failed', current_step = ?1, finished_at = ?2
             WHERE status IN ('queued', 'running')",
            params![reason, now_ms],
        )?;
        Ok(affected)
    }

    pub fn prune_expired_jobs(&self) -> Result<usize> {
        if self.cfg().retention_days == 0 {
            return Ok(0);
        }
        let cutoff_ms =
            Utc::now().timestamp_millis() - (i64::from(self.cfg().retention_days) * 86_400 * 1000);
        let affected = self.lock_conn().execute(
            "DELETE FROM jobs
             WHERE status IN ('completed', 'failed', 'cancelled')
               AND finished_at IS NOT NULL AND finished_at < ?1",
            params![cutoff_ms],
        )?;
        Ok(affected)
    }
}

enum PeekState {
    AlreadyRunning,
    NotHead,
    HeadReady { running: usize },
    Aborted(String),
}

enum TurnOutcome {
    Claimed,
    Waiting,
    Aborted(String),
}
