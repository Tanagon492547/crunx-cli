use anyhow::Result;
use rusqlite::{params, OptionalExtension};

use crate::queue::model::{ActorStatsRow, JobRecord, JobTelemetryRow, LeaderboardRow};
use crate::queue::store::row_to_job;
use crate::queue::QueueManager;

impl QueueManager {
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

    pub fn get_actor_stats(
        &self,
        project_scope: Option<&str>,
        actor: &str,
        since_ms: Option<i64>,
    ) -> Result<ActorStatsRow> {
        let min_ts = since_ms.unwrap_or(0);
        let conn = self.lock_conn();
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok(ActorStatsRow {
                actor: actor.to_string(),
                jobs_count: r.get::<_, i64>(0)?.max(0) as usize,
                raw_context_tokens: r.get::<_, i64>(1)?.max(0) as u64,
                prompt_tokens: r.get::<_, i64>(2)?.max(0) as u64,
                completion_tokens: r.get::<_, i64>(3)?.max(0) as u64,
                distill_saved_tokens: r.get::<_, i64>(4)?.max(0) as u64,
                estimated_cloud_tokens_saved: r.get::<_, i64>(5)?.max(0) as u64,
            })
        };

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
                map_row,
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
                map_row,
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

    pub fn list_recent_jobs_telemetry(
        &self,
        project_scope: Option<&str>,
        limit: usize,
    ) -> Result<Vec<JobTelemetryRow>> {
        let clamped = limit.clamp(1, 100) as i64;
        let conn = self.lock_conn();
        let sql = if project_scope.is_some() {
            "SELECT id, project_id, actor, target, status, current_step,
                    total_chunks, completed_chunks,
                    raw_context_tokens, prompt_tokens, completion_tokens,
                    distill_saved_tokens, provider_mode,
                    created_at, started_at, finished_at
             FROM jobs
             WHERE project_id = ?1
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?2"
        } else {
            "SELECT id, project_id, actor, target, status, current_step,
                    total_chunks, completed_chunks,
                    raw_context_tokens, prompt_tokens, completion_tokens,
                    distill_saved_tokens, provider_mode,
                    created_at, started_at, finished_at
             FROM jobs
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?1"
        };

        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok(JobTelemetryRow {
                id: r.get(0)?,
                project_id: r.get(1)?,
                actor: r.get(2)?,
                target: r.get(3)?,
                status: r.get(4)?,
                current_step: r.get(5)?,
                total_chunks: r.get::<_, i64>(6)?.max(0) as usize,
                completed_chunks: r.get::<_, i64>(7)?.max(0) as usize,
                raw_context_tokens: r.get::<_, i64>(8)?.max(0) as u64,
                prompt_tokens: r.get::<_, i64>(9)?.max(0) as u64,
                completion_tokens: r.get::<_, i64>(10)?.max(0) as u64,
                distill_saved_tokens: r.get::<_, i64>(11)?.max(0) as u64,
                provider_mode: r.get(12)?,
                created_at: r.get(13)?,
                started_at: r.get(14)?,
                finished_at: r.get(15)?,
            })
        };

        let rows = if let Some(pid) = project_scope {
            stmt.query_map(params![pid, clamped], map_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            stmt.query_map(params![clamped], map_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        Ok(rows)
    }
}
