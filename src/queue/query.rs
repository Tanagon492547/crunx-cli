use anyhow::Result;
use rusqlite::{params, OptionalExtension};

use crate::queue::model::{
    ActorStatsRow, JobRecord, JobTelemetryRow, LeaderboardRow, ModelBenchmarkRow,
};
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

    pub fn get_model_benchmarks(
        &self,
        project_scope: Option<&str>,
        since_ms: Option<i64>,
    ) -> Result<Vec<ModelBenchmarkRow>> {
        use std::collections::HashMap;

        #[derive(Default)]
        struct Acc {
            runs: usize,
            sum_duration_sec: f64,
            sum_prompt_tokens: u64,
            sum_completion_tokens: u64,
            valid_count: usize,
            fp_count: usize,
            wontfix_count: usize,
        }

        let min_ts = since_ms.unwrap_or(0);
        let conn = self.lock_conn();

        let jobs_sql = if project_scope.is_some() {
            "SELECT j.id,
                    COALESCE(
                        NULLIF(TRIM(j.model), ''),
                        (SELECT TRIM(f.model) FROM feedback f
                         WHERE f.job_id = j.id
                           AND TRIM(COALESCE(f.model, '')) != ''
                           AND LOWER(TRIM(f.model)) NOT LIKE 'static:%'
                         LIMIT 1),
                        'unknown'
                    ) AS resolved_model,
                    LOWER(COALESCE(NULLIF(TRIM(j.provider_mode), ''), 'local')) AS mode,
                    CASE WHEN j.started_at IS NOT NULL AND j.finished_at IS NOT NULL AND j.finished_at >= j.started_at
                         THEN (j.finished_at - j.started_at) / 1000.0
                         ELSE 0.0 END AS duration_sec,
                    j.prompt_tokens,
                    j.completion_tokens
             FROM jobs j
             WHERE j.status = 'completed' AND j.project_id = ?1 AND j.created_at >= ?2"
        } else {
            "SELECT j.id,
                    COALESCE(
                        NULLIF(TRIM(j.model), ''),
                        (SELECT TRIM(f.model) FROM feedback f
                         WHERE f.job_id = j.id
                           AND TRIM(COALESCE(f.model, '')) != ''
                           AND LOWER(TRIM(f.model)) NOT LIKE 'static:%'
                         LIMIT 1),
                        'unknown'
                    ) AS resolved_model,
                    LOWER(COALESCE(NULLIF(TRIM(j.provider_mode), ''), 'local')) AS mode,
                    CASE WHEN j.started_at IS NOT NULL AND j.finished_at IS NOT NULL AND j.finished_at >= j.started_at
                         THEN (j.finished_at - j.started_at) / 1000.0
                         ELSE 0.0 END AS duration_sec,
                    j.prompt_tokens,
                    j.completion_tokens
             FROM jobs j
             WHERE j.status = 'completed' AND j.created_at >= ?1"
        };

        let mut job_map: HashMap<String, (String, String)> = HashMap::new();
        let mut buckets: HashMap<(String, String), Acc> = HashMap::new();

        {
            let mut stmt = conn.prepare(jobs_sql)?;
            let map_job = |r: &rusqlite::Row<'_>| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, f64>(3)?,
                    r.get::<_, i64>(4)?.max(0) as u64,
                    r.get::<_, i64>(5)?.max(0) as u64,
                ))
            };
            let rows = if let Some(pid) = project_scope {
                stmt.query_map(params![pid, min_ts], map_job)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            } else {
                stmt.query_map(params![min_ts], map_job)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };

            for (job_id, model, mode, dur, prompt_tok, comp_tok) in rows {
                job_map.insert(job_id, (model.clone(), mode.clone()));
                let acc = buckets.entry((model, mode)).or_default();
                acc.runs += 1;
                acc.sum_duration_sec += dur.max(0.0);
                acc.sum_prompt_tokens += prompt_tok;
                acc.sum_completion_tokens += comp_tok;
            }
        }

        let fb_sql = if project_scope.is_some() {
            "SELECT job_id, COALESCE(NULLIF(TRIM(model), ''), 'unknown'), LOWER(TRIM(verdict))
             FROM feedback
             WHERE (project_id = ?1 OR scope = 'global') AND created_at >= ?2"
        } else {
            "SELECT job_id, COALESCE(NULLIF(TRIM(model), ''), 'unknown'), LOWER(TRIM(verdict))
             FROM feedback
             WHERE created_at >= ?1"
        };

        {
            let mut stmt = conn.prepare(fb_sql)?;
            let map_fb = |r: &rusqlite::Row<'_>| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            };
            let rows = if let Some(pid) = project_scope {
                stmt.query_map(params![pid, min_ts], map_fb)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            } else {
                stmt.query_map(params![min_ts], map_fb)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };

            for (job_id_opt, fb_model, verdict) in rows {
                let fb_lower = fb_model.to_ascii_lowercase();
                let key = if fb_lower.starts_with("static:") {
                    (fb_model, "static".to_string())
                } else if let Some((j_model, j_mode)) =
                    job_id_opt.as_deref().and_then(|id| job_map.get(id))
                {
                    let resolved = if j_model != "unknown" {
                        j_model.clone()
                    } else {
                        fb_model
                    };
                    (resolved, j_mode.clone())
                } else {
                    (fb_model, "unknown".to_string())
                };
                let acc = buckets.entry(key).or_default();
                match verdict.as_str() {
                    "valid" => acc.valid_count += 1,
                    "fp" => acc.fp_count += 1,
                    "wontfix" => acc.wontfix_count += 1,
                    _ => {}
                }
            }
        }

        let mut out: Vec<ModelBenchmarkRow> = buckets
            .into_iter()
            .map(|((model, provider_mode), acc)| {
                let (avg_duration_sec, avg_prompt_tokens, avg_completion_tokens) = if acc.runs > 0 {
                    (
                        acc.sum_duration_sec / acc.runs as f64,
                        acc.sum_prompt_tokens / acc.runs as u64,
                        acc.sum_completion_tokens / acc.runs as u64,
                    )
                } else {
                    (0.0, 0, 0)
                };
                let denom = acc.valid_count + acc.fp_count;
                let precision_pct = if denom == 0 {
                    None
                } else {
                    Some((acc.valid_count as f64 / denom as f64) * 100.0)
                };
                ModelBenchmarkRow {
                    model,
                    provider_mode,
                    runs: acc.runs,
                    avg_duration_sec,
                    avg_prompt_tokens,
                    avg_completion_tokens,
                    valid_count: acc.valid_count,
                    fp_count: acc.fp_count,
                    wontfix_count: acc.wontfix_count,
                    precision_pct,
                }
            })
            .collect();

        out.sort_by(|a, b| {
            let a_is_llm = a.provider_mode != "static";
            let b_is_llm = b.provider_mode != "static";
            b_is_llm
                .cmp(&a_is_llm)
                .then_with(|| (b.runs > 0).cmp(&(a.runs > 0)))
                .then_with(|| (b.valid_count + b.fp_count).cmp(&(a.valid_count + a.fp_count)))
                .then_with(|| b.runs.cmp(&a.runs))
                .then_with(|| a.model.cmp(&b.model))
        });

        Ok(out)
    }
}
