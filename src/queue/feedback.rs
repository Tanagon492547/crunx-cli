use anyhow::{bail, Result};
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::core::estimate_tokens;
use crate::queue::QueueManager;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackInput {
    pub project_id: String,
    pub job_id: Option<String>,
    pub finding_id: String,
    pub model: Option<String>,
    pub actor: String,
    /// `'fp'` | `'valid'` | `'wontfix'`
    pub verdict: String,
    pub pattern_key: String,
    pub reason: String,
    /// `'project'` | `'global'`
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackEntry {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticFpRule {
    /// Lowercase scanner prefix: "gitleaks" | "osv" | "semgrep"
    pub scanner_prefix: String,
    /// Normalized lowercase pattern key (exact file path or `<file>::<rule_id>`)
    pub pattern_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelPrecisionRow {
    pub model: String,
    pub valid_count: usize,
    pub fp_count: usize,
    pub wontfix_count: usize,
    pub precision_pct: f64,
}

pub fn format_learned_rules_block(rules: &[String]) -> String {
    if rules.is_empty() {
        return String::new();
    }
    let mut out = String::from("## Learned False-Positive Memory (Team Feedback)\n");
    for rule in rules {
        out.push_str(rule);
        out.push('\n');
    }
    out
}

impl QueueManager {
    pub fn record_feedback(&self, input: &FeedbackInput) -> Result<i64> {
        let verdict = input.verdict.trim().to_ascii_lowercase();
        if !matches!(verdict.as_str(), "fp" | "valid" | "wontfix") {
            bail!(
                "Invalid verdict '{}': expected 'fp', 'valid', or 'wontfix'.",
                input.verdict
            );
        }
        let scope = input.scope.trim().to_ascii_lowercase();
        if !matches!(scope.as_str(), "project" | "global") {
            bail!("Invalid scope '{}': expected 'project' or 'global'.", input.scope);
        }
        let finding_id = input.finding_id.trim();
        let reason = input.reason.trim();
        if finding_id.is_empty() || reason.is_empty() {
            bail!("Both `finding_id` and `reason` are required.");
        }
        let pattern_key = if input.pattern_key.trim().is_empty() {
            finding_id.to_string()
        } else {
            input.pattern_key.trim().to_string()
        };
        let now_ms = Utc::now().timestamp_millis();

        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO feedback (
                project_id, job_id, finding_id, model, actor,
                verdict, pattern_key, reason, scope, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                input.project_id,
                input.job_id,
                finding_id,
                input.model,
                input.actor,
                verdict,
                pattern_key,
                reason,
                scope,
                now_ms
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Loads up to `max_rules` recent FP memory entries within `max_tokens` for prompt injection.
    pub fn load_learned_rules(
        &self,
        project_id: &str,
        max_rules: usize,
        max_tokens: usize,
    ) -> Result<Vec<String>> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT pattern_key, reason
             FROM feedback
             WHERE id IN (
                 SELECT MAX(id)
                 FROM feedback
                 WHERE verdict = 'fp' AND (project_id = ?1 OR scope = 'global')
                 GROUP BY LOWER(TRIM(pattern_key))
             )
             ORDER BY created_at DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![project_id, (max_rules.saturating_mul(2).max(10)) as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;

        let mut rules = Vec::new();
        let mut used_tokens = 0usize;
        let mut seen = std::collections::HashSet::new();
        for row in rows.flatten() {
            let (pattern, reason) = row;
            let dedupe_key = format!("{}::{}", pattern.to_ascii_lowercase(), reason.to_ascii_lowercase());
            if !seen.insert(dedupe_key) {
                continue;
            }
            let line = format!("- [FP Memory] {pattern}: {reason}");
            let cost = estimate_tokens(&line);
            if used_tokens + cost > max_tokens && !rules.is_empty() {
                break;
            }
            used_tokens += cost;
            rules.push(line);
            if rules.len() >= max_rules {
                break;
            }
        }
        Ok(rules)
    }

    pub fn get_model_precision(
        &self,
        project_scope: Option<&str>,
        since_ms: Option<i64>,
    ) -> Result<Vec<ModelPrecisionRow>> {
        let min_ts = since_ms.unwrap_or(0);
        let conn = self.lock_conn();
        let sql = if project_scope.is_some() {
            "SELECT COALESCE(NULLIF(TRIM(model), ''), 'unknown') AS mdl,
                    SUM(CASE WHEN verdict = 'valid' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN verdict = 'fp' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN verdict = 'wontfix' THEN 1 ELSE 0 END)
             FROM feedback
             WHERE (project_id = ?1 OR scope = 'global') AND created_at >= ?2
             GROUP BY mdl
             ORDER BY mdl ASC"
        } else {
            "SELECT COALESCE(NULLIF(TRIM(model), ''), 'unknown') AS mdl,
                    SUM(CASE WHEN verdict = 'valid' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN verdict = 'fp' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN verdict = 'wontfix' THEN 1 ELSE 0 END)
             FROM feedback
             WHERE created_at >= ?1
             GROUP BY mdl
             ORDER BY mdl ASC"
        };

        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row<'_>| {
            let valid = r.get::<_, i64>(1)?.max(0) as usize;
            let fp = r.get::<_, i64>(2)?.max(0) as usize;
            let wontfix = r.get::<_, i64>(3)?.max(0) as usize;
            let denom = valid + fp;
            let precision_pct = if denom == 0 {
                0.0
            } else {
                (valid as f64 / denom as f64) * 100.0
            };
            Ok(ModelPrecisionRow {
                model: r.get(0)?,
                valid_count: valid,
                fp_count: fp,
                wontfix_count: wontfix,
                precision_pct,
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

    pub fn list_feedback(
        &self,
        project_scope: Option<&str>,
        limit: usize,
    ) -> Result<Vec<FeedbackEntry>> {
        let clamped = limit.clamp(1, 200) as i64;
        let conn = self.lock_conn();
        let sql = if project_scope.is_some() {
            "SELECT id, project_id, job_id, finding_id, model, actor, verdict, pattern_key, reason, scope, created_at
             FROM feedback
             WHERE project_id = ?1 OR scope = 'global'
             ORDER BY created_at DESC, id DESC
             LIMIT ?2"
        } else {
            "SELECT id, project_id, job_id, finding_id, model, actor, verdict, pattern_key, reason, scope, created_at
             FROM feedback
             ORDER BY created_at DESC, id DESC
             LIMIT ?1"
        };
        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok(FeedbackEntry {
                id: r.get(0)?,
                project_id: r.get(1)?,
                job_id: r.get(2)?,
                finding_id: r.get(3)?,
                model: r.get(4)?,
                actor: r.get(5)?,
                verdict: r.get(6)?,
                pattern_key: r.get(7)?,
                reason: r.get(8)?,
                scope: r.get(9)?,
                created_at: r.get(10)?,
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

    pub fn delete_feedback(&self, id: i64, owner_scope: Option<(&str, &str)>) -> Result<bool> {
        let conn = self.lock_conn();
        let changed = match owner_scope {
            Some((project_id, actor)) => conn.execute(
                "DELETE FROM feedback WHERE id = ?1 AND project_id = ?2 AND actor = ?3",
                params![id, project_id, actor],
            )?,
            None => conn.execute("DELETE FROM feedback WHERE id = ?1", params![id])?,
        };
        Ok(changed > 0)
    }

    /// Loads exact static scanner false-positive rules (`GITLEAKS-*`, `OSV-*`, `SEMGREP-*`)
    /// so repeated noise findings marked `fp` can be suppressed deterministically without
    /// risking suppression of unseen secrets in new files.
    pub fn load_static_fp_rules(&self, project_id: &str) -> Result<Vec<StaticFpRule>> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT UPPER(TRIM(finding_id)), LOWER(TRIM(pattern_key))
             FROM feedback
             WHERE verdict = 'fp'
               AND (project_id = ?1 OR scope = 'global')
               AND (
                   UPPER(TRIM(finding_id)) LIKE 'GITLEAKS-%'
                   OR UPPER(TRIM(finding_id)) LIKE 'OSV-%'
                   OR UPPER(TRIM(finding_id)) LIKE 'SEMGREP-%'
               )
             ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![project_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut seen = std::collections::HashSet::new();
        let mut rules = Vec::new();
        for row in rows.flatten() {
            let (finding_id_upper, raw_key) = row;
            let prefix = if finding_id_upper.starts_with("GITLEAKS-") {
                "gitleaks"
            } else if finding_id_upper.starts_with("OSV-") {
                "osv"
            } else if finding_id_upper.starts_with("SEMGREP-") {
                "semgrep"
            } else {
                continue;
            };
            let normalized = raw_key
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string();
            if normalized.is_empty() {
                continue;
            }
            let dedupe = (prefix.to_string(), normalized.clone());
            if seen.insert(dedupe) {
                rules.push(StaticFpRule {
                    scanner_prefix: prefix.to_string(),
                    pattern_key: normalized,
                });
            }
        }
        Ok(rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::machine::QueueConfig;
    use tempfile::tempdir;

    #[test]
    fn feedback_records_learned_rules_within_budget_and_computes_model_precision() {
        let dir = tempdir().unwrap();
        let qm = QueueManager::open(&dir.path().join("queue.db"), QueueConfig::default()).unwrap();

        qm.record_feedback(&FeedbackInput {
            project_id: "proj-a".into(),
            job_id: Some("job-1".into()),
            finding_id: "SEC-001".into(),
            model: Some("qwen3:4b".into()),
            actor: "alice".into(),
            verdict: "fp".into(),
            pattern_key: "prisma-sqli".into(),
            reason: "Prisma typed where clauses are parameterized".into(),
            scope: "project".into(),
        })
        .unwrap();
        qm.record_feedback(&FeedbackInput {
            project_id: "proj-a".into(),
            job_id: Some("job-1".into()),
            finding_id: "SEC-002".into(),
            model: Some("qwen3:4b".into()),
            actor: "alice".into(),
            verdict: "valid".into(),
            pattern_key: "missing-auth".into(),
            reason: "Endpoint missed JWT guard".into(),
            scope: "project".into(),
        })
        .unwrap();
        qm.record_feedback(&FeedbackInput {
            project_id: "proj-other".into(),
            job_id: None,
            finding_id: "SEC-009".into(),
            model: Some("qwen2.5-coder:7b".into()),
            actor: "bob".into(),
            verdict: "fp".into(),
            pattern_key: "md-xss".into(),
            reason: "Markdown output is not browser HTML".into(),
            scope: "global".into(),
        })
        .unwrap();

        let rules = qm.load_learned_rules("proj-a", 10, 250).unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().any(|r| r.contains("prisma-sqli")));
        assert!(rules.iter().any(|r| r.contains("md-xss")));

        let precision = qm.get_model_precision(Some("proj-a"), None).unwrap();
        let q3 = precision.iter().find(|p| p.model == "qwen3:4b").unwrap();
        assert_eq!(q3.valid_count, 1);
        assert_eq!(q3.fp_count, 1);
        assert!((q3.precision_pct - 50.0).abs() < 0.01);

        let list = qm.list_feedback(Some("proj-a"), 50).unwrap();
        assert_eq!(list.len(), 3);
        let first_id = list.iter().find(|e| e.finding_id == "SEC-001").unwrap().id;
        // Wrong actor cannot delete (UE-02)
        assert!(!qm.delete_feedback(first_id, Some(("proj-a", "bob"))).unwrap());
        // Owner can delete
        assert!(qm.delete_feedback(first_id, Some(("proj-a", "alice"))).unwrap());
        // Admin (None) can delete remaining global entry
        let other_id = list.iter().find(|e| e.finding_id == "SEC-009").unwrap().id;
        assert!(qm.delete_feedback(other_id, None).unwrap());
        assert_eq!(qm.list_feedback(None, 50).unwrap().len(), 1);
    }

    #[test]
    fn duplicate_pattern_keys_do_not_crowd_out_older_distinct_learned_rules() {
        let dir = tempdir().unwrap();
        let qm = QueueManager::open(&dir.path().join("queue.db"), QueueConfig::default()).unwrap();

        qm.record_feedback(&FeedbackInput {
            project_id: "proj-a".into(),
            job_id: Some("job-0".into()),
            finding_id: "SEC-001".into(),
            model: Some("qwen2.5-coder:7b".into()),
            actor: "alice".into(),
            verdict: "fp".into(),
            pattern_key: "react-jsx-auto-escape-xss".into(),
            reason: "React JSX escapes HTML by default".into(),
            scope: "project".into(),
        })
        .unwrap();

        for i in 0..25 {
            qm.record_feedback(&FeedbackInput {
                project_id: "proj-a".into(),
                job_id: Some("job-1".into()),
                finding_id: format!("GITLEAKS-{i:03}"),
                model: Some("static:gitleaks".into()),
                actor: "alice".into(),
                verdict: "fp".into(),
                pattern_key: "next-build-manifest".into(),
                reason: "Ignore .next build cache".into(),
                scope: "project".into(),
            })
            .unwrap();
        }

        let rules = qm.load_learned_rules("proj-a", 5, 500).unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().any(|r| r.contains("next-build-manifest")));
        assert!(rules.iter().any(|r| r.contains("react-jsx-auto-escape-xss")));
    }
}
