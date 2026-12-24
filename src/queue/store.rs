use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, Row};

use crate::fs_perm::{enforce_owner_only_dir, enforce_owner_only_file};
use crate::queue::model::{CheckpointRecord, JobRecord, JobStatus};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS jobs (
    id                           TEXT PRIMARY KEY,
    project_id                   TEXT NOT NULL,
    actor                        TEXT NOT NULL,
    project_name                 TEXT NOT NULL,
    target                       TEXT NOT NULL,
    status                       TEXT NOT NULL,
    current_step                 TEXT NOT NULL,
    total_chunks                 INTEGER NOT NULL,
    completed_chunks             INTEGER NOT NULL DEFAULT 0,
    report_path                  TEXT,
    created_at                   INTEGER NOT NULL,
    started_at                   INTEGER,
    finished_at                  INTEGER,
    raw_context_tokens           INTEGER NOT NULL DEFAULT 0,
    prompt_tokens                INTEGER NOT NULL DEFAULT 0,
    completion_tokens            INTEGER NOT NULL DEFAULT 0,
    distill_saved_tokens         INTEGER NOT NULL DEFAULT 0,
    provider_mode                TEXT NOT NULL DEFAULT 'local',
    estimated_cloud_tokens_saved INTEGER NOT NULL DEFAULT 0,
    model                        TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_jobs_fifo
    ON jobs (status, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_jobs_project
    ON jobs (project_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_jobs_dedupe
    ON jobs (project_id, actor, target, status);

CREATE TABLE IF NOT EXISTS checkpoints (
    job_id      TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (job_id, chunk_index),
    FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,
    actor       TEXT NOT NULL,
    device_name TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires
    ON sessions (expires_at);

CREATE TABLE IF NOT EXISTS feedback (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  TEXT NOT NULL,
    job_id      TEXT,
    finding_id  TEXT NOT NULL,
    model       TEXT,
    actor       TEXT NOT NULL,
    verdict     TEXT NOT NULL,
    pattern_key TEXT NOT NULL,
    reason      TEXT NOT NULL,
    scope       TEXT NOT NULL DEFAULT 'project',
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_feedback_project
    ON feedback (project_id, verdict, created_at DESC);
"#;

pub fn open_and_migrate(db_path: &Path) -> Result<Connection> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create queue DB directory {}", parent.display())
            })?;
            enforce_owner_only_dir(parent);
        }
    }

    let conn = Connection::open(db_path)
        .with_context(|| format!("Failed to open SQLite queue DB at {}", db_path.display()))?;

    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )
    .context("Failed to configure SQLite pragmas")?;

    conn.execute_batch(SCHEMA_SQL)
        .context("Failed to initialize CRUX queue schema")?;

    ensure_token_ledger_columns(&conn)?;

    enforce_owner_only_file(db_path);
    Ok(conn)
}

/// Idempotent upgrade for existing SQLite queue databases created before Token Ledger columns existed.
fn ensure_token_ledger_columns(conn: &Connection) -> Result<()> {
    let mut existing = HashSet::new();
    {
        let mut stmt = conn.prepare("PRAGMA table_info(jobs)")?;
        let names = stmt.query_map([], |row| row.get::<_, String>(1))?;
        for name in names {
            existing.insert(name?);
        }
    }

    let columns: &[(&str, &str)] = &[
        ("raw_context_tokens", "INTEGER NOT NULL DEFAULT 0"),
        ("prompt_tokens", "INTEGER NOT NULL DEFAULT 0"),
        ("completion_tokens", "INTEGER NOT NULL DEFAULT 0"),
        ("distill_saved_tokens", "INTEGER NOT NULL DEFAULT 0"),
        ("provider_mode", "TEXT NOT NULL DEFAULT 'local'"),
        ("estimated_cloud_tokens_saved", "INTEGER NOT NULL DEFAULT 0"),
        ("model", "TEXT NOT NULL DEFAULT ''"),
    ];

    for (name, definition) in columns {
        if !existing.contains(*name) {
            let sql = format!("ALTER TABLE jobs ADD COLUMN {name} {definition}");
            conn.execute_batch(&sql)
                .with_context(|| format!("Failed to migrate jobs table: adding column '{name}'"))?;
        }
    }

    Ok(())
}

pub fn row_to_job(row: &Row<'_>) -> rusqlite::Result<JobRecord> {
    let status_str: String = row.get("status")?;
    let status = status_str.parse::<JobStatus>().unwrap_or(JobStatus::Failed);

    Ok(JobRecord {
        id: row.get("id")?,
        project_id: row.get("project_id")?,
        actor: row.get("actor")?,
        project_name: row.get("project_name")?,
        target: row.get("target")?,
        status,
        current_step: row.get("current_step")?,
        total_chunks: row.get::<_, i64>("total_chunks")?.max(0) as usize,
        completed_chunks: row.get::<_, i64>("completed_chunks")?.max(0) as usize,
        report_path: row.get("report_path")?,
        created_at: row.get("created_at")?,
        started_at: row.get("started_at")?,
        finished_at: row.get("finished_at")?,
    })
}

pub fn row_to_checkpoint(row: &Row<'_>) -> rusqlite::Result<CheckpointRecord> {
    Ok(CheckpointRecord {
        job_id: row.get("job_id")?,
        chunk_index: row.get::<_, i64>("chunk_index")?.max(0) as usize,
        result_json: row.get("result_json")?,
        created_at: row.get("created_at")?,
    })
}
