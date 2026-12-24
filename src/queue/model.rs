use std::fmt;
use std::str::FromStr;

use anyhow::{bail, Error};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn is_active(self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }
}

impl fmt::Display for JobStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for JobStatus {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            other => bail!("Unknown job status '{other}'"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewJobRequest {
    pub project_id: String,
    pub actor: String,
    pub project_name: String,
    pub target: String,
    pub total_chunks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: String,
    pub project_id: String,
    pub actor: String,
    pub project_name: String,
    pub target: String,
    pub status: JobStatus,
    pub current_step: String,
    pub total_chunks: usize,
    pub completed_chunks: usize,
    pub report_path: Option<String>,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueTicket {
    pub job_id: String,
    pub position: usize,
    pub ahead_actors: Vec<String>,
    pub estimated_wait_sec: u64,
    pub status: JobStatus,
}

#[derive(Debug, Clone)]
pub enum EnqueueOutcome {
    Enqueued(QueueTicket),
    /// UE-07: Active job for the same (project_id, actor, target) already exists.
    Deduplicated(QueueTicket),
}

impl EnqueueOutcome {
    pub fn ticket(&self) -> &QueueTicket {
        match self {
            Self::Enqueued(t) | Self::Deduplicated(t) => t,
        }
    }

    pub fn is_deduplicated(&self) -> bool {
        matches!(self, Self::Deduplicated(_))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub job_id: String,
    pub chunk_index: usize,
    pub result_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActorStatsRow {
    pub actor: String,
    pub jobs_count: usize,
    pub raw_context_tokens: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub distill_saved_tokens: u64,
    pub estimated_cloud_tokens_saved: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaderboardRow {
    pub actor: String,
    pub jobs_count: usize,
    pub raw_context_tokens: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub distill_saved_tokens: u64,
    pub estimated_cloud_tokens_saved: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobTelemetryRow {
    pub id: String,
    pub project_id: String,
    pub actor: String,
    pub target: String,
    pub status: String,
    pub current_step: String,
    pub total_chunks: usize,
    pub completed_chunks: usize,
    pub raw_context_tokens: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub distill_saved_tokens: u64,
    pub provider_mode: String,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelBenchmarkRow {
    pub model: String,
    pub provider_mode: String,
    pub runs: usize,
    pub avg_duration_sec: f64,
    pub avg_prompt_tokens: u64,
    pub avg_completion_tokens: u64,
    pub valid_count: usize,
    pub fp_count: usize,
    pub wontfix_count: usize,
    pub precision_pct: Option<f64>,
}
