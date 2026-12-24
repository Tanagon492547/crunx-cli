use serde::{Deserialize, Serialize};

use crate::queue::feedback::ModelPrecisionRow;
use crate::queue::model::{ActorStatsRow, LeaderboardRow};
use crate::reporters::model::{Finding, ScanReport};

/// Code node transmitted from Remote CLI to `crux serve` (Mode B).
/// Intentionally omits `abs_path` so client filesystem paths never leave the client machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteCodeNode {
    pub rel_path: String,
    pub hop: usize,
    pub is_skeleton: bool,
    pub content: String,
    pub estimated_tokens: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitJobRequest {
    pub project_id: String,
    pub actor: String,
    pub project_name: String,
    pub target_scope: String,
    pub focus: String,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub ephemeral: bool,
    pub brief_content: String,
    pub brief_raw_tokens: usize,
    pub brief_tokens: usize,
    pub graph_raw_code_tokens: usize,
    pub nodes: Vec<RemoteCodeNode>,
    #[serde(default)]
    pub static_findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitJobResponse {
    pub status: String,
    pub job_id: String,
    pub position: usize,
    pub ahead_actors: Vec<String>,
    pub estimated_wait_sec: u64,
    pub micro_tasks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobStatusResponse {
    pub job_id: String,
    pub project_id: String,
    pub actor: String,
    pub status: String,
    pub current_step: String,
    pub completed_chunks: usize,
    pub total_chunks: usize,
    pub report: Option<ScanReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueEntry {
    pub job_id: String,
    pub project_id: String,
    pub actor: String,
    pub target: String,
    pub status: String,
    pub current_step: String,
    pub completed_chunks: usize,
    pub total_chunks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueListResponse {
    pub jobs: Vec<QueueEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub actor: String,
    pub device_name: String,
    pub passphrase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    pub session_token: String,
    pub expires_at: String,
    pub ttl_days: u32,
    pub server_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CancelJobResponse {
    pub job_id: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsResponse {
    pub actor_stats: Option<ActorStatsRow>,
    pub leaderboard: Vec<LeaderboardRow>,
    pub model_precision: Vec<ModelPrecisionRow>,
    #[serde(default)]
    pub model_benchmarks: Vec<crate::queue::model::ModelBenchmarkRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackRequest {
    pub project_id: String,
    pub job_id: Option<String>,
    pub finding_id: String,
    pub model: Option<String>,
    pub actor: String,
    pub verdict: String,
    pub pattern_key: String,
    pub reason: String,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackResponse {
    pub id: i64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackListResponse {
    pub entries: Vec<crate::queue::feedback::FeedbackEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteFeedbackResponse {
    pub id: i64,
    pub status: String,
}
