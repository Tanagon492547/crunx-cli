mod handlers;
mod scan_runner;

use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::mcp::protocol::wrap_tool_json;
use handlers::{
    handle_get_project_brief, handle_get_report, handle_get_scan_status, handle_start_scan,
    handle_submit_feedback,
};

pub struct McpContext {
    pub root: Option<PathBuf>,
    pub actor: Option<String>,
    /// Allows unit tests to disable spawning background LLM tasks while testing guardrails/queue.
    pub spawn_workers: bool,
}

impl McpContext {
    pub fn new(root: Option<PathBuf>, actor: Option<String>) -> Self {
        Self {
            root,
            actor,
            spawn_workers: true,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct StartScanArgs {
    target: Option<String>,
    #[serde(default)]
    diff: bool,
    #[serde(default)]
    base: Option<String>,
    #[serde(default)]
    spec_files: Vec<String>,
    #[serde(default)]
    focus: Option<String>,
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    dry_run_token: Option<String>,
    #[serde(default)]
    ephemeral: bool,
}

#[derive(Debug, Deserialize)]
struct StatusArgs {
    job_id: String,
}

#[derive(Debug, Default, Deserialize)]
struct ReportArgs {
    #[serde(default)]
    job_id: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

pub async fn dispatch_tool(ctx: &McpContext, name: &str, args: Value) -> Value {
    match name {
        "get_project_brief" => handle_get_project_brief(ctx),
        "start_scan" => handle_start_scan(ctx, args).await,
        "get_scan_status" => handle_get_scan_status(ctx, args),
        "get_report" => handle_get_report(ctx, args),
        "submit_feedback" => handle_submit_feedback(ctx, args).await,
        other => wrap_tool_json(
            json!({
                "status": "ERROR",
                "reason": format!("Unknown MCP tool '{other}'")
            }),
            true,
        ),
    }
}

