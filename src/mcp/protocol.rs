use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    #[allow(dead_code)]
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

pub fn initialize_result() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": "crux",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

pub fn tools_list_result() -> Value {
    json!({
        "tools": [
            {
                "name": "get_project_brief",
                "description": "0-Token: Distill active project state brief, non-negotiable invariants, and state drift (UE-05).",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "start_scan",
                "description": "Async baseline pre-check (hybrid 0-token + AI DevSecOps scan, reduces Cloud AI tokens / offline fallback; NOT a substitute for expert review). Configure state_files with spec/flow docs for flow-accurate tests. Returns immediately with job_id + FIFO ticket or CONFIRMATION_REQUIRED.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string", "description": "Relative file or directory inside the locked project root" },
                        "diff": { "type": "boolean", "description": "Smart git diff (uncommitted + untracked + auto branch-diff fallback)" },
                        "base": { "type": "string", "description": "Optional base git ref for diff comparison (e.g. main, develop)" },
                        "spec_files": { "type": "array", "items": { "type": "string" }, "description": "Optional extra relative spec/plan/flow markdown files to include in state context" },
                        "focus": { "type": "string", "enum": ["all", "security", "test", "perf"] },
                        "route": { "type": "string", "enum": ["scan", "deep-audit", "summarize"], "description": "Model routing role from [routing] (default: scan)" },
                        "confirmed": { "type": "boolean", "description": "Set true along with dry_run_token after user approves CONFIRMATION_REQUIRED" },
                        "dry_run_token": { "type": "string", "description": "Token returned by CONFIRMATION_REQUIRED gate" },
                        "ephemeral": { "type": "boolean", "description": "Skip persisting report to disk" }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "get_scan_status",
                "description": "Check async scan progress and checkpoint counts (locked to current project_id and actor).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "job_id": { "type": "string", "description": "Job ID returned by start_scan" }
                    },
                    "required": ["job_id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "get_report",
                "description": "Fetch isolated Markdown or JSON baseline pre-check report (strictly locked to current project_id and actor, UE-02). Verify findings against real code and call submit_feedback for every fp/valid/wontfix item.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "job_id": { "type": "string", "description": "Job ID or 'latest' (default: 'latest')" },
                        "format": { "type": "string", "enum": ["md", "json"] }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "submit_feedback",
                "description": "Record feedback on a CRUX finding (fp, valid, wontfix) so CRUX learns project false-positive rules and tracks model precision in SQLite.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "finding_id": { "type": "string", "description": "Finding ID (e.g. SEC-001)" },
                        "verdict": { "type": "string", "enum": ["fp", "valid", "wontfix"] },
                        "reason": { "type": "string", "description": "Short reason explaining why the finding is FP, valid, or wontfix" },
                        "job_id": { "type": "string" },
                        "pattern_key": { "type": "string" },
                        "model": { "type": "string" },
                        "scope": { "type": "string", "enum": ["project", "global"] }
                    },
                    "required": ["finding_id", "verdict", "reason"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

pub fn wrap_tool_json(payload: Value, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": is_error
    })
}
