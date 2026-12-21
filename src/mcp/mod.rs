pub mod guardrails;
pub mod protocol;
#[cfg(test)]
mod tests;
pub mod tools;

use std::path::PathBuf;

use anyhow::Result;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use protocol::{initialize_result, tools_list_result, JsonRpcRequest, JsonRpcResponse};
use tools::{dispatch_tool, McpContext};

/// Starts the Async MCP Server over stdio (JSON-RPC 2.0).
/// Non-Negotiable Rule #4: NEVER print banners, mascots, or logs to stdout.
pub async fn serve_stdio(root: Option<PathBuf>, actor: Option<String>) -> Result<()> {
    let ctx = McpContext::new(root, actor);
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin).lines();

    while let Some(line) = reader.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = handle_rpc_line(&ctx, &line).await {
            stdout.write_all(reply.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }

    Ok(())
}

/// Processes a single JSON-RPC 2.0 line and returns an optional JSON-RPC response string.
/// Returns `None` for notifications (requests without `id`).
pub async fn handle_rpc_line(ctx: &McpContext, line: &str) -> Option<String> {
    let req: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(err) => {
            let resp = JsonRpcResponse::err(Value::Null, -32700, format!("Parse error: {err}"));
            return serde_json::to_string(&resp).ok();
        }
    };

    let Some(id) = req.id else {
        // JSON-RPC notifications (e.g., `notifications/initialized`) require no response.
        return None;
    };

    let response = match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(id, initialize_result()),
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => JsonRpcResponse::ok(id, tools_list_result()),
        "tools/call" => {
            let params = req.params.unwrap_or(Value::Null);
            let tool_name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let tool_result = dispatch_tool(ctx, tool_name, arguments).await;
            JsonRpcResponse::ok(id, tool_result)
        }
        other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}")),
    };

    serde_json::to_string(&response).ok()
}
