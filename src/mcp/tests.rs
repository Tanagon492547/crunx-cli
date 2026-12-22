use std::fs;
use std::path::Path;

use serde_json::{json, Value};
use tempfile::tempdir;

use crate::config::machine::QueueConfig;
use crate::mcp::handle_rpc_line;
use crate::mcp::tools::McpContext;
use crate::queue::model::NewJobRequest;
use crate::queue::QueueManager;

static CRUX_HOME_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn setup_isolated_crux_home(dir: &Path, cloud_provider: bool, confirm_threshold: usize) {
    let reports = dir.join("reports").to_string_lossy().replace('\\', "/");
    let db = dir.join("queue.db").to_string_lossy().replace('\\', "/");
    let api_key_line = if cloud_provider {
        "api_key_env = \"CLOUD_API_KEY\""
    } else {
        ""
    };
    let toml = format!(
        r#"
[hardware]
max_concurrency = 1

[queue]
db_path = "{db}"
reports_dir = "{reports}"
max_chunks_per_job = 15

[mcp]
confirm_on_cloud_provider = true
confirm_chunks_threshold = {confirm_threshold}
stale_state_days = 7

[providers.local_main]
type = "openai-compatible"
base_url = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:7b"
{api_key_line}

[routing]
summarize = "local_main"
scan = "local_main"
deep_audit = "local_main"
"#
    );
    fs::write(dir.join("config.toml"), toml).unwrap();
}

fn parse_tool_payload(rpc_reply: &str) -> Value {
    let v: Value = serde_json::from_str(rpc_reply).unwrap();
    let text = v["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

#[tokio::test]
async fn handles_initialize_and_lists_exact_four_tools() {
    let dir = tempdir().unwrap();
    let ctx = McpContext {
        root: Some(dir.path().to_path_buf()),
        actor: Some("athen".to_string()),
        spawn_workers: false,
    };

    let init = handle_rpc_line(
        &ctx,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await
    .unwrap();
    let init_v: Value = serde_json::from_str(&init).unwrap();
    assert_eq!(init_v["result"]["serverInfo"]["name"], "crux");

    let list = handle_rpc_line(
        &ctx,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    )
    .await
    .unwrap();
    let list_v: Value = serde_json::from_str(&list).unwrap();
    let tools = list_v["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 5);
}

#[tokio::test]
async fn mcp_submit_feedback_tool_records_to_sqlite() {
    let _guard = CRUX_HOME_TEST_LOCK.lock().await;
    let crux_home = tempdir().unwrap();
    let repo = tempdir().unwrap();
    setup_isolated_crux_home(crux_home.path(), false, 8);
    std::env::set_var("CRUX_HOME", crux_home.path());

    let ctx = McpContext {
        root: Some(repo.path().to_path_buf()),
        actor: Some("intern-athen".to_string()),
        spawn_workers: false,
    };
    let req = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "submit_feedback",
            "arguments": {
                "finding_id": "SEC-001",
                "verdict": "fp",
                "reason": "Prisma where clause is parameterized",
                "pattern_key": "prisma-sqli",
                "model": "qwen3:4b",
                "scope": "project"
            }
        }
    })
    .to_string();
    let reply = handle_rpc_line(&ctx, &req).await.unwrap();
    let payload = parse_tool_payload(&reply);
    assert_eq!(payload["status"], "RECORDED");

    let qm = QueueManager::open(&crux_home.path().join("queue.db"), QueueConfig::default()).unwrap();
    let pid = crate::identity::compute_project_id(repo.path());
    let rules = qm.load_learned_rules(&pid, 5, 200).unwrap();
    assert_eq!(rules.len(), 1);
    assert!(rules[0].contains("prisma-sqli"));

    std::env::remove_var("CRUX_HOME");
}

#[tokio::test]
async fn guardrails_cover_normal_ue01_ue02_ue04_and_ue07() {
    let _guard = CRUX_HOME_TEST_LOCK.lock().await;
    let outer = tempdir().unwrap();
    let crux_home = outer.path().join("crux-home");
    fs::create_dir_all(&crux_home).unwrap();
    setup_isolated_crux_home(&crux_home, false, 8);
    std::env::set_var("CRUX_HOME", &crux_home);

    // 1. Valid repo with `.git` -> normal scan runs immediately (no confirmation!) + UE-07 dedupe
    let repo = outer.path().join("valid-repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/app.rs"), "pub fn main() {}\n").unwrap();

    let ctx_ok = McpContext {
        root: Some(repo.clone()),
        actor: Some("athen".to_string()),
        spawn_workers: false,
    };

    let normal_req = json!({
        "jsonrpc": "2.0", "id": 10, "method": "tools/call",
        "params": { "name": "start_scan", "arguments": { "target": "src/app.rs" } }
    })
    .to_string();
    let r1 = parse_tool_payload(&handle_rpc_line(&ctx_ok, &normal_req).await.unwrap());
    assert_eq!(r1["status"], "QUEUED");
    let job_id = r1["job_id"].as_str().unwrap().to_string();

    // UE-07: duplicate start_scan returns DEDUPLICATED with exact same job_id
    let r2 = parse_tool_payload(&handle_rpc_line(&ctx_ok, &normal_req).await.unwrap());
    assert_eq!(r2["status"], "DEDUPLICATED");
    assert_eq!(r2["job_id"], job_id);

    // 2. UE-02: path traversal outside locked root -> ACCESS_DENIED
    let escape_file = outer.path().join("other.rs");
    fs::write(&escape_file, "fn secret() {}").unwrap();
    let escape_req = json!({
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": { "name": "start_scan", "arguments": { "target": "../other.rs" } }
    })
    .to_string();
    let r_escape = parse_tool_payload(&handle_rpc_line(&ctx_ok, &escape_req).await.unwrap());
    assert_eq!(r_escape["status"], "ACCESS_DENIED");
    assert_eq!(r_escape["code"], "UE-02");

    // 3. UE-02: cross-project `get_report` blocked with ACCESS_DENIED
    let qm = QueueManager::open(&crux_home.join("queue.db"), QueueConfig::default()).unwrap();
    let other_job = qm
        .enqueue(&NewJobRequest {
            project_id: "other-proj-99999999".to_string(),
            actor: "bob".to_string(),
            project_name: "other".to_string(),
            target: "src/x.rs".to_string(),
            total_chunks: 1,
        })
        .unwrap();
    let cross_rep_req = json!({
        "jsonrpc": "2.0", "id": 12, "method": "tools/call",
        "params": { "name": "get_report", "arguments": { "job_id": other_job.ticket().job_id } }
    })
    .to_string();
    let r_cross = parse_tool_payload(&handle_rpc_line(&ctx_ok, &cross_rep_req).await.unwrap());
    assert_eq!(r_cross["status"], "ACCESS_DENIED");
    assert_eq!(r_cross["code"], "UE-02");

    // 4. UE-01: wrong folder (no `.git`, has child git repo) -> CONFIRMATION_REQUIRED + confirmed retry
    let ctx_parent = McpContext {
        root: Some(outer.path().to_path_buf()),
        actor: Some("athen".to_string()),
        spawn_workers: false,
    };
    let ue01_req = json!({
        "jsonrpc": "2.0", "id": 13, "method": "tools/call",
        "params": { "name": "start_scan", "arguments": { "target": "valid-repo/src/app.rs" } }
    })
    .to_string();
    let r_ue01 = parse_tool_payload(&handle_rpc_line(&ctx_parent, &ue01_req).await.unwrap());
    assert_eq!(r_ue01["status"], "CONFIRMATION_REQUIRED");
    assert!(r_ue01["codes"].as_array().unwrap().contains(&json!("UE-01")));
    assert!(r_ue01["nearby_git_repos"].as_array().unwrap().contains(&json!("valid-repo")));

    let token = r_ue01["dry_run_token"].as_str().unwrap().to_string();
    let confirmed_req = json!({
        "jsonrpc": "2.0", "id": 14, "method": "tools/call",
        "params": { "name": "start_scan", "arguments": {
            "target": "valid-repo/src/app.rs", "confirmed": true, "dry_run_token": token
        }}
    })
    .to_string();
    let r_confirmed = parse_tool_payload(&handle_rpc_line(&ctx_parent, &confirmed_req).await.unwrap());
    assert_eq!(r_confirmed["status"], "QUEUED");

    // 5. UE-04: cloud provider (api_key_env set) triggers CONFIRMATION_REQUIRED
    setup_isolated_crux_home(&crux_home, true, 8);
    let cloud_req = json!({
        "jsonrpc": "2.0", "id": 15, "method": "tools/call",
        "params": { "name": "start_scan", "arguments": { "target": "src/app.rs", "focus": "perf" } }
    })
    .to_string();
    let r_cloud = parse_tool_payload(&handle_rpc_line(&ctx_ok, &cloud_req).await.unwrap());
    assert_eq!(r_cloud["status"], "CONFIRMATION_REQUIRED");
    assert!(r_cloud["codes"].as_array().unwrap().contains(&json!("UE-04")));
}

#[tokio::test]
async fn smart_routing_triggers_ue04_only_when_deep_audit_uses_cloud() {
    let _guard = CRUX_HOME_TEST_LOCK.lock().await;
    let outer = tempdir().unwrap();
    let crux_home = outer.path().join("crux-home");
    fs::create_dir_all(&crux_home).unwrap();
    let reports = crux_home.join("reports").to_string_lossy().replace('\\', "/");
    let db = crux_home.join("queue.db").to_string_lossy().replace('\\', "/");
    let toml = format!(
        r#"
[hardware]
max_concurrency = 1

[queue]
db_path = "{db}"
reports_dir = "{reports}"
max_chunks_per_job = 15

[mcp]
confirm_on_cloud_provider = true
confirm_chunks_threshold = 8
stale_state_days = 7

[providers.local_main]
type = "openai-compatible"
base_url = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:7b"

[providers.claude_deep]
type = "anthropic"
model = "claude-sonnet-4-20250514"
api_key_env = "CRUX_TEST_MCP_CLOUD_KEY"

[routing]
summarize = "local_main"
scan = "local_main"
deep_audit = "claude_deep"
"#
    );
    fs::write(crux_home.join("config.toml"), toml).unwrap();
    std::env::set_var("CRUX_HOME", &crux_home);

    let repo = outer.path().join("route-repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/app.rs"), "pub fn run() {}\n").unwrap();

    let ctx = McpContext {
        root: Some(repo),
        actor: Some("athen".to_string()),
        spawn_workers: false,
    };

    // Default route (`scan`) points to Local -> QUEUED immediately
    let local_req = json!({
        "jsonrpc": "2.0", "id": 21, "method": "tools/call",
        "params": { "name": "start_scan", "arguments": { "target": "src/app.rs" } }
    })
    .to_string();
    let r_local = parse_tool_payload(&handle_rpc_line(&ctx, &local_req).await.unwrap());
    assert_eq!(r_local["status"], "QUEUED");

    // `route: "deep-audit"` points to Anthropic Cloud -> CONFIRMATION_REQUIRED (UE-04)
    let deep_req = json!({
        "jsonrpc": "2.0", "id": 22, "method": "tools/call",
        "params": {
            "name": "start_scan",
            "arguments": { "target": "src/app.rs", "route": "deep-audit" }
        }
    })
    .to_string();
    let r_deep = parse_tool_payload(&handle_rpc_line(&ctx, &deep_req).await.unwrap());
    assert_eq!(r_deep["status"], "CONFIRMATION_REQUIRED");
    assert!(r_deep["codes"].as_array().unwrap().contains(&json!("UE-04")));
    assert_eq!(r_deep["dry_run"]["route"], "deep-audit");
    assert_eq!(r_deep["dry_run"]["provider"], "claude_deep");
}
