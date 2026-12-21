use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use tempfile::tempdir;

const TEST_TOKEN: &str = "TEST_CRUX_DAEMON_TOKEN_001";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn wait_for_health(port: u16) {
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..50 {
        if let Ok(mut stream) = TcpStream::connect(&addr) {
            let _ = stream.write_all(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            let mut buf = String::new();
            let _ = stream.read_to_string(&mut buf);
            if buf.contains("200 OK") {
                return;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("crux serve did not become healthy on port {port}");
}

#[test]
fn serve_daemon_and_remote_cli_end_to_end() {
    // 1. Mock OpenAI-compatible LLM server (2 micro-tasks for `--focus all`)
    let llm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let llm_addr = llm_listener.local_addr().unwrap();
    let replies = vec![
        r#"{"findings":[{"id":"REM-01","severity":"P1","source":"ai","category":"security","file":"src/cli/init.rs","line":1,"title":"Remote security note","description":"Checked via team daemon","fix_suggestion":"Keep validating","evidence":{"file":"src/cli/init.rs","line_start":1,"line_end":1,"snippet":"use anyhow::Result;"}}],"test_cases":[]}"#.to_string(),
        r#"{"findings":[],"test_cases":[{"title":"Remote edge test","target_file":"src/cli/init.rs","scenario_type":"edge","steps":["Run init"],"expected_result":"Config written"}]}"#.to_string(),
    ];
    let llm_thread = thread::spawn(move || {
        for inner in replies {
            let (mut stream, _) = llm_listener.accept().unwrap();
            let mut buf = [0u8; 32768];
            let _ = stream.read(&mut buf);
            let payload = serde_json::json!({
                "model": "mock-gpu:7b",
                "choices": [{ "message": { "content": inner } }],
                "usage": { "prompt_tokens": 500, "completion_tokens": 90 }
            })
            .to_string();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            );
            stream.write_all(reply.as_bytes()).unwrap();
            let _ = stream.flush();
        }
    });

    // 2. Separate CRUX_HOME for server and client
    let server_home = tempdir().unwrap();
    let server_reports = server_home.path().join("reports");
    let server_cfg = format!(
        r#"
[hardware]
max_concurrency = 1

[queue]
db_path = "{db}"
reports_dir = "{reports}"

[providers.local_main]
type = "openai-compatible"
base_url = "http://{llm_addr}/v1"
model = "mock-gpu:7b"

[routing]
summarize = "local_main"
scan = "local_main"
deep_audit = "local_main"
"#,
        db = server_home.path().join("queue.db").to_string_lossy().replace('\\', "/"),
        reports = server_reports.to_string_lossy().replace('\\', "/"),
    );
    fs::write(server_home.path().join("config.toml"), server_cfg).unwrap();

    let port = free_local_port();
    let bin = env!("CARGO_BIN_EXE_crux");

    let child = Command::new(bin)
        .env("CRUX_HOME", server_home.path())
        .env("CRUX_SERVER_TOKEN", TEST_TOKEN)
        .env("CRUX_OFFLINE", "1")
        .args(["serve", "--host", "127.0.0.1", "--port", &port.to_string(), "--ephemeral"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn crux serve");
    let _server_guard = ChildGuard(child);
    wait_for_health(port);

    // 3. Client CRUX_HOME pointing `server_url` to our local daemon
    let client_home = tempdir().unwrap();
    let client_reports = client_home.path().join("reports");
    let client_cfg = format!(
        r#"
server_url = "http://127.0.0.1:{port}"

[queue]
db_path = "{db}"
reports_dir = "{reports}"
"#,
        db = client_home.path().join("queue.db").to_string_lossy().replace('\\', "/"),
        reports = client_reports.to_string_lossy().replace('\\', "/"),
    );
    fs::write(client_home.path().join("config.toml"), client_cfg).unwrap();

    // 4. Run remote `crux scan`
    let scan_out = Command::new(bin)
        .env("CRUX_HOME", client_home.path())
        .env("CRUX_SERVER_TOKEN", TEST_TOKEN)
        .env("CRUX_OFFLINE", "1")
        .args(["--actor", "athen", "scan", "src/cli/init.rs"])
        .output()
        .expect("failed to execute remote crux scan");
    llm_thread.join().unwrap();

    let scan_stdout = String::from_utf8_lossy(&scan_out.stdout);
    let scan_stderr = String::from_utf8_lossy(&scan_out.stderr);
    assert!(
        scan_out.status.success(),
        "remote crux scan failed:\nstdout={scan_stdout}\nstderr={scan_stderr}"
    );
    assert!(scan_stdout.contains("[ C R U X ]"), "expected mascot output");

    // 5. Client saved isolated report locally with verified receipt
    let rep_out = Command::new(bin)
        .env("CRUX_HOME", client_home.path())
        .args(["--actor", "athen", "report", "latest"])
        .output()
        .unwrap();
    let rep_stdout = String::from_utf8_lossy(&rep_out.stdout);
    assert!(rep_out.status.success());
    assert!(rep_stdout.contains("Remote security note"));
    assert!(rep_stdout.contains("Remote edge test"));
    assert!(!rep_stdout.contains("[P1] `[UNVERIFIED]` Remote security note"));

    // 6. Server `--ephemeral` wrote ZERO report files to disk
    assert!(!server_reports.exists() || fs::read_dir(&server_reports).unwrap().next().is_none());

    // 7. Remote `crux queue` succeeds against daemon
    let queue_out = Command::new(bin)
        .env("CRUX_HOME", client_home.path())
        .env("CRUX_SERVER_TOKEN", TEST_TOKEN)
        .args(["--actor", "athen", "queue"])
        .output()
        .unwrap();
    let queue_stdout = String::from_utf8_lossy(&queue_out.stdout);
    assert!(queue_out.status.success(), "remote queue failed: {queue_stdout}");
    assert!(queue_stdout.contains("CRUX Remote FIFO Queue"));
}
