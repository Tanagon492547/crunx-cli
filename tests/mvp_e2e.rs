use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

use tempfile::tempdir;

#[test]
fn phase1_mvp_end_to_end_scan_isolated_report_and_mascot() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // `--focus all` executes 2 micro-tasks: (1) Security & Bug, (2) Edge Test Cases.
    let replies = vec![
        r#"{"findings":[{"id":"SEC-01","severity":"P1","source":"ai","category":"security","file":"src/cli/init.rs","line":1,"title":"Validate overwrite flag","description":"Confirm force behavior","fix_suggestion":"Document --force clearly","evidence":{"file":"src/cli/init.rs","line_start":1,"line_end":1,"snippet":"use anyhow::Result;"}}],"test_cases":[]}"#.to_string(),
        r#"{"findings":[],"test_cases":[{"title":"Init refuses overwrite without force","target_file":"src/cli/init.rs","scenario_type":"negative","steps":["Run init twice"],"expected_result":"Second run returns error","code_snippet":null}]}"#.to_string(),
    ];

    let server = thread::spawn(move || {
        for inner in replies {
            let (mut stream, _) = listener.accept().unwrap();
            // Drain the full HTTP request before responding so Windows Winsock does not RST large POST bodies.
            let mut buf = [0u8; 65536];
            let mut received = Vec::new();
            let mut expected_total: Option<usize> = None;
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        received.extend_from_slice(&buf[..n]);
                        if expected_total.is_none() {
                            if let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                                let header = String::from_utf8_lossy(&received[..pos]);
                                let cl = header
                                    .lines()
                                    .find_map(|l| {
                                        let lower = l.to_ascii_lowercase();
                                        lower
                                            .strip_prefix("content-length:")
                                            .and_then(|v| v.trim().parse::<usize>().ok())
                                    })
                                    .unwrap_or(0);
                                expected_total = Some(pos + 4 + cl);
                            }
                        }
                        if expected_total.is_some_and(|t| received.len() >= t) {
                            break;
                        }
                    }
                }
            }

            let payload = serde_json::json!({
                "model": "qwen2.5-coder:7b",
                "choices": [{ "message": { "content": inner } }],
                "usage": { "prompt_tokens": 900, "completion_tokens": 180 }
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

    let temp_home = tempdir().unwrap();
    let reports_dir = temp_home.path().join("reports");
    let config_toml = format!(
        r#"
[hardware]
max_concurrency = 1
vram_headroom_mb = 768
ram_headroom_percent = 0

[queue]
db_path = "{db}"
reports_dir = "{reports}"
retention_days = 7
max_chunks_per_job = 15
job_timeout_sec = 900
show_actor_names = true

[budget]
default_context_tokens = 8192
max_output_tokens = 2048

[providers.local_main]
type = "openai-compatible"
base_url = "http://{addr}/v1"
model = "qwen2.5-coder:7b"

[routing]
summarize = "local_main"
scan = "local_main"
deep_audit = "local_main"
"#,
        db = temp_home.path().join("queue.db").to_string_lossy().replace('\\', "/"),
        reports = reports_dir.to_string_lossy().replace('\\', "/"),
    );
    fs::write(temp_home.path().join("config.toml"), config_toml).unwrap();

    let bin = env!("CARGO_BIN_EXE_crux");

    // 1. Run `crux scan src/cli/init.rs` (2 micro-tasks + SQLite checkpoints + isolated report, offline mode for fast deterministic test)
    let scan_out = Command::new(bin)
        .env("CRUX_HOME", temp_home.path())
        .env("CRUX_OFFLINE", "1")
        .args(["--actor", "athen", "scan", "src/cli/init.rs"])
        .output()
        .expect("failed to execute crux scan");

    server.join().unwrap();
    let scan_stdout = String::from_utf8_lossy(&scan_out.stdout);
    let scan_stderr = String::from_utf8_lossy(&scan_out.stderr);
    assert!(
        scan_out.status.success(),
        "crux scan failed:\nstdout={scan_stdout}\nstderr={scan_stderr}"
    );
    assert!(scan_stdout.contains("[ C R U X ]"), "expected Braille mascot in output");
    assert!(scan_stdout.contains("P1:"), "expected findings breakdown in summary");

    // 2. Run `crux report latest` and verify fused Security + Test Case Markdown output
    let rep_out = Command::new(bin)
        .env("CRUX_HOME", temp_home.path())
        .args(["--actor", "athen", "report", "latest"])
        .output()
        .expect("failed to execute crux report latest");

    let rep_stdout = String::from_utf8_lossy(&rep_out.stdout);
    assert!(rep_out.status.success(), "crux report latest failed");
    assert!(rep_stdout.contains("[P1] Validate overwrite flag"));
    assert!(rep_stdout.contains("Init refuses overwrite without force"));

    // 3. Run `crux status` and verify SQLite queue tracked completed 2/2 chunks
    let status_out = Command::new(bin)
        .env("CRUX_HOME", temp_home.path())
        .args(["status"])
        .output()
        .expect("failed to execute crux status");
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_out.status.success(), "crux status failed");
    assert!(status_stdout.contains("completed"));
    assert!(status_stdout.contains("2/2 chunks"));
}
