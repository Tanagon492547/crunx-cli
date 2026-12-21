use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::tempdir;

#[test]
fn mcp_stdio_keeps_stdout_strictly_clean_jsonrpc() {
    let temp_home = tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_crux");

    let mut child = Command::new(bin)
        .env("CRUX_HOME", temp_home.path())
        .args(["--actor", "athen", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn crux mcp");

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"get_project_brief","arguments":{{}}}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
    }

    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "crux mcp exited non-zero:\nstdout={stdout}\nstderr={stderr}"
    );

    // Non-Negotiable Rule #4: EVERY single stdout line must be valid JSON-RPC 2.0 (zero mascot/banner).
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 3, "expected 3 responses (notification yields none), got: {stdout}");

    for line in &lines {
        let parsed: Value =
            serde_json::from_str(line).unwrap_or_else(|e| panic!("non-JSON stdout line: {line} ({e})"));
        assert_eq!(parsed["jsonrpc"], "2.0");
    }

    let r2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 4);

    let r3: Value = serde_json::from_str(lines[2]).unwrap();
    let brief_text = r3["result"]["content"][0]["text"].as_str().unwrap();
    let brief_json: Value = serde_json::from_str(brief_text).unwrap();
    assert_eq!(brief_json["status"], "OK");
    assert_eq!(brief_json["actor"], "athen");
}
