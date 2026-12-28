use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};

use reqwest::{Client, StatusCode};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::config::machine::{MachineConfig, ProviderConfig, ProviderType};
use crate::config::project::ProjectConfig;
use crate::config::EffectiveConfig;
use crate::queue::QueueManager;
use crate::server::auth::RateLimiter;
use crate::server::build_router;
use crate::server::dto::{RemoteCodeNode, SubmitJobRequest, SubmitJobResponse};
use crate::server::routes::ServerState;

const TEST_TOKEN: &str = "TEST_CRUX_DAEMON_TOKEN_001";

async fn spawn_mock_llm() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 16384];
            let _ = socket.read(&mut buf).await;
            let body = r#"{"model":"mock:7b","choices":[{"message":{"content":"{\"findings\":[],\"test_cases\":[]}"}}],"usage":{"prompt_tokens":100,"completion_tokens":20}}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(reply.as_bytes()).await;
        }
    });
    (format!("http://{addr}/v1"), handle)
}

async fn spawn_test_server(
    dir: &std::path::Path,
    llm_base_url: String,
    rate_limit: u32,
    max_request_mb: usize,
    ephemeral: bool,
) -> (String, std::path::PathBuf) {
    let reports_dir = dir.join("reports");
    let db_path = dir.join("queue.db");
    let mut machine = MachineConfig::default();
    machine.hardware.ram_headroom_percent = 0;
    machine.server.rate_limit_per_minute = rate_limit;
    machine.server.max_request_mb = max_request_mb;
    machine.providers.insert(
        "local_main".to_string(),
        ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(llm_base_url),
            model: "mock:7b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        },
    );

    let queue = Arc::new(QueueManager::open(&db_path, machine.queue.clone()).unwrap());
    let effective = EffectiveConfig {
        machine,
        project: ProjectConfig::default(),
        db_path,
        reports_dir: reports_dir.clone(),
        resolved_concurrency: 1,
    };

    let poll_limit = rate_limit.saturating_mul(4).max(120);
    let state = Arc::new(ServerState {
        expected_token: TEST_TOKEN.to_string(),
        effective,
        config_path: None,
        queue,
        rate_limiter: Arc::new(RateLimiter::new(rate_limit)),
        poll_rate_limiter: Arc::new(RateLimiter::new(poll_limit)),
        server_ephemeral: ephemeral,
        ephemeral_reports: Arc::new(Mutex::new(HashMap::new())),
        running_tasks: Arc::new(Mutex::new(HashMap::new())),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (format!("http://{addr}"), reports_dir)
}

fn sample_req(project_id: &str, actor: &str, content: &str) -> SubmitJobRequest {
    SubmitJobRequest {
        project_id: project_id.to_string(),
        actor: actor.to_string(),
        project_name: "demo".to_string(),
        target_scope: "src/app.rs".to_string(),
        focus: "security".to_string(),
        route: None,
        ephemeral: true,
        brief_content: "brief".to_string(),
        brief_raw_tokens: 10,
        brief_tokens: 5,
        graph_raw_code_tokens: 20,
        nodes: vec![RemoteCodeNode {
            rel_path: "src/app.rs".to_string(),
            hop: 0,
            is_skeleton: false,
            content: content.to_string(),
            estimated_tokens: 10,
        }],
        static_findings: Vec::new(),
    }
}

#[tokio::test]
async fn enforces_auth_rate_limit_body_limit_isolation_and_ephemeral() {
    let dir = tempdir().unwrap();
    let (llm_url, _llm) = spawn_mock_llm().await;
    let (base, reports_dir) = spawn_test_server(dir.path(), llm_url, 10, 1, true).await;
    let client = Client::new();

    // 1. Health endpoint is public
    let health = client.get(format!("{base}/api/health")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // 2. Missing / wrong Bearer token => 401
    let no_auth = client.get(format!("{base}/api/queue")).send().await.unwrap();
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    let bad_auth = client
        .get(format!("{base}/api/queue"))
        .bearer_auth("WRONG_TOKEN")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_auth.status(), StatusCode::UNAUTHORIZED);

    // 3. Oversized payload (>1MB) => 413
    let huge = "x".repeat(1_200_000);
    let too_big = client
        .post(format!("{base}/api/jobs"))
        .bearer_auth(TEST_TOKEN)
        .json(&sample_req("proj-a", "alice", &huge))
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 4. Submit ephemeral job => 202
    let submit = client
        .post(format!("{base}/api/jobs"))
        .bearer_auth(TEST_TOKEN)
        .json(&sample_req("proj-a", "alice", "fn ok() {}"))
        .send()
        .await
        .unwrap();
    assert_eq!(submit.status(), StatusCode::ACCEPTED);
    let ticket: SubmitJobResponse = submit.json().await.unwrap();

    // 5. Cross-project / cross-actor access => 403 (UE-02)
    let forbidden = client
        .get(format!(
            "{base}/api/jobs/{}?project_id=proj-b&actor=bob",
            ticket.job_id
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // 6. Wait for completion -> first fetch returns report, second fetch returns 410 Gone
    let mut got_report = false;
    for _ in 0..30 {
        let resp = client
            .get(format!(
                "{base}/api/jobs/{}?project_id=proj-a&actor=alice",
                ticket.job_id
            ))
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        if body["status"] == "completed" {
            assert!(body["report"].is_object());
            got_report = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(got_report, "expected ephemeral job to complete and return report");

    let second = client
        .get(format!(
            "{base}/api/jobs/{}?project_id=proj-a&actor=alice",
            ticket.job_id
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::GONE);

    // Ephemeral mode wrote ZERO files to server's reports_dir
    assert!(!reports_dir.exists() || fs::read_dir(&reports_dir).unwrap().next().is_none());
}

#[tokio::test]
async fn rate_limiter_returns_429_with_retry_after() {
    let dir = tempdir().unwrap();
    let (llm_url, _llm) = spawn_mock_llm().await;
    let (base, _) = spawn_test_server(dir.path(), llm_url, 2, 1, true).await;
    let client = Client::new();

    for _ in 0..2 {
        let r = client
            .get(format!("{base}/api/queue"))
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    let blocked = client
        .get(format!("{base}/api/queue"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key("retry-after"));
}

#[tokio::test]
async fn session_login_expiry_and_logout_lifecycle() {
    let dir = tempdir().unwrap();
    let (llm_url, _llm) = spawn_mock_llm().await;
    let reports_dir = dir.path().join("reports");
    let db_path = dir.path().join("queue.db");
    let mut machine = MachineConfig::default();
    machine.server.rate_limit_per_minute = 30;
    machine.server.session_ttl_days = 7;
    machine.providers.insert(
        "local_main".to_string(),
        ProviderConfig {
            provider_type: ProviderType::OpenaiCompatible,
            base_url: Some(llm_url),
            model: "mock:7b".to_string(),
            api_key_env: None,
            timeout_sec: None,
            unload_after_scan: false,
            num_ctx: None,
            think: None,
            structured_output: None,
            api_key: None,
        },
    );
    let queue = Arc::new(QueueManager::open(&db_path, machine.queue.clone()).unwrap());
    let effective = EffectiveConfig {
        machine,
        project: ProjectConfig::default(),
        db_path,
        reports_dir,
        resolved_concurrency: 1,
    };
    let state = Arc::new(ServerState {
        expected_token: TEST_TOKEN.to_string(),
        effective,
        config_path: None,
        queue: Arc::clone(&queue),
        rate_limiter: Arc::new(RateLimiter::new(30)),
        poll_rate_limiter: Arc::new(RateLimiter::new(120)),
        server_ephemeral: true,
        ephemeral_reports: Arc::new(Mutex::new(HashMap::new())),
        running_tasks: Arc::new(Mutex::new(HashMap::new())),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://{addr}");
    let client = Client::new();

    // 1. Wrong passphrase -> 401
    let bad = client
        .post(format!("{base}/api/auth/login"))
        .json(&serde_json::json!({
            "actor": "athen",
            "device_name": "laptop",
            "passphrase": "WRONG_PASSPHRASE"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid passphrase -> issues session_token
    let ok = client
        .post(format!("{base}/api/auth/login"))
        .json(&serde_json::json!({
            "actor": "athen",
            "device_name": "laptop",
            "passphrase": TEST_TOKEN
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let body: crate::server::dto::LoginResponse = ok.json().await.unwrap();
    assert!(body.session_token.starts_with("crux_s_"));

    // 3. Session token works on protected endpoint
    let q = client
        .get(format!("{base}/api/queue"))
        .bearer_auth(&body.session_token)
        .send()
        .await
        .unwrap();
    assert_eq!(q.status(), StatusCode::OK);

    // 4. Logout revokes session -> subsequent request returns 401
    let out = client
        .post(format!("{base}/api/auth/logout"))
        .bearer_auth(&body.session_token)
        .send()
        .await
        .unwrap();
    assert_eq!(out.status(), StatusCode::OK);
    let after_logout = client
        .get(format!("{base}/api/queue"))
        .bearer_auth(&body.session_token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);

    // 5. Expired session -> 401 with renewal hint
    let expired_tok = "TEST_EXPIRED_SESSION_001";
    queue.create_session(expired_tok, "athen", "laptop", 7).unwrap();
    queue.force_expire_session_for_test(expired_tok).unwrap();
    let exp_resp = client
        .get(format!("{base}/api/queue"))
        .bearer_auth(expired_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(exp_resp.status(), StatusCode::UNAUTHORIZED);
    let exp_text = exp_resp.text().await.unwrap();
    assert!(exp_text.to_ascii_lowercase().contains("expired"));
}

#[tokio::test]
async fn remote_poll_recovers_from_http_429_retry_after() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_handle = tokio::spawn(async move {
        // 1. POST /api/jobs -> 202 Accepted
        let (mut s1, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 8192];
        let _ = s1.read(&mut buf).await;
        let submit_body = serde_json::json!({
            "status": "queued",
            "job_id": "job-429-test",
            "position": 1,
            "ahead_actors": [],
            "estimated_wait_sec": 2,
            "micro_tasks": 1
        })
        .to_string();
        let r1 = format!(
            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            submit_body.len(),
            submit_body
        );
        let _ = s1.write_all(r1.as_bytes()).await;

        // 2. First GET /api/jobs/job-429-test -> 429 Too Many Requests + Retry-After: 1
        let (mut s2, _) = listener.accept().await.unwrap();
        let _ = s2.read(&mut buf).await;
        let rl_body = r#"{"error":"Rate limit exceeded","retry_after_sec":1}"#;
        let r2 = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            rl_body.len(),
            rl_body
        );
        let _ = s2.write_all(r2.as_bytes()).await;

        // 3. Second GET /api/jobs/job-429-test -> 200 OK completed with ScanReport
        let (mut s3, _) = listener.accept().await.unwrap();
        let _ = s3.read(&mut buf).await;
        let done_body = serde_json::json!({
            "job_id": "job-429-test",
            "project_id": "proj-a",
            "actor": "alice",
            "status": "completed",
            "current_step": "done",
            "completed_chunks": 1,
            "total_chunks": 1,
            "report": {
                "job_id": "job-429-test",
                "project_id": "proj-a",
                "actor": "alice",
                "project_name": "demo",
                "target_scope": "src/app.rs",
                "model": "mock:7b",
                "created_at": "2026-12-21T00:00:00Z",
                "duration_ms": 1200,
                "token_stats": {
                    "raw_context_tokens": 10,
                    "prompt_tokens": 8,
                    "completion_tokens": 4,
                    "distill_saved_tokens": 2,
                    "provider_mode": "local",
                    "estimated_cloud_tokens_saved": 8
                },
                "findings": [],
                "test_cases": []
            }
        })
        .to_string();
        let r3 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            done_body.len(),
            done_body
        );
        let _ = s3.write_all(r3.as_bytes()).await;
    });

    let base = format!("http://{addr}");
    let req = sample_req("proj-a", "alice", "fn ok() {}");
    let report = crate::cli::remote::submit_and_wait(&base, TEST_TOKEN, &req, 30, true)
        .await
        .expect("submit_and_wait should recover from HTTP 429 Retry-After");
    assert_eq!(report.job_id, "job-429-test");
    server_handle.await.unwrap();
}

#[tokio::test]
async fn poll_rate_limiter_allows_frequent_status_checks_without_starving_submit() {
    let dir = tempdir().unwrap();
    let (llm_url, _llm) = spawn_mock_llm().await;
    let (base, _) = spawn_test_server(dir.path(), llm_url, 2, 1, true).await;
    let client = Client::new();

    // Consumes 1 of 2 from general rate_limiter
    let submit = client
        .post(format!("{base}/api/jobs"))
        .bearer_auth(TEST_TOKEN)
        .json(&sample_req("proj-a", "alice", "fn ok() {}"))
        .send()
        .await
        .unwrap();
    assert_eq!(submit.status(), StatusCode::ACCEPTED);
    let ticket: SubmitJobResponse = submit.json().await.unwrap();

    // 10 consecutive status polls must all succeed (using dedicated poll_rate_limiter)
    for _ in 0..10 {
        let r = client
            .get(format!(
                "{base}/api/jobs/{}?project_id=proj-a&actor=alice",
                ticket.job_id
            ))
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap();
        assert!(
            matches!(r.status(), StatusCode::OK | StatusCode::GONE),
            "unexpected status during polling: {}",
            r.status()
        );
    }

    // General rate_limiter still enforces limit=2 (1 submit + 1 queue = 2 OK, next = 429)
    let q1 = client
        .get(format!("{base}/api/queue"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(q1.status(), StatusCode::OK);
    let q2 = client
        .get(format!("{base}/api/queue"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(q2.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn server_supports_remote_cancel_stats_feedback_and_health_limits() {
    let dir = tempdir().unwrap();
    let (llm_url, _llm) = spawn_mock_llm().await;
    let (base, _) = spawn_test_server(dir.path(), llm_url, 30, 2, true).await;
    let client = Client::new();

    // 1. /api/health returns server limits and active_model for Fair Auto-Batching & clients
    let h: serde_json::Value = client
        .get(format!("{base}/api/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(h["max_chunks_per_job"].as_u64().unwrap() >= 1);
    assert_eq!(h["max_request_mb"].as_u64().unwrap(), 2);
    assert!(h["context_budget_tokens"].as_u64().unwrap() >= 2048);
    assert_eq!(h["active_model"].as_str(), Some("mock:7b"));

    // 2. Submit job -> bob cannot cancel alice's job (UE-02 403), alice CAN cancel (200)
    let submit = client
        .post(format!("{base}/api/jobs"))
        .bearer_auth(TEST_TOKEN)
        .json(&sample_req("proj-a", "alice", "fn ok() {}"))
        .send()
        .await
        .unwrap();
    let ticket: SubmitJobResponse = submit.json().await.unwrap();

    let bad_cancel = client
        .post(format!(
            "{base}/api/jobs/{}/cancel?project_id=proj-a&actor=bob",
            ticket.job_id
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cancel.status(), StatusCode::FORBIDDEN);

    let ok_cancel = client
        .post(format!(
            "{base}/api/jobs/{}/cancel?project_id=proj-a&actor=alice",
            ticket.job_id
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert!(matches!(ok_cancel.status(), StatusCode::OK | StatusCode::CONFLICT));

    // 3. Submit feedback -> /api/stats returns model precision
    let fb = client
        .post(format!("{base}/api/feedback"))
        .bearer_auth(TEST_TOKEN)
        .json(&serde_json::json!({
            "project_id": "proj-a",
            "job_id": ticket.job_id,
            "finding_id": "SEC-001",
            "model": "qwen3:4b",
            "actor": "alice",
            "verdict": "fp",
            "pattern_key": "prisma-sqli",
            "reason": "Parameterized query",
            "scope": "project"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fb.status(), StatusCode::OK);

    let stats: serde_json::Value = client
        .get(format!("{base}/api/stats?project_id=proj-a&actor=alice&leaderboard=true"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let prec = stats["model_precision"].as_array().unwrap();
    assert_eq!(prec.len(), 1);
    assert_eq!(prec[0]["model"], "qwen3:4b");
    assert_eq!(prec[0]["fp_count"], 1);

    // 4. Submit feedback without `model` -> auto-fills Host's active_model (`mock:7b`)
    let fb_auto: crate::server::dto::FeedbackResponse = client
        .post(format!("{base}/api/feedback"))
        .bearer_auth(TEST_TOKEN)
        .json(&serde_json::json!({
            "project_id": "proj-a",
            "job_id": ticket.job_id,
            "finding_id": "SEC-002",
            "model": null,
            "actor": "alice",
            "verdict": "valid",
            "pattern_key": "missing-guard",
            "reason": "Confirmed missing auth check",
            "scope": "project"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 5. GET /api/feedback lists both entries with auto-filled model
    let list_body: crate::server::dto::FeedbackListResponse = client
        .get(format!("{base}/api/feedback?project_id=proj-a&limit=20"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_body.entries.len(), 2);
    let auto_entry = list_body
        .entries
        .iter()
        .find(|e| e.id == fb_auto.id)
        .unwrap();
    assert_eq!(auto_entry.model.as_deref(), Some("mock:7b"));

    // 6. DELETE /api/feedback/{id}: bob blocked (404 UE-02), alice succeeds (200)
    let bob_del = client
        .delete(format!(
            "{base}/api/feedback/{}?project_id=proj-a&actor=bob",
            fb_auto.id
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_del.status(), StatusCode::NOT_FOUND);

    let alice_del = client
        .delete(format!(
            "{base}/api/feedback/{}?project_id=proj-a&actor=alice",
            fb_auto.id
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(alice_del.status(), StatusCode::OK);

    let after_del: crate::server::dto::FeedbackListResponse = client
        .get(format!("{base}/api/feedback?project_id=proj-a&limit=20"))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_del.entries.len(), 1);
}

#[tokio::test]
async fn cancel_aborts_inflight_llm_request_immediately() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<bool>();

    // Simulated slow Ollama server: reads the HTTP request, signals started, then waits for client disconnect (EOF).
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            let _ = eof_tx.send(false);
            return;
        };
        let mut buf = [0u8; 4096];
        let _ = socket.read(&mut buf).await;
        let _ = started_tx.send(());

        let disconnected = loop {
            match tokio::time::timeout(std::time::Duration::from_secs(5), socket.read(&mut buf)).await {
                Ok(Ok(0)) => break true,
                Ok(Ok(_)) => continue,
                Ok(Err(_)) => break true,
                Err(_) => break false,
            }
        };
        let _ = eof_tx.send(disconnected);
    });

    let dir = tempdir().unwrap();
    let (base, _) = spawn_test_server(dir.path(), format!("http://{addr}/v1"), 30, 2, true).await;
    let client = Client::new();

    let submit = client
        .post(format!("{base}/api/jobs"))
        .bearer_auth(TEST_TOKEN)
        .json(&sample_req("proj-a", "alice", "fn slow() {}"))
        .send()
        .await
        .unwrap();
    let ticket: SubmitJobResponse = submit.json().await.unwrap();

    // Wait until the Host worker has an active in-flight HTTP request to the mock LLM.
    tokio::time::timeout(std::time::Duration::from_secs(5), started_rx)
        .await
        .expect("LLM request should start within 5s")
        .expect("oneshot sender dropped");

    let cancel_resp = client
        .post(format!(
            "{base}/api/jobs/{}/cancel?project_id=proj-a&actor=alice",
            ticket.job_id
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);

    // Mock LLM socket must observe EOF immediately (<2s), proving the spawned task & HTTP socket were aborted.
    let eof_seen = tokio::time::timeout(std::time::Duration::from_secs(2), eof_rx)
        .await
        .expect("mock LLM should see socket disconnect within 2s after cancel")
        .expect("eof oneshot dropped");
    assert!(eof_seen);
}

#[tokio::test]
async fn status_check_without_report_preserves_ephemeral_report() {
    let dir = tempdir().unwrap();
    let (llm_url, _llm) = spawn_mock_llm().await;
    let (base, _) = spawn_test_server(dir.path(), llm_url, 30, 2, true).await;
    let client = Client::new();

    let submit = client
        .post(format!("{base}/api/jobs"))
        .bearer_auth(TEST_TOKEN)
        .json(&sample_req("proj-a", "alice", "fn eph() {}"))
        .send()
        .await
        .unwrap();
    let ticket: SubmitJobResponse = submit.json().await.unwrap();

    // Poll with include_report=false until completed
    let mut completed = false;
    for _ in 0..40 {
        let resp = client
            .get(format!(
                "{base}/api/jobs/{}?project_id=proj-a&actor=alice&include_report=false",
                ticket.job_id
            ))
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let st: crate::server::dto::JobStatusResponse = resp.json().await.unwrap();
        assert!(st.report.is_none(), "include_report=false must not include report");
        if st.status == "completed" {
            completed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(completed, "job should reach completed status");

    // Second include_report=false still returns 200 OK with report=null (not consumed!)
    let check2 = client
        .get(format!(
            "{base}/api/jobs/{}?project_id=proj-a&actor=alice&include_report=false",
            ticket.job_id
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(check2.status(), StatusCode::OK);
    let st2: crate::server::dto::JobStatusResponse = check2.json().await.unwrap();
    assert_eq!(st2.status, "completed");
    assert!(st2.report.is_none());

    // Fetch with include_report=true -> returns full report once
    let fetch1 = client
        .get(format!(
            "{base}/api/jobs/{}?project_id=proj-a&actor=alice&include_report=true",
            ticket.job_id
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(fetch1.status(), StatusCode::OK);
    let st_full: crate::server::dto::JobStatusResponse = fetch1.json().await.unwrap();
    assert!(st_full.report.is_some());

    // Subsequent fetch with include_report=true -> 410 Gone
    let fetch2 = client
        .get(format!(
            "{base}/api/jobs/{}?project_id=proj-a&actor=alice&include_report=true",
            ticket.job_id
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(fetch2.status(), StatusCode::GONE);
}

#[tokio::test]
async fn returns_partial_report_for_cancelled_job_with_checkpoints() {
    let dir = tempdir().unwrap();
    let reports_dir = dir.path().join("reports");
    let db_path = dir.path().join("queue.db");
    let mut machine = MachineConfig::default();
    machine.server.rate_limit_per_minute = 30;
    let queue = Arc::new(QueueManager::open(&db_path, machine.queue.clone()).unwrap());
    let enq = queue
        .enqueue(&crate::queue::model::NewJobRequest {
            project_id: "proj-p".to_string(),
            actor: "alice".to_string(),
            project_name: "demo".to_string(),
            target: "src/app.rs".to_string(),
            total_chunks: 3,
        })
        .unwrap();
    let jid = enq.ticket().job_id.clone();
    let payload = crate::reporters::model::LlmScanPayload {
        findings: vec![crate::reporters::model::Finding {
            id: "SEC-1".to_string(),
            severity: crate::reporters::model::Severity::P1,
            source: crate::reporters::model::FindingSource::Ai,
            category: crate::reporters::model::FindingCategory::Security,
            file: "src/app.rs".to_string(),
            line: Some(1),
            title: "Saved partial issue".to_string(),
            description: "Found before cancel".to_string(),
            fix_suggestion: "Fix".to_string(),
            evidence: None,
        }],
        test_cases: Vec::new(),
    };
    queue
        .save_checkpoint(&jid, 0, &serde_json::to_string(&payload).unwrap(), "security (1/3)")
        .unwrap();
    queue.cancel_job(&jid, Some("proj-p")).unwrap();

    let effective = EffectiveConfig {
        machine,
        project: ProjectConfig::default(),
        db_path,
        reports_dir,
        resolved_concurrency: 1,
    };
    let state = Arc::new(ServerState {
        expected_token: TEST_TOKEN.to_string(),
        effective,
        config_path: None,
        queue,
        rate_limiter: Arc::new(RateLimiter::new(30)),
        poll_rate_limiter: Arc::new(RateLimiter::new(120)),
        server_ephemeral: true,
        ephemeral_reports: Arc::new(Mutex::new(HashMap::new())),
        running_tasks: Arc::new(Mutex::new(HashMap::new())),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let resp = Client::new()
        .get(format!(
            "http://{addr}/api/jobs/{jid}?project_id=proj-p&actor=alice&include_report=true"
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let st: crate::server::dto::JobStatusResponse = resp.json().await.unwrap();
    assert_eq!(st.status, "cancelled");
    let report = st.report.expect("expected CRUX-PARTIAL report");
    assert!(report.findings.iter().any(|f| f.id == "CRUX-PARTIAL"));
    assert!(report.findings.iter().any(|f| f.title == "Saved partial issue"));
}
