use tempfile::tempdir;

use crate::config::machine::QueueConfig;
use crate::hardware::BasicConcurrencyGuard;
use crate::queue::model::{JobStatus, NewJobRequest};
use crate::queue::QueueManager;

fn req(project_id: &str, actor: &str, target: &str, chunks: usize) -> NewJobRequest {
    NewJobRequest {
        project_id: project_id.to_string(),
        actor: actor.to_string(),
        project_name: project_id.to_string(),
        target: target.to_string(),
        total_chunks: chunks,
    }
}

#[test]
fn enforces_strict_fifo_tickets_and_actor_privacy() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("queue.db");
    let mut cfg = QueueConfig::default();
    cfg.show_actor_names = true;

    let qm = QueueManager::open(&db, cfg.clone()).unwrap();
    let b = qm.enqueue(&req("proj-a", "bob", "src/auth.rs", 2)).unwrap();
    let a = qm.enqueue(&req("proj-a", "alice", "src/pay.rs", 3)).unwrap();

    assert_eq!(b.ticket().position, 1);
    assert!(b.ticket().ahead_actors.is_empty());
    assert_eq!(a.ticket().position, 2);
    assert_eq!(a.ticket().ahead_actors, vec!["bob"]);
    assert!(a.ticket().estimated_wait_sec > 0);

    // Concurrency = 1: bob dequeues first; second dequeue waits until bob finishes.
    let guard = BasicConcurrencyGuard::new(1);
    let first = qm.dequeue_next(&guard).unwrap().expect("bob should run first");
    assert_eq!(first.actor, "bob");
    assert!(qm.dequeue_next(&guard).unwrap().is_none());

    qm.mark_completed(&first.id, Some("/tmp/rep.md")).unwrap();
    let second = qm.dequeue_next(&guard).unwrap().expect("alice should run next");
    assert_eq!(second.actor, "alice");

    // Privacy toggle hides teammate names
    cfg.show_actor_names = false;
    let qm_private = QueueManager::open(&db, cfg).unwrap();
    let c = qm_private.enqueue(&req("proj-a", "carol", "src/x.rs", 1)).unwrap();
    assert_eq!(c.ticket().ahead_actors, vec!["teammate"]);
}

#[test]
fn deduplicates_identical_active_job_ue07() {
    let dir = tempdir().unwrap();
    let qm = QueueManager::open(&dir.path().join("queue.db"), QueueConfig::default()).unwrap();

    let first = qm.enqueue(&req("proj-a", "athen", "src/lib.rs", 2)).unwrap();
    let second = qm.enqueue(&req("proj-a", "athen", "src/lib.rs", 2)).unwrap();

    assert!(!first.is_deduplicated());
    assert!(second.is_deduplicated());
    assert_eq!(first.ticket().job_id, second.ticket().job_id);
}

#[test]
fn persists_checkpoints_across_restarts_and_scopes_projects() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("queue.db");

    let job_a_id = {
        let qm = QueueManager::open(&db, QueueConfig::default()).unwrap();
        let a = qm.enqueue(&req("proj-a", "athen", "src/a.rs", 3)).unwrap();
        let _b = qm.enqueue(&req("proj-b", "athen", "src/b.rs", 1)).unwrap();
        qm.save_checkpoint(&a.ticket().job_id, 0, r#"{"chunk":0}"#, "chunk 1/3")
            .unwrap();
        qm.save_checkpoint(&a.ticket().job_id, 1, r#"{"chunk":1}"#, "chunk 2/3")
            .unwrap();
        a.ticket().job_id.clone()
    };

    // Simulate process restart by reopening SQLite DB from disk.
    let qm = QueueManager::open(&db, QueueConfig::default()).unwrap();
    let job = qm.get_job(&job_a_id).unwrap().unwrap();
    assert_eq!(job.completed_chunks, 2);

    let cps = qm.load_checkpoints(&job_a_id).unwrap();
    assert_eq!(cps.len(), 2);
    assert_eq!(cps[0].chunk_index, 0);
    assert_eq!(cps[1].chunk_index, 1);

    // Project scoping isolates proj-a from proj-b; None (--all) returns both.
    assert_eq!(qm.list_queue(Some("proj-a"), false).unwrap().len(), 1);
    assert_eq!(qm.list_queue(None, false).unwrap().len(), 2);
}

#[test]
fn enforces_fairness_guard_and_cancellation() {
    let dir = tempdir().unwrap();
    let mut cfg = QueueConfig::default();
    cfg.max_chunks_per_job = 4;
    let qm = QueueManager::open(&dir.path().join("queue.db"), cfg).unwrap();

    let err = qm
        .enqueue(&req("proj-a", "athen", ".", 10))
        .expect_err("must reject chunks above max_chunks_per_job");
    assert!(err.to_string().contains("UE-03"));

    let ok = qm.enqueue(&req("proj-a", "athen", "src/a.rs", 2)).unwrap();
    // Cancelling with wrong project scope fails; matching project scope succeeds.
    assert!(!qm.cancel_job(&ok.ticket().job_id, Some("proj-other")).unwrap());
    assert!(qm.cancel_job(&ok.ticket().job_id, Some("proj-a")).unwrap());
    assert_eq!(
        qm.get_job(&ok.ticket().job_id).unwrap().unwrap().status,
        JobStatus::Cancelled
    );
}

#[test]
fn migrates_legacy_jobs_table_and_aggregates_token_ledger() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("legacy.db");

    // Simulate pre-Token-Ledger schema with an existing row.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE jobs (
                id TEXT PRIMARY KEY, project_id TEXT NOT NULL, actor TEXT NOT NULL,
                project_name TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL,
                current_step TEXT NOT NULL, total_chunks INTEGER NOT NULL,
                completed_chunks INTEGER NOT NULL DEFAULT 0, report_path TEXT,
                created_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER
            );
            INSERT INTO jobs (id, project_id, actor, project_name, target, status, current_step, total_chunks, created_at)
            VALUES ('legacy01', 'proj-a', 'bob', 'proj-a', 'src/old.rs', 'completed', 'done', 1, 1700000000000);",
        )
        .unwrap();
    }

    let qm = QueueManager::open(&db, QueueConfig::default()).unwrap();
    assert!(qm.get_job("legacy01").unwrap().is_some());

    let j1 = qm.enqueue(&req("proj-a", "alice", "src/a.rs", 1)).unwrap();
    let j2 = qm.enqueue(&req("proj-a", "bob", "src/b.rs", 1)).unwrap();
    let j3 = qm.enqueue(&req("proj-b", "carol", "src/c.rs", 1)).unwrap();

    qm.record_token_usage(
        &j1.ticket().job_id,
        &crate::reporters::model::TokenStats {
            raw_context_tokens: 4000,
            prompt_tokens: 1500,
            completion_tokens: 300,
            distill_saved_tokens: 2500,
            provider_mode: "local".to_string(),
            estimated_cloud_tokens_saved: 4300,
        },
    )
    .unwrap();
    qm.mark_completed(&j1.ticket().job_id, None).unwrap();

    qm.record_token_usage(
        &j2.ticket().job_id,
        &crate::reporters::model::TokenStats {
            raw_context_tokens: 2000,
            prompt_tokens: 1000,
            completion_tokens: 200,
            distill_saved_tokens: 1000,
            provider_mode: "local".to_string(),
            estimated_cloud_tokens_saved: 2200,
        },
    )
    .unwrap();
    qm.mark_completed(&j2.ticket().job_id, None).unwrap();

    qm.record_token_usage(
        &j3.ticket().job_id,
        &crate::reporters::model::TokenStats {
            raw_context_tokens: 6000,
            prompt_tokens: 2000,
            completion_tokens: 500,
            distill_saved_tokens: 4000,
            provider_mode: "local".to_string(),
            estimated_cloud_tokens_saved: 6500,
        },
    )
    .unwrap();
    qm.mark_completed(&j3.ticket().job_id, None).unwrap();

    let alice_stats = qm.get_actor_stats(Some("proj-a"), "alice", None).unwrap();
    assert_eq!(alice_stats.jobs_count, 1);
    assert_eq!(alice_stats.distill_saved_tokens, 2500);
    assert_eq!(alice_stats.estimated_cloud_tokens_saved, 4300);

    let board_a = qm.get_leaderboard(Some("proj-a"), None).unwrap();
    assert_eq!(board_a.len(), 2);
    assert_eq!(board_a[0].actor, "alice");
    assert_eq!(board_a[1].actor, "bob");

    let board_all = qm.get_leaderboard(None, None).unwrap();
    assert_eq!(board_all.len(), 3);
    assert_eq!(board_all[0].actor, "carol");
}

#[tokio::test]
async fn acquire_turn_enforces_strict_fifo_without_stealing() {
    use std::sync::Arc;
    use std::time::Duration;

    let dir = tempdir().unwrap();
    let qm = Arc::new(QueueManager::open(&dir.path().join("fifo.db"), QueueConfig::default()).unwrap());
    let guard = BasicConcurrencyGuard::new(1);

    let j1 = qm.enqueue(&req("proj-a", "bob", "src/1.rs", 1)).unwrap();
    let j2 = qm.enqueue(&req("proj-a", "alice", "src/2.rs", 1)).unwrap();
    let id1 = j1.ticket().job_id.clone();
    let id2 = j2.ticket().job_id.clone();

    // Job 2 tries to acquire BEFORE job 1 -> must wait and NEVER steal job 1's slot.
    let qm2 = Arc::clone(&qm);
    let id2_wait = id2.clone();
    let waiter = tokio::spawn(async move {
        let g = BasicConcurrencyGuard::new(1);
        qm2.acquire_turn(&id2_wait, &g, Duration::from_secs(5)).await
    });

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(qm.get_job(&id2).unwrap().unwrap().status, JobStatus::Queued);

    // Job 1 acquires cleanly and runs.
    qm.acquire_turn(&id1, &guard, Duration::from_secs(5)).await.unwrap();
    assert_eq!(qm.get_job(&id1).unwrap().unwrap().status, JobStatus::Running);
    assert_eq!(qm.get_job(&id2).unwrap().unwrap().status, JobStatus::Queued);

    // Completing job 1 unblocks job 2.
    qm.mark_completed(&id1, None).unwrap();
    waiter.await.unwrap().unwrap();
    assert_eq!(qm.get_job(&id2).unwrap().unwrap().status, JobStatus::Running);

    // Server restart cleanup fails remaining active jobs.
    let cleared = qm.fail_all_active("server_restarted").unwrap();
    assert_eq!(cleared, 1);
    assert_eq!(qm.get_job(&id2).unwrap().unwrap().status, JobStatus::Failed);
}

#[tokio::test]
async fn multi_worker_allows_parallel_slots_and_respects_dynamic_backpressure() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use crate::hardware::{DynamicResourceGuard, ResourceSnapshot};

    let dir = tempdir().unwrap();
    let qm = Arc::new(
        QueueManager::open(&dir.path().join("multi.db"), QueueConfig::default()).unwrap(),
    );
    let vram_free = Arc::new(AtomicU64::new(400));
    let build_guard = |vram: Arc<AtomicU64>| {
        Arc::new(DynamicResourceGuard::with_probe(
            2,
            768,
            20,
            Duration::ZERO,
            Arc::new(move || ResourceSnapshot {
                total_ram_mb: 32_768,
                available_ram_mb: 20_000,
                vram_total_mb: Some(4_096),
                vram_free_mb: Some(vram.load(Ordering::Relaxed)),
            }),
        ))
    };

    let j1 = qm.enqueue(&req("proj-a", "alice", "src/1.rs", 1)).unwrap();
    let j2 = qm.enqueue(&req("proj-a", "bob", "src/2.rs", 1)).unwrap();
    let j3 = qm.enqueue(&req("proj-a", "carol", "src/3.rs", 1)).unwrap();
    let id1 = j1.ticket().job_id.clone();
    let id2 = j2.ticket().job_id.clone();
    let id3 = j3.ticket().job_id.clone();

    // Slot 0 acquires immediately even with 400 MB free VRAM (anti-deadlock).
    let g1 = build_guard(Arc::clone(&vram_free));
    qm.acquire_turn(&id1, g1.as_ref(), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(qm.get_job(&id1).unwrap().unwrap().status, JobStatus::Running);

    // Slot 1 is deferred with `waiting_resources` while free VRAM (400 MB) < headroom (768 MB).
    let qm2 = Arc::clone(&qm);
    let id2_bg = id2.clone();
    let g2 = build_guard(Arc::clone(&vram_free));
    let w2 = tokio::spawn(async move {
        qm2.acquire_turn(&id2_bg, g2.as_ref(), Duration::from_secs(5))
            .await
    });

    tokio::time::sleep(Duration::from_millis(250)).await;
    let j2_waiting = qm.get_job(&id2).unwrap().unwrap();
    assert_eq!(j2_waiting.status, JobStatus::Queued);
    assert!(
        j2_waiting.current_step.starts_with("waiting_resources"),
        "unexpected step: {}",
        j2_waiting.current_step
    );

    // Raising free VRAM unblocks worker 2 so BOTH J1 and J2 run in parallel.
    vram_free.store(4_096, Ordering::Relaxed);
    w2.await.unwrap().unwrap();
    assert_eq!(qm.get_job(&id1).unwrap().unwrap().status, JobStatus::Running);
    assert_eq!(qm.get_job(&id2).unwrap().unwrap().status, JobStatus::Running);

    // Worker 3 waits while max_concurrency (2) is saturated, then claims after J1 completes.
    let qm3 = Arc::clone(&qm);
    let id3_bg = id3.clone();
    let g3 = build_guard(Arc::clone(&vram_free));
    let w3 = tokio::spawn(async move {
        qm3.acquire_turn(&id3_bg, g3.as_ref(), Duration::from_secs(5))
            .await
    });

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(qm.get_job(&id3).unwrap().unwrap().status, JobStatus::Queued);

    qm.mark_completed(&id1, None).unwrap();
    w3.await.unwrap().unwrap();
    assert_eq!(qm.get_job(&id3).unwrap().unwrap().status, JobStatus::Running);
}

#[test]
fn reclaim_timed_out_jobs_preserves_active_job_with_recent_checkpoint() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("queue.db");
    let mut cfg = QueueConfig::default();
    cfg.job_timeout_sec = 60;
    let qm = QueueManager::open(&db, cfg).unwrap();

    let active = qm.enqueue(&req("proj-a", "alice", "src/active.rs", 5)).unwrap();
    let stale = qm.enqueue(&req("proj-a", "bob", "src/stale.rs", 5)).unwrap();
    let active_id = active.ticket().job_id.clone();
    let stale_id = stale.ticket().job_id.clone();

    let old_ms = chrono::Utc::now().timestamp_millis() - 120_000;
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE jobs SET status = 'running', started_at = ?1 WHERE id IN (?2, ?3)",
            rusqlite::params![old_ms, active_id, stale_id],
        )
        .unwrap();
    }

    // Active job just finished a chunk checkpoint -> MUST NOT be reclaimed.
    qm.save_checkpoint(&active_id, 0, r#"{"findings":[],"test_cases":[]}"#, "security (1/5)")
        .unwrap();

    let reclaimed = qm.reclaim_timed_out_jobs().unwrap();
    assert_eq!(reclaimed, 1);
    assert_eq!(qm.get_job(&active_id).unwrap().unwrap().status, JobStatus::Running);
    assert_eq!(qm.get_job(&stale_id).unwrap().unwrap().status, JobStatus::Failed);
}

#[test]
fn reclaim_stale_queued_jobs_preserves_queued_job_while_another_is_running() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("queue_stale.db");
    let mut cfg = QueueConfig::default();
    cfg.job_timeout_sec = 60;
    let qm = QueueManager::open(&db, cfg).unwrap();

    let runner = qm.enqueue(&req("proj-a", "alice", "src/run.rs", 5)).unwrap();
    let waiter = qm.enqueue(&req("proj-b", "bob", "src/wait.rs", 5)).unwrap();
    let run_id = runner.ticket().job_id.clone();
    let wait_id = waiter.ticket().job_id.clone();

    let old_ms = chrono::Utc::now().timestamp_millis() - 120_000;
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE jobs SET status = 'running', started_at = ?1 WHERE id = ?2",
            rusqlite::params![old_ms, run_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE jobs SET created_at = ?1 WHERE id = ?2",
            rusqlite::params![old_ms, wait_id],
        )
        .unwrap();
    }

    // While another job is actively running, the queued job MUST NOT be reclaimed as queued_stale.
    assert_eq!(qm.reclaim_stale_queued_jobs().unwrap(), 0);
    assert_eq!(qm.get_job(&wait_id).unwrap().unwrap().status, JobStatus::Queued);

    // Once no job is running, the abandoned queued job IS reclaimed.
    qm.mark_completed(&run_id, None).unwrap();
    assert_eq!(qm.reclaim_stale_queued_jobs().unwrap(), 1);
    let after = qm.get_job(&wait_id).unwrap().unwrap();
    assert_eq!(after.status, JobStatus::Failed);
    assert_eq!(after.current_step, "queued_stale");
}

#[test]
fn model_benchmarks_separate_local_vs_cloud_and_backfill_legacy_model_from_feedback() {
    use crate::queue::feedback::FeedbackInput;

    let dir = tempdir().unwrap();
    let db = dir.path().join("bench.db");
    // Simulate legacy DB missing `jobs.model`.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE jobs (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                actor TEXT NOT NULL,
                project_name TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                current_step TEXT NOT NULL,
                total_chunks INTEGER NOT NULL,
                completed_chunks INTEGER NOT NULL DEFAULT 0,
                report_path TEXT,
                created_at INTEGER NOT NULL,
                started_at INTEGER,
                finished_at INTEGER
            );",
        )
        .unwrap();
    }

    let qm = QueueManager::open(&db, QueueConfig::default()).unwrap();
    let j_local = qm.enqueue(&req("proj-a", "alice", "src/a.ts", 2)).unwrap().ticket().job_id.clone();
    let j_cloud = qm.enqueue(&req("proj-a", "alice", "src/b.ts", 2)).unwrap().ticket().job_id.clone();
    let j_legacy = qm.enqueue(&req("proj-a", "bob", "src/c.ts", 1)).unwrap().ticket().job_id.clone();

    let now = chrono::Utc::now().timestamp_millis();
    qm.record_token_usage_with_model(
        &j_local,
        &crate::reporters::model::TokenStats {
            raw_context_tokens: 5000,
            prompt_tokens: 2000,
            completion_tokens: 600,
            distill_saved_tokens: 3000,
            provider_mode: "local".to_string(),
            estimated_cloud_tokens_saved: 5600,
        },
        "qwen4:35b-a3b",
    )
    .unwrap();
    qm.mark_completed(&j_local, None).unwrap();

    qm.record_token_usage_with_model(
        &j_cloud,
        &crate::reporters::model::TokenStats {
            raw_context_tokens: 5000,
            prompt_tokens: 2100,
            completion_tokens: 700,
            distill_saved_tokens: 2900,
            provider_mode: "cloud".to_string(),
            estimated_cloud_tokens_saved: 0,
        },
        "qwen/qwen4-35b-a3b",
    )
    .unwrap();
    qm.mark_completed(&j_cloud, None).unwrap();

    // Legacy job has empty `jobs.model`, backfilled via feedback.model.
    qm.record_token_usage(
        &j_legacy,
        &crate::reporters::model::TokenStats {
            raw_context_tokens: 4000,
            prompt_tokens: 1500,
            completion_tokens: 400,
            distill_saved_tokens: 2500,
            provider_mode: "cloud".to_string(),
            estimated_cloud_tokens_saved: 0,
        },
    )
    .unwrap();
    qm.mark_completed(&j_legacy, None).unwrap();

    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE jobs SET started_at = ?1, finished_at = ?2 WHERE id = ?3",
            rusqlite::params![now - 10_000, now, j_local],
        )
        .unwrap();
        conn.execute(
            "UPDATE jobs SET started_at = ?1, finished_at = ?2 WHERE id = ?3",
            rusqlite::params![now - 4_000, now, j_cloud],
        )
        .unwrap();
    }

    for (job, model, verdict) in [
        (&j_local, "qwen4:35b-a3b", "valid"),
        (&j_local, "qwen4:35b-a3b", "valid"),
        (&j_local, "qwen4:35b-a3b", "fp"),
        (&j_cloud, "qwen/qwen4-35b-a3b", "valid"),
        (&j_legacy, "legacy-model", "valid"),
        (&j_legacy, "static:gitleaks", "fp"),
    ] {
        qm.record_feedback(&FeedbackInput {
            project_id: "proj-a".to_string(),
            job_id: Some(job.clone()),
            finding_id: "SEC-001".to_string(),
            model: Some(model.to_string()),
            actor: "alice".to_string(),
            verdict: verdict.to_string(),
            pattern_key: "test-pat".to_string(),
            reason: "check".to_string(),
            scope: "project".to_string(),
        })
        .unwrap();
    }

    let rows = qm.get_model_benchmarks(Some("proj-a"), None).unwrap();
    let local_row = rows
        .iter()
        .find(|r| r.model == "qwen4:35b-a3b" && r.provider_mode == "local")
        .expect("local row");
    assert_eq!(local_row.runs, 1);
    assert!((local_row.avg_duration_sec - 10.0).abs() < 0.05);
    assert_eq!(local_row.valid_count, 2);
    assert_eq!(local_row.fp_count, 1);
    assert!((local_row.precision_pct.unwrap() - 66.666).abs() < 0.1);

    let cloud_row = rows
        .iter()
        .find(|r| r.model == "qwen/qwen4-35b-a3b" && r.provider_mode == "cloud")
        .expect("cloud row");
    assert_eq!(cloud_row.runs, 1);
    assert!((cloud_row.avg_duration_sec - 4.0).abs() < 0.05);
    assert_eq!(cloud_row.valid_count, 1);
    assert!((cloud_row.precision_pct.unwrap() - 100.0).abs() < 0.01);

    let legacy_row = rows
        .iter()
        .find(|r| r.model == "legacy-model" && r.provider_mode == "cloud")
        .expect("legacy backfilled row");
    assert_eq!(legacy_row.runs, 1);
    assert_eq!(legacy_row.valid_count, 1);

    let static_row = rows
        .iter()
        .find(|r| r.model == "static:gitleaks" && r.provider_mode == "static")
        .expect("static bucket row");
    assert_eq!(static_row.fp_count, 1);
}

#[tokio::test]
async fn head_queued_job_does_not_timeout_while_another_job_is_running() {
    use std::sync::Arc;
    use std::time::Duration;

    let dir = tempdir().unwrap();
    let db = dir.path().join("queue_head_wait.db");
    let qm = Arc::new(QueueManager::open(&db, QueueConfig::default()).unwrap());

    let j1 = qm
        .enqueue(&req("proj-a", "alice", "src/a.rs", 2))
        .unwrap()
        .ticket()
        .job_id
        .clone();
    let j2 = qm
        .enqueue(&req("proj-b", "bob", "src/b.rs", 2))
        .unwrap()
        .ticket()
        .job_id
        .clone();

    let guard = BasicConcurrencyGuard::new(1);
    qm.acquire_turn(&j1, &guard, Duration::from_secs(5))
        .await
        .unwrap();

    let qm2 = Arc::clone(&qm);
    let j2_bg = j2.clone();
    let waiter = tokio::spawn(async move {
        let g = BasicConcurrencyGuard::new(1);
        // Short 150ms wait timeout; j1 runs for 350ms so j2 MUST reset deadline while running > 0.
        qm2.acquire_turn(&j2_bg, &g, Duration::from_millis(150))
            .await
    });

    tokio::time::sleep(Duration::from_millis(350)).await;
    qm.mark_completed(&j1, None).unwrap();

    waiter
        .await
        .unwrap()
        .expect("head queued job must not hit queue_wait_timeout while another job is running");
    assert_eq!(qm.get_job(&j2).unwrap().unwrap().status, JobStatus::Running);
}
