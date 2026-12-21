use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::machine::{MachineConfig, ProviderType};
use crate::hardware::scanner::probe_live_resources;
use crate::hardware::ResourceGuard;

const DEFAULT_PROBE_TTL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceSnapshot {
    pub total_ram_mb: u64,
    pub available_ram_mb: u64,
    pub vram_total_mb: Option<u64>,
    pub vram_free_mb: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightDecision {
    Allow,
    Defer { reason: String },
}

impl PreflightDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }
}

pub type ResourceProbeFn = Arc<dyn Fn() -> ResourceSnapshot + Send + Sync>;

/// Dynamic Pre-Flight `ResourceGuard` (Phase 4):
/// - Checks live RAM headroom for every slot.
/// - Checks live VRAM headroom strictly for concurrent scaling (`running_jobs >= 1`)
///   so slot 0 never deadlocks on a 4GB VRAM laptop with a pre-loaded model.
/// - Caches probes briefly (1s TTL) so FIFO polling never hammers `nvidia-smi`.
pub struct DynamicResourceGuard {
    max_concurrency: usize,
    vram_headroom_mb: u64,
    ram_headroom_percent: u8,
    probe_ttl: Duration,
    probe: ResourceProbeFn,
    cache: Mutex<Option<(Instant, ResourceSnapshot)>>,
}

impl DynamicResourceGuard {
    pub fn new(max_concurrency: usize, vram_headroom_mb: u64, ram_headroom_percent: u8) -> Self {
        Self::with_probe(
            max_concurrency,
            vram_headroom_mb,
            ram_headroom_percent,
            DEFAULT_PROBE_TTL,
            Arc::new(probe_live_resources),
        )
    }

    pub fn with_probe(
        max_concurrency: usize,
        vram_headroom_mb: u64,
        ram_headroom_percent: u8,
        probe_ttl: Duration,
        probe: ResourceProbeFn,
    ) -> Self {
        Self {
            max_concurrency: max_concurrency.max(1),
            vram_headroom_mb,
            ram_headroom_percent: ram_headroom_percent.min(90),
            probe_ttl,
            probe,
            cache: Mutex::new(None),
        }
    }

    pub fn current_snapshot(&self) -> ResourceSnapshot {
        if self.probe_ttl > Duration::ZERO {
            let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((captured_at, snap)) = *guard {
                if captured_at.elapsed() < self.probe_ttl {
                    return snap;
                }
            }
        }

        // Run probe OUTSIDE the mutex so subprocess latency never blocks concurrent readers.
        let fresh = (self.probe)();
        if self.probe_ttl > Duration::ZERO {
            let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some((Instant::now(), fresh));
        }
        fresh
    }
}

impl ResourceGuard for DynamicResourceGuard {
    fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    fn can_accept(&self, running_jobs: usize) -> bool {
        self.check_preflight(running_jobs).is_allowed()
    }

    fn check_preflight(&self, running_jobs: usize) -> PreflightDecision {
        if running_jobs >= self.max_concurrency {
            return PreflightDecision::Defer {
                reason: format!("Concurrency cap reached ({running_jobs}/{})", self.max_concurrency),
            };
        }

        let snap = self.current_snapshot();
        let min_free_ram = snap
            .total_ram_mb
            .saturating_mul(u64::from(self.ram_headroom_percent))
            / 100;
        if snap.total_ram_mb > 0 && snap.available_ram_mb < min_free_ram {
            return PreflightDecision::Defer {
                reason: format!(
                    "Available RAM {} MB is below {}% headroom ({min_free_ram} MB)",
                    snap.available_ram_mb, self.ram_headroom_percent
                ),
            };
        }

        // Slot 0 anti-deadlock: enforce free-VRAM check strictly for concurrent slots (running >= 1).
        if running_jobs >= 1 {
            if let Some(vram_free) = snap.vram_free_mb {
                if vram_free < self.vram_headroom_mb {
                    return PreflightDecision::Defer {
                        reason: format!(
                            "Free VRAM {vram_free} MB is below {} MB headroom for concurrent slot #{}",
                            self.vram_headroom_mb,
                            running_jobs + 1
                        ),
                    };
                }
            }
        }

        PreflightDecision::Allow
    }
}

pub fn ollama_parallel_advisory(concurrency: usize, machine: &MachineConfig) -> Option<String> {
    let env_val = std::env::var("OLLAMA_NUM_PARALLEL").ok();
    ollama_parallel_advisory_with_env(concurrency, machine, env_val.as_deref())
}

pub fn ollama_parallel_advisory_with_env(
    concurrency: usize,
    machine: &MachineConfig,
    env_val: Option<&str>,
) -> Option<String> {
    if concurrency <= 1 {
        return None;
    }

    let uses_ollama = machine.providers.values().any(|p| {
        p.provider_type == ProviderType::OpenaiCompatible
            && p.base_url
                .as_deref()
                .unwrap_or("http://127.0.0.1:11434/v1")
                .contains(":11434")
    });
    if !uses_ollama {
        return None;
    }

    if let Some(n) = env_val.and_then(|s| s.trim().parse::<usize>().ok()) {
        if n >= concurrency {
            return None;
        }
    }

    let current = env_val
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unset");
    Some(format!(
        "Multi-worker concurrency is {concurrency}, but OLLAMA_NUM_PARALLEL is {current} — set `OLLAMA_NUM_PARALLEL={concurrency}` on your Ollama server so workers execute in parallel instead of queuing inside Ollama."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    #[test]
    fn allows_up_to_max_concurrency_when_resources_healthy() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let guard = DynamicResourceGuard::with_probe(
            3,
            768,
            20,
            Duration::ZERO,
            Arc::new(move || {
                calls_ref.fetch_add(1, Ordering::Relaxed);
                ResourceSnapshot {
                    total_ram_mb: 32_768,
                    available_ram_mb: 20_000,
                    vram_total_mb: Some(16_384),
                    vram_free_mb: Some(10_000),
                }
            }),
        );

        assert!(guard.check_preflight(0).is_allowed());
        assert!(guard.check_preflight(1).is_allowed());
        assert!(guard.check_preflight(2).is_allowed());
        assert_eq!(calls.load(Ordering::Relaxed), 3);

        // At cap: returns Defer immediately without probing.
        assert!(!guard.check_preflight(3).is_allowed());
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn defers_when_ram_below_headroom_and_recovers() {
        let low_ram = Arc::new(AtomicBool::new(true));
        let low_ref = Arc::clone(&low_ram);
        let guard = DynamicResourceGuard::with_probe(
            2,
            768,
            20,
            Duration::ZERO,
            Arc::new(move || ResourceSnapshot {
                total_ram_mb: 10_000,
                available_ram_mb: if low_ref.load(Ordering::Relaxed) { 1_500 } else { 4_000 },
                vram_total_mb: None,
                vram_free_mb: None,
            }),
        );

        let deferred = guard.check_preflight(0);
        assert!(!deferred.is_allowed());
        if let PreflightDecision::Defer { reason } = deferred {
            assert!(reason.contains("RAM"));
        }

        low_ram.store(false, Ordering::Relaxed);
        assert!(guard.check_preflight(0).is_allowed());
    }

    #[test]
    fn allows_slot_zero_on_full_vram_but_defers_concurrent_slot() {
        let vram_free = Arc::new(AtomicU64::new(300));
        let vram_ref = Arc::clone(&vram_free);
        let guard = DynamicResourceGuard::with_probe(
            2,
            768,
            20,
            Duration::ZERO,
            Arc::new(move || ResourceSnapshot {
                total_ram_mb: 32_768,
                available_ram_mb: 20_000,
                vram_total_mb: Some(4_096),
                vram_free_mb: Some(vram_ref.load(Ordering::Relaxed)),
            }),
        );

        // Slot 0 runs even when Ollama already holds VRAM (anti-deadlock on 4GB laptop).
        assert!(guard.check_preflight(0).is_allowed());
        // Slot 1 defers while free VRAM is below headroom (anti-OOM).
        let deferred = guard.check_preflight(1);
        assert!(!deferred.is_allowed());
        if let PreflightDecision::Defer { reason } = deferred {
            assert!(reason.contains("VRAM"));
        }

        vram_free.store(4_096, Ordering::Relaxed);
        assert!(guard.check_preflight(1).is_allowed());
    }

    #[test]
    fn caches_probe_within_ttl_window() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let guard = DynamicResourceGuard::with_probe(
            3,
            768,
            20,
            Duration::from_secs(60),
            Arc::new(move || {
                calls_ref.fetch_add(1, Ordering::Relaxed);
                ResourceSnapshot {
                    total_ram_mb: 32_768,
                    available_ram_mb: 20_000,
                    vram_total_mb: Some(12_288),
                    vram_free_mb: Some(8_000),
                }
            }),
        );

        assert!(guard.check_preflight(0).is_allowed());
        assert!(guard.check_preflight(1).is_allowed());
        let _ = guard.current_snapshot();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn advises_ollama_num_parallel_only_when_multi_worker_and_low_env() {
        let machine = MachineConfig::default();

        assert!(ollama_parallel_advisory_with_env(1, &machine, None).is_none());
        assert!(ollama_parallel_advisory_with_env(2, &machine, Some("2")).is_none());
        assert!(ollama_parallel_advisory_with_env(2, &machine, Some("4")).is_none());
        assert!(ollama_parallel_advisory_with_env(3, &machine, None)
            .is_some_and(|m| m.contains("OLLAMA_NUM_PARALLEL=3")));
        assert!(ollama_parallel_advisory_with_env(3, &machine, Some("1"))
            .is_some_and(|m| m.contains("is 1")));

        let mut non_ollama = MachineConfig::default();
        if let Some(p) = non_ollama.providers.get_mut("local_main") {
            p.base_url = Some("https://openrouter.ai/api/v1".to_string());
        }
        assert!(ollama_parallel_advisory_with_env(3, &non_ollama, None).is_none());
    }
}
