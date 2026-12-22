pub mod guard;
pub mod scanner;

pub use guard::{ollama_parallel_advisory, DynamicResourceGuard, PreflightDecision, ResourceSnapshot};

pub const DEFAULT_VRAM_HEADROOM_MB: u64 = 768;
pub const DEFAULT_RAM_HEADROOM_PERCENT: u8 = 20;

const VRAM_PER_SLOT_MB: u64 = 4096;
const RAM_PER_SLOT_MB: u64 = 6144;
const MAX_AUTO_CONCURRENCY: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareProfile {
    pub cpu_cores: usize,
    pub total_ram_mb: u64,
    pub available_ram_mb: u64,
    pub gpu_name: Option<String>,
    pub vram_total_mb: Option<u64>,
    pub vram_free_mb: Option<u64>,
    pub recommended_concurrency: usize,
}

/// Trait-First Extensibility:
/// - Phase 1: `BasicConcurrencyGuard` enforces `running_jobs < max_concurrency`.
/// - Phase 4: Dynamic pre-flight guard checks live RAM/VRAM before dequeuing.
pub trait ResourceGuard: Send + Sync {
    fn max_concurrency(&self) -> usize;
    fn can_accept(&self, running_jobs: usize) -> bool;
    fn check_preflight(&self, running_jobs: usize) -> PreflightDecision {
        if self.can_accept(running_jobs) {
            PreflightDecision::Allow
        } else {
            PreflightDecision::Defer {
                reason: format!(
                    "Concurrency cap reached ({running_jobs}/{})",
                    self.max_concurrency()
                ),
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct BasicConcurrencyGuard {
    max_concurrency: usize,
}

impl BasicConcurrencyGuard {
    pub fn new(max_concurrency: usize) -> Self {
        Self {
            max_concurrency: max_concurrency.max(1),
        }
    }
}

impl ResourceGuard for BasicConcurrencyGuard {
    fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    fn can_accept(&self, running_jobs: usize) -> bool {
        running_jobs < self.max_concurrency
    }
}

/// Frugal-First concurrency formula:
/// Subtracts safety headroom from both VRAM (when a GPU is detected) and system RAM.
/// A 4GB VRAM laptop (4096 MB - 768 MB headroom = 3328 MB) safely evaluates to `1`.
pub fn compute_recommended_concurrency(
    total_ram_mb: u64,
    vram_total_mb: Option<u64>,
    vram_headroom_mb: u64,
    ram_headroom_percent: u8,
) -> usize {
    let clamped_pct = u64::from(ram_headroom_percent.min(90));
    let usable_ram_mb = total_ram_mb.saturating_mul(100 - clamped_pct) / 100;
    let ram_slots = (usable_ram_mb / RAM_PER_SLOT_MB).max(1) as usize;

    let raw_slots = match vram_total_mb {
        Some(vram_mb) => {
            let usable_vram_mb = vram_mb.saturating_sub(vram_headroom_mb);
            let vram_slots = (usable_vram_mb / VRAM_PER_SLOT_MB).max(1) as usize;
            vram_slots.min(ram_slots)
        }
        None => ram_slots,
    };

    raw_slots.clamp(1, MAX_AUTO_CONCURRENCY)
}

/// Auto-tunes RAM headroom percentage based on total system RAM so 32GB+ machines
/// don't over-reserve ~6.5GB unnecessarily when running WSL + Ollama + browsers together.
pub fn compute_recommended_ram_headroom_percent(total_ram_mb: u64) -> u8 {
    if total_ram_mb >= 24_576 {
        12
    } else {
        DEFAULT_RAM_HEADROOM_PERCENT
    }
}

/// Auto-tunes per-chunk timeout for local OpenAI-compatible LLMs based on detected VRAM.
/// Small GPUs (<=6GB) or CPU-only machines frequently offload layers to RAM and need more time.
pub fn compute_recommended_local_timeout_sec(vram_total_mb: Option<u64>) -> u64 {
    match vram_total_mb {
        Some(v) if v >= 20_480 => 180,
        Some(v) if v >= 8_192 => 300,
        _ => 600,
    }
}

/// Auto-tunes fair per-job chunk batch cap based on detected GPU VRAM.
pub fn compute_recommended_max_chunks_per_job(vram_total_mb: Option<u64>) -> usize {
    match vram_total_mb {
        Some(v) if v >= 20_480 => 60,
        Some(v) if v >= 8_192 => 30,
        _ => 15,
    }
}

/// Auto-tunes `(default_context_tokens, ollama_num_ctx)` together based on detected GPU VRAM.
pub fn compute_recommended_context_budget(vram_total_mb: Option<u64>) -> (usize, usize) {
    match vram_total_mb {
        Some(v) if v >= 20_480 => (12_288, 16_384),
        Some(v) if v >= 8_192 => (8_192, 10_240),
        _ => (6_144, 8_192),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn laptop_4gb_vram_recommends_single_queue() {
        let slots = compute_recommended_concurrency(
            32_768,
            Some(4_096),
            DEFAULT_VRAM_HEADROOM_MB,
            DEFAULT_RAM_HEADROOM_PERCENT,
        );
        assert_eq!(slots, 1);
    }

    #[test]
    fn high_spec_gpu_scales_within_cap() {
        let mid = compute_recommended_concurrency(
            32_768,
            Some(16_384),
            DEFAULT_VRAM_HEADROOM_MB,
            DEFAULT_RAM_HEADROOM_PERCENT,
        );
        assert_eq!(mid, 3);

        let top = compute_recommended_concurrency(
            65_536,
            Some(49_152),
            DEFAULT_VRAM_HEADROOM_MB,
            DEFAULT_RAM_HEADROOM_PERCENT,
        );
        assert_eq!(top, MAX_AUTO_CONCURRENCY);
    }

    #[test]
    fn cpu_only_uses_ram_headroom() {
        let low = compute_recommended_concurrency(
            8_192,
            None,
            DEFAULT_VRAM_HEADROOM_MB,
            DEFAULT_RAM_HEADROOM_PERCENT,
        );
        assert_eq!(low, 1);

        let high = compute_recommended_concurrency(
            32_768,
            None,
            DEFAULT_VRAM_HEADROOM_MB,
            DEFAULT_RAM_HEADROOM_PERCENT,
        );
        assert_eq!(high, 4);
    }

    #[test]
    fn basic_guard_enforces_limit() {
        let guard = BasicConcurrencyGuard::new(2);
        assert_eq!(guard.max_concurrency(), 2);
        assert!(guard.can_accept(0));
        assert!(guard.can_accept(1));
        assert!(!guard.can_accept(2));
    }

    #[test]
    fn auto_tunes_ram_headroom_and_local_timeout_by_specs() {
        assert_eq!(compute_recommended_ram_headroom_percent(16_384), 20);
        assert_eq!(compute_recommended_ram_headroom_percent(24_576), 12);
        assert_eq!(compute_recommended_ram_headroom_percent(32_768), 12);

        assert_eq!(compute_recommended_local_timeout_sec(None), 600);
        assert_eq!(compute_recommended_local_timeout_sec(Some(4_096)), 600);
        assert_eq!(compute_recommended_local_timeout_sec(Some(12_288)), 300);
        assert_eq!(compute_recommended_local_timeout_sec(Some(24_576)), 180);

        assert_eq!(compute_recommended_max_chunks_per_job(None), 15);
        assert_eq!(compute_recommended_max_chunks_per_job(Some(4_096)), 15);
        assert_eq!(compute_recommended_max_chunks_per_job(Some(12_288)), 30);
        assert_eq!(compute_recommended_max_chunks_per_job(Some(24_576)), 60);

        assert_eq!(compute_recommended_context_budget(None), (6_144, 8_192));
        assert_eq!(compute_recommended_context_budget(Some(4_096)), (6_144, 8_192));
        assert_eq!(compute_recommended_context_budget(Some(12_288)), (8_192, 10_240));
        assert_eq!(compute_recommended_context_budget(Some(24_576)), (12_288, 16_384));
    }
}
