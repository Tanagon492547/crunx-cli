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
}
