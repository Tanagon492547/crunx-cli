use std::process::Command;

use sysinfo::System;

use super::{
    compute_recommended_concurrency, HardwareProfile, ResourceSnapshot,
    DEFAULT_RAM_HEADROOM_PERCENT, DEFAULT_VRAM_HEADROOM_MB,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuInfo {
    pub name: String,
    pub vram_total_mb: u64,
    pub vram_free_mb: u64,
}

pub fn scan_hardware(vram_headroom_mb: u64, ram_headroom_percent: u8) -> HardwareProfile {
    let mut sys = System::new_all();
    sys.refresh_memory();
    sys.refresh_cpu_list(sysinfo::CpuRefreshKind::nothing());

    let cpu_cores = sys.cpus().len().max(1);
    let total_ram_mb = bytes_to_mb(sys.total_memory());
    let available_ram_mb = bytes_to_mb(sys.available_memory());

    let gpu = detect_nvidia_gpu();
    let vram_total_mb = gpu.as_ref().map(|g| g.vram_total_mb);
    let recommended_concurrency = compute_recommended_concurrency(
        total_ram_mb,
        vram_total_mb,
        vram_headroom_mb,
        ram_headroom_percent,
    );

    HardwareProfile {
        cpu_cores,
        total_ram_mb,
        available_ram_mb,
        gpu_name: gpu.as_ref().map(|g| g.name.clone()),
        vram_total_mb,
        vram_free_mb: gpu.as_ref().map(|g| g.vram_free_mb),
        recommended_concurrency,
    }
}

pub fn scan_hardware_default() -> HardwareProfile {
    scan_hardware(DEFAULT_VRAM_HEADROOM_MB, DEFAULT_RAM_HEADROOM_PERCENT)
}

/// Lightweight live resource probe used by `DynamicResourceGuard` before dequeuing jobs.
pub fn probe_live_resources() -> ResourceSnapshot {
    let mut sys = System::new();
    sys.refresh_memory();
    let total_ram_mb = bytes_to_mb(sys.total_memory());
    let available_ram_mb = bytes_to_mb(sys.available_memory());
    let gpu = detect_nvidia_gpu();
    ResourceSnapshot {
        total_ram_mb,
        available_ram_mb,
        vram_total_mb: gpu.as_ref().map(|g| g.vram_total_mb),
        vram_free_mb: gpu.as_ref().map(|g| g.vram_free_mb),
    }
}

fn bytes_to_mb(bytes: u64) -> u64 {
    bytes / (1024 * 1024)
}

fn detect_nvidia_gpu() -> Option<GpuInfo> {
    let output = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,memory.total,memory.free",
            "--format=csv,noheader,nounits",
        ])
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_nvidia_smi_csv(&stdout)
}

pub fn parse_nvidia_smi_csv(raw: &str) -> Option<GpuInfo> {
    let first_line = raw.lines().find(|line| !line.trim().is_empty())?;
    let mut parts = first_line.split(',').map(str::trim);

    let name = parts.next()?.to_string();
    let vram_total_mb = parts.next()?.parse::<u64>().ok()?;
    let vram_free_mb = parts.next()?.parse::<u64>().ok()?;

    Some(GpuInfo {
        name,
        vram_total_mb,
        vram_free_mb,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nvidia_smi_single_gpu_line() {
        let sample = "NVIDIA GeForce RTX 3050 Ti Laptop GPU, 4096, 3620\n";
        let info = parse_nvidia_smi_csv(sample).expect("should parse valid CSV");
        assert_eq!(info.name, "NVIDIA GeForce RTX 3050 Ti Laptop GPU");
        assert_eq!(info.vram_total_mb, 4096);
        assert_eq!(info.vram_free_mb, 3620);
    }

    #[test]
    fn returns_none_on_invalid_nvidia_smi_output() {
        assert!(parse_nvidia_smi_csv("").is_none());
        assert!(parse_nvidia_smi_csv("Failed to initialize NVML").is_none());
    }
}
