use crate::config::machine::{MachineConfig, ProviderConfig};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OllamaModelInfo {
    pub name: String,
    pub size_bytes: u64,
    pub quantization_level: Option<String>,
    pub parameter_size: Option<String>,
}

impl OllamaModelInfo {
    pub fn size_mb(&self) -> u64 {
        self.size_bytes / (1024 * 1024)
    }

    pub fn size_gib(&self) -> f64 {
        self.size_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelFitStatus {
    FitsVram {
        size_mb: u64,
        vram_total_mb: u64,
    },
    FitsRam {
        size_mb: u64,
        safe_ram_mb: u64,
        total_ram_mb: u64,
    },
    ExceedsSafeRam {
        size_mb: u64,
        safe_ram_mb: u64,
        total_ram_mb: u64,
    },
    Unknown,
}

impl ModelFitStatus {
    pub fn is_safe_for_auto(&self) -> bool {
        !matches!(self, Self::ExceedsSafeRam { .. })
    }
}

/// Safe RAM budget for `model = "auto"` / `crux init`:
/// uses the stricter of 70% of total RAM or (total RAM - OS reserve - estimated KV cache for `num_ctx`).
pub fn compute_safe_ram_mb(total_ram_mb: u64, num_ctx: usize) -> u64 {
    let pct_70 = total_ram_mb.saturating_mul(70) / 100;
    let os_reserve = if total_ram_mb >= 16_384 {
        4_096
    } else {
        2_048
    };
    let kv_est = ((num_ctx.max(4_096) as u64) / 4_096).saturating_mul(256);
    let after_headroom = total_ram_mb
        .saturating_sub(os_reserve)
        .saturating_sub(kv_est);
    pct_70.min(after_headroom)
}

pub fn assess_model_hardware_fit(
    size_bytes: u64,
    vram_total_mb: Option<u64>,
    total_ram_mb: u64,
    num_ctx: usize,
) -> ModelFitStatus {
    if size_bytes == 0 {
        return ModelFitStatus::Unknown;
    }
    let size_mb = size_bytes / (1024 * 1024);
    if let Some(vram) = vram_total_mb {
        let usable_vram = vram.saturating_sub(512);
        if size_mb <= usable_vram {
            return ModelFitStatus::FitsVram {
                size_mb,
                vram_total_mb: vram,
            };
        }
    }
    let safe_ram_mb = compute_safe_ram_mb(total_ram_mb, num_ctx);
    if size_mb <= safe_ram_mb {
        ModelFitStatus::FitsRam {
            size_mb,
            safe_ram_mb,
            total_ram_mb,
        }
    } else {
        ModelFitStatus::ExceedsSafeRam {
            size_mb,
            safe_ram_mb,
            total_ram_mb,
        }
    }
}

/// Filters out Apple Silicon-only `-mlx` tags on Windows and Linux.
pub fn is_incompatible_platform_tag(name: &str) -> bool {
    !cfg!(target_os = "macos") && name.to_ascii_lowercase().contains("-mlx")
}

pub fn quant_rank(quant: Option<&str>, name: &str) -> u8 {
    let probe = quant
        .map(str::to_ascii_uppercase)
        .unwrap_or_else(|| name.to_ascii_uppercase());
    if probe.contains("Q8") || probe.contains("F16") || probe.contains("BF16") {
        6
    } else if probe.contains("Q6") {
        5
    } else if probe.contains("Q5") {
        4
    } else if probe.contains("Q4") || probe.contains("IQ4") {
        3
    } else if probe.contains("Q3") || probe.contains("IQ3") {
        2
    } else if probe.contains("Q2") || probe.contains("IQ2") {
        1
    } else {
        0
    }
}

fn family_preference_rank(name: &str, vram_total_mb: Option<u64>, total_ram_mb: u64) -> usize {
    let lower = name.to_ascii_lowercase();
    let prefs: &[&str] = if total_ram_mb >= 48_000 || vram_total_mb.is_some_and(|v| v >= 24_000) {
        &[
            "qwen4",
            "qwen3-coder:30b",
            "qwen3.8:27b",
            "qwen3:30b",
            "qwen2.5-coder:32b",
            "qwen3:14b",
            "qwen2.5-coder:14b",
            "qwen2.5-coder:7b",
            "qwen3:8b",
            "qwen3:4b",
        ]
    } else if vram_total_mb.is_some_and(|v| v <= 6_144) && total_ram_mb < 24_000 {
        &[
            "qwen3:4b",
            "qwen2.5-coder:3b",
            "gemma4:e2b",
            "llama3.2:3b",
            "qwen2.5-coder:7b",
            "qwen3:8b",
        ]
    } else {
        &[
            "qwen3-coder:30b",
            "qwen3.8:27b",
            "qwen3:30b",
            "qwen3:14b",
            "qwen2.5-coder:14b",
            "qwen2.5-coder:7b",
            "qwen3:8b",
            "qwen3:4b",
            "qwen2.5-coder:3b",
            "gemma4:e2b",
            "llama3.2:3b",
        ]
    };

    prefs
        .iter()
        .position(|p| lower.starts_with(p))
        .unwrap_or(prefs.len())
}

/// Picks the best installed Ollama model/quant tag that fits within safe RAM/VRAM budget.
/// Excludes incompatible platform tags (`-mlx` on non-macOS) and models exceeding safe RAM.
pub fn pick_best_model_for_hardware(
    installed: &[OllamaModelInfo],
    vram_total_mb: Option<u64>,
    total_ram_mb: u64,
    num_ctx: usize,
) -> Option<String> {
    let safe_candidates: Vec<(&OllamaModelInfo, ModelFitStatus)> = installed
        .iter()
        .filter(|m| !is_incompatible_platform_tag(&m.name))
        .map(|m| {
            let status =
                assess_model_hardware_fit(m.size_bytes, vram_total_mb, total_ram_mb, num_ctx);
            (m, status)
        })
        .filter(|(_, s)| s.is_safe_for_auto())
        .collect();

    if safe_candidates.is_empty() {
        return None;
    }

    let prefer_vram_only = vram_total_mb.is_some_and(|v| v <= 6_144);
    let has_vram_fit = safe_candidates
        .iter()
        .any(|(_, s)| matches!(s, ModelFitStatus::FitsVram { .. }));

    let pool: Vec<&OllamaModelInfo> = if prefer_vram_only && has_vram_fit {
        safe_candidates
            .iter()
            .filter(|(_, s)| matches!(s, ModelFitStatus::FitsVram { .. }))
            .map(|(m, _)| *m)
            .collect()
    } else {
        safe_candidates.iter().map(|(m, _)| *m).collect()
    };

    pool.into_iter()
        .min_by(|a, b| {
            let ra = family_preference_rank(&a.name, vram_total_mb, total_ram_mb);
            let rb = family_preference_rank(&b.name, vram_total_mb, total_ram_mb);
            ra.cmp(&rb)
                .then_with(|| {
                    quant_rank(b.quantization_level.as_deref(), &b.name)
                        .cmp(&quant_rank(a.quantization_level.as_deref(), &a.name))
                })
                .then_with(|| a.name.cmp(&b.name))
        })
        .map(|m| m.name.clone())
}

pub fn format_fit_summary(info: &OllamaModelInfo, status: &ModelFitStatus) -> String {
    let quant = info.quantization_level.as_deref().unwrap_or("?");
    let gib = info.size_gib();
    match status {
        ModelFitStatus::FitsVram { .. } => format!("{quant}, {gib:.1} GiB, fits VRAM"),
        ModelFitStatus::FitsRam { safe_ram_mb, .. } => {
            let safe_gib = *safe_ram_mb as f64 / 1024.0;
            format!("{quant}, {gib:.1} GiB, fits RAM <= {safe_gib:.1} GiB")
        }
        ModelFitStatus::ExceedsSafeRam {
            safe_ram_mb,
            total_ram_mb,
            ..
        } => {
            let safe_gib = *safe_ram_mb as f64 / 1024.0;
            let total_gib = *total_ram_mb as f64 / 1024.0;
            format!(
                "{quant}, {gib:.1} GiB — exceeds safe RAM {safe_gib:.1}/{total_gib:.1} GiB (SSD swap risk)"
            )
        }
        ModelFitStatus::Unknown => "size unknown".to_string(),
    }
}

pub fn provider_model_is_auto(cfg: &ProviderConfig) -> bool {
    cfg.model.trim().eq_ignore_ascii_case("auto")
}

pub fn machine_has_auto_model(machine: &MachineConfig, provider_key: &str) -> bool {
    machine
        .providers
        .get(provider_key)
        .is_some_and(provider_model_is_auto)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(name: &str, gb: f64, quant: &str) -> OllamaModelInfo {
        OllamaModelInfo {
            name: name.to_string(),
            size_bytes: (gb * 1024.0 * 1024.0 * 1024.0) as u64,
            quantization_level: Some(quant.to_string()),
            parameter_size: None,
        }
    }

    #[test]
    fn computes_70_percent_and_headroom_safe_ram_budget() {
        let safe_32 = compute_safe_ram_mb(32_505, 24_576);
        assert_eq!(safe_32, (32_505 * 70) / 100);
        let safe_8 = compute_safe_ram_mb(8_192, 16_384);
        assert!(safe_8 <= (8_192 * 70) / 100);
        assert!(safe_8 <= 8_192 - 2_048 - 1_024);
    }

    #[test]
    fn skips_oversize_qwen4_on_32gb_ram_and_prefers_vram_fit_on_4gb_gpu() {
        let installed = vec![
            mk("qwen4:35b-a3b", 34.4, "Q4_K_M"),
            mk("qwen3.8:27b", 18.5, "Q4_K_M"),
            mk("qwen2.5-coder:7b", 4.4, "Q4_K_M"),
            mk("qwen3:4b", 2.3, "Q4_K_M"),
        ];

        // 32 GB RAM + 4 GB VRAM -> 34.4 GiB exceeds safe RAM; 2.3 GiB fits 4 GB VRAM.
        assert!(matches!(
            assess_model_hardware_fit(installed[0].size_bytes, Some(4_096), 32_505, 24_576),
            ModelFitStatus::ExceedsSafeRam { .. }
        ));
        assert!(matches!(
            assess_model_hardware_fit(installed[1].size_bytes, Some(4_096), 32_505, 24_576),
            ModelFitStatus::FitsRam { .. }
        ));
        assert!(matches!(
            assess_model_hardware_fit(installed[3].size_bytes, Some(4_096), 32_505, 24_576),
            ModelFitStatus::FitsVram { .. }
        ));
        assert_eq!(
            pick_best_model_for_hardware(&installed, Some(4_096), 32_505, 8_192).as_deref(),
            Some("qwen3:4b")
        );

        // 32 GB RAM + 12 GB VRAM -> 4 GB VRAM-only bias off; picks best FitsRam (qwen3.8:27b), skips 34.4 GiB.
        assert_eq!(
            pick_best_model_for_hardware(&installed, Some(12_288), 32_505, 24_576).as_deref(),
            Some("qwen3.8:27b")
        );

        // 64 GB RAM -> 34.4 GiB fits comfortably and is preferred.
        assert_eq!(
            pick_best_model_for_hardware(&installed, Some(24_576), 65_536, 24_576).as_deref(),
            Some("qwen4:35b-a3b")
        );
    }

    #[test]
    fn skips_mlx_on_non_macos_and_prefers_higher_quant_within_safe_budget() {
        let installed = vec![
            mk("qwen3.8:27b-mlx", 18.0, "Q4_K_M"),
            mk("qwen3.8:27b-q4_K_M", 18.0, "Q4_K_M"),
            mk("qwen3.8:27b-q5_K_M", 20.0, "Q5_K_M"),
        ];
        let picked = pick_best_model_for_hardware(&installed, Some(12_288), 32_505, 16_384);
        assert_eq!(picked.as_deref(), Some("qwen3.8:27b-q5_K_M"));
        if !cfg!(target_os = "macos") {
            assert!(is_incompatible_platform_tag("qwen3.8:27b-mlx"));
        }
    }
}
