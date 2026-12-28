use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Result};
use owo_colors::OwoColorize;
use reqwest::Client;

use crate::config::load_effective_for_root;
use crate::config::machine::{ProviderConfig, ProviderType};
use crate::hardware::scanner::scan_hardware_default;
use crate::hardware::{ollama_parallel_advisory, PreflightDecision, ResourceGuard};
use crate::identity::{compute_project_id, resolve_actor};
use crate::providers::routing::{resolve_route, RoutingRole};
use crate::queue::QueueManager;
use crate::reporters::fs_guard::{ensure_safe_reports_dir, find_stray_reports_in_repo};
use crate::scanners::{probe_scanners, ScannerStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Pass,
    Warn,
    Fail,
}

struct CheckItem {
    category: &'static str,
    level: Level,
    detail: String,
}

pub async fn execute(quiet: bool, root: Option<PathBuf>) -> Result<()> {
    let mut checks = Vec::new();

    // 1. Hardware baseline
    let hw = scan_hardware_default();
    let gpu_text = match (&hw.gpu_name, hw.vram_total_mb) {
        (Some(name), Some(vram)) => format!("{name} ({vram} MB VRAM)"),
        _ => "CPU/Unified Memory".to_string(),
    };
    checks.push(CheckItem {
        category: "Hardware",
        level: Level::Pass,
        detail: format!(
            "{} cores, {} MB RAM, {}, recommended concurrency = {}",
            hw.cpu_cores, hw.total_ram_mb, gpu_text, hw.recommended_concurrency
        ),
    });

    // 2. Config & Secret Hygiene
    let (project_root, effective) = match load_effective_for_root(root) {
        Ok(loaded) => {
            checks.push(CheckItem {
                category: "Config",
                level: Level::Pass,
                detail: format!(
                    "Loaded 2-layer config cleanly (no raw api_key, concurrency = {})",
                    effective_concurrency_text(&loaded.1)
                ),
            });
            loaded
        }
        Err(err) => {
            checks.push(CheckItem {
                category: "Config",
                level: Level::Fail,
                detail: format!("{err}"),
            });
            print_report(&checks, quiet);
            bail!("crux doctor detected critical configuration failure.");
        }
    };

    // 2b. Live Dynamic Pre-Flight ResourceGuard + Multi-Worker Ollama Advisory
    let guard = effective.build_resource_guard();
    let snap = guard.current_snapshot();
    let vram_live = match (snap.vram_free_mb, snap.vram_total_mb) {
        (Some(free), Some(total)) => format!(", {free}/{total} MB VRAM free"),
        _ => String::new(),
    };
    match guard.check_preflight(0) {
        PreflightDecision::Allow => checks.push(CheckItem {
            category: "Pre-Flight",
            level: Level::Pass,
            detail: format!(
                "{}/{} MB RAM free{vram_live} (cap = {})",
                snap.available_ram_mb, snap.total_ram_mb, guard.max_concurrency()
            ),
        }),
        PreflightDecision::Defer { reason } => checks.push(CheckItem {
            category: "Pre-Flight",
            level: Level::Warn,
            detail: format!("{reason} ({}/{} MB RAM free{vram_live})", snap.available_ram_mb, snap.total_ram_mb),
        }),
    }
    if let Some(msg) = ollama_parallel_advisory(effective.resolved_concurrency, &effective.machine) {
        checks.push(CheckItem {
            category: "Multi-Worker",
            level: Level::Warn,
            detail: msg,
        });
    }

    let project_id = compute_project_id(&project_root);
    let actor = resolve_actor(None, &project_root, &effective.project);
    checks.push(CheckItem {
        category: "Identity",
        level: Level::Pass,
        detail: format!("project_id={project_id}, actor={} ({:?})", actor.name, actor.source),
    });

    // 3. Remote Host (if configured) & Providers (Env Var Secret Check + Reachability)
    let client = Client::builder().timeout(Duration::from_secs(3)).build()?;
    let remote_url = effective
        .machine
        .server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(url) = remote_url {
        let base = url.trim_end_matches('/');
        let health_url = format!("{base}/api/health");
        match client.get(&health_url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let body = resp.json::<serde_json::Value>().await.ok();
                let mut meta = Vec::new();
                if let Some(v) = body
                    .as_ref()
                    .and_then(|b| b.get("version").and_then(|x| x.as_str()))
                {
                    meta.push(format!("v{v}"));
                }
                if let Some(m) = body
                    .as_ref()
                    .and_then(|b| b.get("active_model").and_then(|x| x.as_str()))
                    .filter(|s| !s.trim().is_empty())
                {
                    meta.push(format!("model={m}"));
                }
                if let Some(c) = body
                    .as_ref()
                    .and_then(|b| b.get("max_chunks_per_job").and_then(|x| x.as_u64()))
                {
                    meta.push(format!("max_chunks={c}"));
                }
                if let Some(n) = body
                    .as_ref()
                    .and_then(|b| b.get("num_ctx").and_then(|x| x.as_u64()))
                {
                    meta.push(format!("num_ctx={n}"));
                }
                if let Some(t) = body
                    .as_ref()
                    .and_then(|b| b.get("think").and_then(|x| x.as_str()))
                {
                    meta.push(format!("think={t}"));
                }
                if let Some(o) = body
                    .as_ref()
                    .and_then(|b| b.get("max_output_tokens").and_then(|x| x.as_u64()))
                {
                    meta.push(format!("out={o}"));
                }
                let meta_text = if meta.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", meta.join(", "))
                };
                checks.push(CheckItem {
                    category: "Remote Host",
                    level: Level::Pass,
                    detail: format!("ONLINE at {base}{meta_text}"),
                });
            }
            Ok(resp) => checks.push(CheckItem {
                category: "Remote Host",
                level: Level::Warn,
                detail: format!("reachable at {base} (HTTP {})", resp.status()),
            }),
            Err(_) => checks.push(CheckItem {
                category: "Remote Host",
                level: Level::Fail,
                detail: format!("OFFLINE at {base} (ensure Host `crux serve` / tunnel is running)"),
            }),
        }
        match crate::config::machine::resolve_client_token(&effective.machine.server) {
            Ok(_) => checks.push(CheckItem {
                category: "Remote Auth",
                level: Level::Pass,
                detail: "Session/Bearer token configured".to_string(),
            }),
            Err(_) => checks.push(CheckItem {
                category: "Remote Auth",
                level: Level::Warn,
                detail: format!("Not logged in — run `crux login {base}`"),
            }),
        }
    }
    for (name, pcfg) in &effective.machine.providers {
        checks.push(check_provider(&client, name, pcfg, remote_url.is_some(), &snap).await);
    }

    // 3b. Smart Routing validation
    checks.push(check_routing(&effective.machine));

    // 3b-ii. Token Budget sanity validation (default_context_tokens & max_output_tokens)
    checks.push(check_budget(&effective.machine, remote_url.is_some()));

    // 3c. Host Ollama Context Window Info (only when active scan route is a Local Ollama provider)
    if remote_url.is_none() {
        if let Ok(route) = resolve_route(&effective.machine, RoutingRole::Scan) {
            let base = route
                .config
                .base_url
                .as_deref()
                .unwrap_or("http://127.0.0.1:11434/v1");
            let is_local_ollama = !route.is_cloud
                && (route.config.num_ctx.is_some()
                    || crate::providers::ollama::is_likely_ollama_url(base));
            if is_local_ollama {
                let ctx_desc = match route.config.num_ctx {
                    Some(n) => format!("num_ctx = {n} (shared across input + output/thinking)"),
                    None => "num_ctx = auto (scales to prompt + max_output_tokens, min 8192, max 65536)".to_string(),
                };
                let think_text = match route.config.think {
                    Some(ref v) => format!(", think = {v}"),
                    None => String::new(),
                };
                let schema_text = match route.config.structured_output {
                    Some(false) => ", structured_output = false",
                    _ => "",
                };
                let think_tip = if route.config.think.is_none()
                    && is_reasoning_model_name(&route.config.model.to_ascii_lowercase())
                {
                    "; tip: set think = \"low\" to avoid 8192 output exhaustion"
                } else {
                    ""
                };
                checks.push(CheckItem {
                    category: "Ollama Context",
                    level: Level::Pass,
                    detail: format!(
                        "Auto-managed via Ollama /api/chat ({ctx_desc}{think_text}{schema_text}{think_tip}; no OLLAMA_CONTEXT_LENGTH env needed)"
                    ),
                });
            }
        }
    }

    // 4. Zero-Leak Reporting & Writability (UE-06)
    match ensure_safe_reports_dir(&effective.reports_dir, &project_root) {
        Ok(()) => {
            let writable = verify_dir_writable(&effective.reports_dir);
            checks.push(CheckItem {
                category: "Reports (UE-06)",
                level: if writable { Level::Pass } else { Level::Fail },
                detail: if writable {
                    format!("Safe & writable outside repo ({})", effective.reports_dir.display())
                } else {
                    format!("Directory is not writable: {}", effective.reports_dir.display())
                },
            });
        }
        Err(err) => {
            checks.push(CheckItem {
                category: "Reports (UE-06)",
                level: Level::Fail,
                detail: format!("{err}"),
            });
        }
    }

    let stray = find_stray_reports_in_repo(&project_root);
    if stray.is_empty() {
        checks.push(CheckItem {
            category: "Repo Hygiene",
            level: Level::Pass,
            detail: "No stray CRUX report files found inside working tree".to_string(),
        });
    } else {
        checks.push(CheckItem {
            category: "Repo Hygiene",
            level: Level::Warn,
            detail: format!(
                "Found {} stray report file(s) inside repo (move outside or add to .gitignore): {}",
                stray.len(),
                stray[0].display()
            ),
        });
    }

    // 5. SQLite Queue Health
    match QueueManager::open(&effective.db_path, effective.machine.queue.clone()) {
        Ok(_) => checks.push(CheckItem {
            category: "SQLite Queue",
            level: Level::Pass,
            detail: format!("Ready at {}", effective.db_path.display()),
        }),
        Err(err) => checks.push(CheckItem {
            category: "SQLite Queue",
            level: Level::Fail,
            detail: format!("{err}"),
        }),
    }

    // 6. 0-Token Static Scanners
    for (name, status) in probe_scanners(&effective.project.scanners.enabled) {
        match status {
            ScannerStatus::Available(ver) => checks.push(CheckItem {
                category: "Scanner",
                level: Level::Pass,
                detail: format!("{name} available ({ver})"),
            }),
            ScannerStatus::Missing if name == "osv" => {
                if effective.project.scanners.cve_offline_only {
                    checks.push(CheckItem {
                        category: "Scanner",
                        level: Level::Warn,
                        detail: "osv-scanner not installed (cve_offline_only = true; CVE scan skipped)"
                            .to_string(),
                    });
                } else {
                    checks.push(CheckItem {
                        category: "Scanner",
                        level: Level::Pass,
                        detail: "osv-scanner not installed — built-in lockfile + OSV.dev fallback active"
                            .to_string(),
                    });
                }
            }
            ScannerStatus::Missing => checks.push(CheckItem {
                category: "Scanner",
                level: Level::Warn,
                detail: format!("{name} not installed (gracefully skipped during scans)"),
            }),
        }
    }

    print_report(&checks, quiet);

    let failures = checks.iter().filter(|c| c.level == Level::Fail).count();
    if failures > 0 {
        bail!("crux doctor found {failures} critical issue(s).");
    }
    Ok(())
}

fn effective_concurrency_text(cfg: &crate::config::EffectiveConfig) -> usize {
    cfg.resolved_concurrency
}

async fn check_provider(
    client: &Client,
    name: &str,
    cfg: &ProviderConfig,
    remote_mode: bool,
    snap: &crate::hardware::guard::ResourceSnapshot,
) -> CheckItem {
    // Cloud adapters (Anthropic / Gemini) strictly require `api_key_env`.
    if matches!(cfg.provider_type, ProviderType::Anthropic | ProviderType::Gemini)
        && cfg.api_key_env.is_none()
    {
        return CheckItem {
            category: "Provider",
            level: Level::Warn,
            detail: format!(
                "{name} ({:?}, model={}): `api_key_env` is required for this Cloud adapter",
                cfg.provider_type, cfg.model
            ),
        };
    }

    // Secret Shield: only inspect presence/source; NEVER print key values.
    let resolved_key = if cfg.api_key_env.is_some() {
        match crate::providers::resolve_api_key_with_source(cfg) {
            Ok(pair) => pair,
            Err(_) => {
                let env_var = cfg.api_key_env.as_deref().unwrap_or("");
                return CheckItem {
                    category: "Provider",
                    level: Level::Warn,
                    detail: format!(
                        "{name} ({:?}, model={}): key `{env_var}` is MISSING (set env or run `crux model connect`)",
                        cfg.provider_type, cfg.model
                    ),
                };
            }
        }
    } else {
        None
    };

    if cfg.provider_type == ProviderType::OpenaiCompatible {
        let base = cfg
            .base_url
            .as_deref()
            .unwrap_or("http://127.0.0.1:11434/v1")
            .trim_end_matches('/');
        let probe_url = format!("{base}/models");
        let mut req_builder = client.get(&probe_url);
        if let Some((ref key, _)) = resolved_key {
            req_builder = req_builder.bearer_auth(key);
        }
        match req_builder.send().await {
            Ok(resp) if resp.status().is_success() => {
                let content_type = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if content_type.contains("text/html") {
                    return CheckItem {
                        category: "Provider",
                        level: Level::Warn,
                        detail: format!(
                            "{name} at {base} returned HTML instead of JSON — check `base_url` (missing `/v1`?)"
                        ),
                    };
                }
                let mut installed_infos =
                    crate::providers::ollama::probe_ollama_model_infos(base).await;
                if installed_infos.is_empty() {
                    installed_infos = resp
                        .json::<serde_json::Value>()
                        .await
                        .ok()
                        .and_then(|v| v.get("data").and_then(|d| d.as_array()).cloned())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|m| {
                                    let id = m.get("id").and_then(|n| n.as_str())?;
                                    Some(crate::providers::ollama_fit::OllamaModelInfo {
                                        name: id.to_string(),
                                        size_bytes: 0,
                                        quantization_level: None,
                                        parameter_size: None,
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                }
                let installed: Vec<String> =
                    installed_infos.iter().map(|i| i.name.clone()).collect();
                let is_auto = crate::providers::ollama_fit::provider_model_is_auto(cfg);
                let effective_num_ctx = cfg
                    .num_ctx
                    .unwrap_or(crate::providers::ollama::DEFAULT_OLLAMA_NUM_CTX);
                let total_gib = snap.total_ram_mb as f64 / 1024.0;
                let free_gib = snap.available_ram_mb as f64 / 1024.0;

                if is_auto {
                    if installed_infos.is_empty() {
                        CheckItem {
                            category: "Provider",
                            level: Level::Warn,
                            detail: format!(
                                "{name} ONLINE at {base}, model=auto found no installed Ollama models"
                            ),
                        }
                    } else if let Some(chosen) =
                        crate::providers::ollama_fit::pick_best_model_for_hardware(
                            &installed_infos,
                            snap.vram_total_mb,
                            snap.total_ram_mb,
                            effective_num_ctx,
                        )
                    {
                        let info = installed_infos.iter().find(|i| i.name == chosen);
                        let meta = info
                            .map(|i| {
                                let fit = crate::providers::ollama_fit::assess_model_hardware_fit(
                                    i.size_bytes,
                                    snap.vram_total_mb,
                                    snap.total_ram_mb,
                                    effective_num_ctx,
                                );
                                format!(
                                    "{} | host: {free_gib:.1}/{total_gib:.1} GiB RAM free",
                                    crate::providers::ollama_fit::format_fit_summary(i, &fit)
                                )
                            })
                            .unwrap_or_default();
                        CheckItem {
                            category: "Provider",
                            level: Level::Pass,
                            detail: format!("{name} ONLINE at {base} (model=auto -> {chosen}, {meta})"),
                        }
                    } else {
                        CheckItem {
                            category: "Provider",
                            level: Level::Warn,
                            detail: format!(
                                "{name} ONLINE at {base}, model=auto found no model within safe RAM ({free_gib:.1}/{total_gib:.1} GiB free)"
                            ),
                        }
                    }
                } else if !installed.is_empty()
                    && !crate::providers::ollama::model_matches_installed(&cfg.model, &installed)
                {
                    CheckItem {
                        category: "Provider",
                        level: Level::Warn,
                        detail: format!(
                            "{name} ONLINE at {base}, but model '{}' not found — run `ollama pull {}` or `crux model set <installed>`",
                            cfg.model, cfg.model
                        ),
                    }
                } else if let Some(info) = installed_infos.iter().find(|i| {
                    crate::providers::ollama::model_matches_installed(
                        &cfg.model,
                        std::slice::from_ref(&i.name),
                    )
                }) {
                    if info.size_bytes > 0 && resolved_key.is_none() {
                        let fit = crate::providers::ollama_fit::assess_model_hardware_fit(
                            info.size_bytes,
                            snap.vram_total_mb,
                            snap.total_ram_mb,
                            effective_num_ctx,
                        );
                        let summary =
                            crate::providers::ollama_fit::format_fit_summary(info, &fit);
                        let is_warn = matches!(
                            fit,
                            crate::providers::ollama_fit::ModelFitStatus::ExceedsSafeRam { .. }
                        );
                        CheckItem {
                            category: "Provider",
                            level: if is_warn { Level::Warn } else { Level::Pass },
                            detail: format!(
                                "{name} ONLINE at {base} (model={}, {summary} | host: {free_gib:.1}/{total_gib:.1} GiB RAM free{})",
                                cfg.model,
                                if is_warn { "; manual override allowed" } else { "" }
                            ),
                        }
                    } else {
                        CheckItem {
                            category: "Provider",
                            level: Level::Pass,
                            detail: format!("{name} ONLINE at {base} (model={} verified)", cfg.model),
                        }
                    }
                } else {
                    CheckItem {
                        category: "Provider",
                        level: Level::Pass,
                        detail: format!("{name} ONLINE at {base} (model={})", cfg.model),
                    }
                }
            }
            Ok(resp) => CheckItem {
                category: "Provider",
                level: Level::Warn,
                detail: format!("{name} reachable at {base} (HTTP {}, model={})", resp.status(), cfg.model),
            },
            Err(_) if remote_mode => CheckItem {
                category: "Provider",
                level: Level::Pass,
                detail: format!("{name} skipped (Remote Client Mode B active; Host runs LLM)"),
            },
            Err(_) => CheckItem {
                category: "Provider",
                level: Level::Warn,
                detail: format!("{name} OFFLINE at {base} (start local LLM server before live scan)"),
            },
        }
    } else {
        let key_note = match resolved_key {
            Some((_, crate::providers::ApiKeySource::EnvVar(env))) => {
                format!("key `{env}` SET (env)")
            }
            Some((_, crate::providers::ApiKeySource::SecretFile(_))) => {
                format!(
                    "key `{}` SET (secret file)",
                    cfg.api_key_env.as_deref().unwrap_or("key")
                )
            }
            None => "no key env".to_string(),
        };
        CheckItem {
            category: "Provider",
            level: Level::Pass,
            detail: format!("{name} ({:?}, model={}, {key_note})", cfg.provider_type, cfg.model),
        }
    }
}

fn check_routing(machine: &crate::config::machine::MachineConfig) -> CheckItem {
    let roles = [
        RoutingRole::Summarize,
        RoutingRole::Scan,
        RoutingRole::DeepAudit,
    ];
    let mut parts = Vec::new();
    let mut missing = Vec::new();
    for role in roles {
        match resolve_route(machine, role) {
            Ok(r) => parts.push(format!(
                "{}={} ({})",
                role.as_str(),
                r.provider_name,
                if r.is_cloud { "Cloud" } else { "Local" }
            )),
            Err(err) => missing.push(err.to_string()),
        }
    }
    if missing.is_empty() {
        CheckItem {
            category: "Routing",
            level: Level::Pass,
            detail: parts.join(", "),
        }
    } else {
        CheckItem {
            category: "Routing",
            level: Level::Fail,
            detail: missing.join("; "),
        }
    }
}

fn is_reasoning_model_name(model_lower: &str) -> bool {
    [
        "qwen3",
        "qwen4",
        "r1",
        "thinking",
        "gemini-2.5",
        "o1",
        "o3",
        "o4",
        "reasoner",
    ]
    .iter()
    .any(|kw| model_lower.contains(kw))
}

fn check_budget(cfg: &crate::config::machine::MachineConfig, remote_active: bool) -> CheckItem {
    let ctx = cfg.budget.default_context_tokens;
    let out = cfg.budget.max_output_tokens;
    let route = resolve_route(cfg, RoutingRole::Scan).ok();
    let is_cloud = route.as_ref().is_some_and(|r| r.is_cloud);
    let model_name = route
        .as_ref()
        .map(|r| r.config.model.as_str())
        .unwrap_or("unknown");
    let model_lower = model_name.to_ascii_lowercase();
    let is_reasoning = is_reasoning_model_name(&model_lower);
    let explicit_num_ctx = route.as_ref().and_then(|r| r.config.num_ctx);
    let needed_num_ctx = ctx.saturating_add(out);

    let mut warnings = Vec::new();
    if ctx < 2048 {
        warnings.push(format!(
            "default_context_tokens ({ctx}) is too low — code chunks will lose context (recommend >= 6144 Local / 16384-32768 Cloud)"
        ));
    }
    if !is_cloud && !remote_active {
        if let Some(explicit_ctx) = explicit_num_ctx {
            if needed_num_ctx > explicit_ctx {
                warnings.push(format!(
                    "default_context_tokens ({ctx}) + max_output_tokens ({out}) = {needed_num_ctx} exceeds Ollama num_ctx ({explicit_ctx}) — raise provider num_ctx >= {needed_num_ctx} or lower budget so Ollama never truncates prompts/thinking"
                ));
            }
        } else if needed_num_ctx > 65_536 {
            warnings.push(format!(
                "default_context_tokens ({ctx}) + max_output_tokens ({out}) = {needed_num_ctx} exceeds auto Ollama num_ctx cap (65536)"
            ));
        }
    }
    if ctx > 65_536 {
        warnings.push(format!(
            "default_context_tokens ({ctx}) is very high — risk of hitting model context limit or timeouts (recommend 16384-32768)"
        ));
    }
    if out < 1024 {
        warnings.push(format!(
            "max_output_tokens ({out}) is too low — JSON responses will truncate mid-output (recommend 2048-8192)"
        ));
    } else if out < 4096 && (is_cloud || is_reasoning) {
        warnings.push(format!(
            "max_output_tokens ({out}) may be too low for Cloud/reasoning model '{model_name}' (reasoning tokens count toward output; recommend 8192)"
        ));
    }
    if out > 32_768 {
        warnings.push(format!(
            "max_output_tokens ({out}) is very high — many providers cap output at 8192-16384"
        ));
    }
    if !is_cloud && !remote_active && out > ctx {
        warnings.push(format!(
            "max_output_tokens ({out}) > default_context_tokens ({ctx}) on local model"
        ));
    }

    if warnings.is_empty() {
        let mode = if is_cloud {
            "Cloud"
        } else if remote_active {
            "Remote"
        } else {
            "Local"
        };
        CheckItem {
            category: "Budget",
            level: Level::Pass,
            detail: format!("default_context_tokens={ctx}, max_output_tokens={out} (OK for {mode})"),
        }
    } else {
        CheckItem {
            category: "Budget",
            level: Level::Warn,
            detail: warnings.join("; "),
        }
    }
}

fn verify_dir_writable(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".crux-write-probe-{}", std::process::id()));
    let ok = fs::write(&probe, b"ok").is_ok();
    let _ = fs::remove_file(&probe);
    ok
}

fn print_report(checks: &[CheckItem], quiet: bool) {
    if !quiet {
        println!("{}", "CRUX Doctor — System & Security Diagnostics".bold().cyan());
    }
    for item in checks {
        if quiet {
            let tag = match item.level {
                Level::Pass => "PASS",
                Level::Warn => "WARN",
                Level::Fail => "FAIL",
            };
            println!("{tag}\t{}\t{}", item.category, item.detail);
        } else {
            let badge = match item.level {
                Level::Pass => "PASS".green().bold().to_string(),
                Level::Warn => "WARN".yellow().bold().to_string(),
                Level::Fail => "FAIL".red().bold().to_string(),
            };
            println!("  [{}] {:<16} {}", badge, item.category, item.detail);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::machine::MachineConfig;

    #[test]
    fn budget_check_warns_on_misconfigured_context_and_output_tokens() {
        let mut cfg = MachineConfig::default();
        cfg.budget.default_context_tokens = 6144;
        cfg.budget.max_output_tokens = 2048;
        let ok = check_budget(&cfg, false);
        assert_eq!(ok.level, Level::Pass);

        // Local default_context_tokens + max_output_tokens > explicit Ollama num_ctx (8192)
        cfg.providers.get_mut("local_main").unwrap().num_ctx = Some(8192);
        cfg.budget.default_context_tokens = 16_384;
        let exceeds_ctx = check_budget(&cfg, false);
        assert_eq!(exceeds_ctx.level, Level::Warn);
        assert!(exceeds_ctx.detail.contains("exceeds Ollama num_ctx"));

        // Sum-aware trap: 16384 + 8192 = 24576 > 16384 MUST warn, while num_ctx = 24576 PASSES!
        cfg.providers.get_mut("local_main").unwrap().num_ctx = Some(16_384);
        cfg.budget.default_context_tokens = 16_384;
        cfg.budget.max_output_tokens = 8192;
        let sum_trap = check_budget(&cfg, false);
        assert_eq!(sum_trap.level, Level::Warn);
        assert!(sum_trap.detail.contains("= 24576 exceeds Ollama num_ctx (16384)"));
        cfg.providers.get_mut("local_main").unwrap().num_ctx = Some(24_576);
        assert_eq!(check_budget(&cfg, false).level, Level::Pass);

        // Too-low context
        cfg.budget.default_context_tokens = 1024;
        cfg.budget.max_output_tokens = 512;
        let too_low = check_budget(&cfg, false);
        assert_eq!(too_low.level, Level::Warn);
        assert!(too_low.detail.contains("default_context_tokens (1024) is too low"));
        assert!(too_low.detail.contains("max_output_tokens (512) is too low"));

        // Too-high max_output_tokens and reasoning model with low output budget
        cfg.budget.default_context_tokens = 32_768;
        cfg.budget.max_output_tokens = 65_536;
        cfg.providers.get_mut("local_main").unwrap().num_ctx = Some(65_536);
        let too_high = check_budget(&cfg, false);
        assert_eq!(too_high.level, Level::Warn);
        assert!(too_high.detail.contains("max_output_tokens (65536) is very high"));

        // Cloud/reasoning model with < 4096 max_output_tokens
        cfg.providers.get_mut("local_main").unwrap().model = "qwen/qwen4-35b-a3b".to_string();
        cfg.providers.get_mut("local_main").unwrap().api_key_env = Some("TEST_KEY".to_string());
        cfg.budget.max_output_tokens = 2048;
        let reasoning_low = check_budget(&cfg, false);
        assert_eq!(reasoning_low.level, Level::Warn);
        assert!(reasoning_low.detail.contains("reasoning tokens count toward output"));
    }
}
