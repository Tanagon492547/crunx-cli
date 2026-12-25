use std::time::Duration;

use anyhow::{bail, Result};
use reqwest::Client;
use serde_json::json;

use crate::config::machine::ProviderConfig;
use crate::providers::ollama_fit::{pick_best_model_for_hardware, provider_model_is_auto, OllamaModelInfo};

pub const DEFAULT_OLLAMA_NUM_CTX: usize = 8192;

/// Heuristic for URLs pointing at a local/remote Ollama instance (without extra network probes).
pub fn is_likely_ollama_url(base_url: &str) -> bool {
    let lower = base_url.to_ascii_lowercase();
    lower.contains(":11434") || lower.contains("ollama")
}

/// Strips trailing `/` and an optional `/v1` suffix so `/api/tags` and `/api/generate` resolve correctly.
pub fn derive_ollama_root(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if let Some(root) = trimmed.strip_suffix("/v1") {
        root.trim_end_matches('/').to_string()
    } else {
        trimmed.to_string()
    }
}

/// Probes Ollama `GET {root}/api/tags` for full metadata (name, size_bytes, quantization_level, parameter_size).
/// Falls back to OpenAI-compatible `GET {base_url}/models` (with `size_bytes = 0`) when `/api/tags` is unavailable.
pub async fn probe_ollama_model_infos(base_url: &str) -> Vec<OllamaModelInfo> {
    let Ok(client) = Client::builder()
        .timeout(Duration::from_millis(1500))
        .build()
    else {
        return Vec::new();
    };

    let base = base_url.trim().trim_end_matches('/');
    let root = derive_ollama_root(base);
    let tags_url = format!("{root}/api/tags");
    if let Ok(resp) = client.get(&tags_url).send().await {
        if resp.status().is_success() {
            if let Ok(body) = resp.json::<serde_json::Value>().await {
                if let Some(arr) = body.get("models").and_then(|v| v.as_array()) {
                    let parsed: Vec<OllamaModelInfo> = arr
                        .iter()
                        .filter_map(|m| {
                            let name = m.get("name").and_then(|n| n.as_str())?.to_string();
                            let size_bytes = m.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                            let details = m.get("details");
                            let quantization_level = details
                                .and_then(|d| d.get("quantization_level"))
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.trim().is_empty())
                                .map(str::to_string);
                            let parameter_size = details
                                .and_then(|d| d.get("parameter_size"))
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.trim().is_empty())
                                .map(str::to_string);
                            Some(OllamaModelInfo {
                                name,
                                size_bytes,
                                quantization_level,
                                parameter_size,
                            })
                        })
                        .collect();
                    if !parsed.is_empty() {
                        return parsed;
                    }
                }
            }
        }
    }

    let models_url = format!("{base}/models");
    let Ok(resp) = client.get(&models_url).send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(body) = resp.json::<serde_json::Value>().await else {
        return Vec::new();
    };
    body.get("data")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    let name = m.get("id").and_then(|n| n.as_str())?.to_string();
                    Some(OllamaModelInfo {
                        name,
                        size_bytes: 0,
                        quantization_level: None,
                        parameter_size: None,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Probes an OpenAI-compatible or Ollama server for installed model names.
pub async fn probe_ollama_models(base_url: &str) -> Vec<String> {
    probe_ollama_model_infos(base_url)
        .await
        .into_iter()
        .map(|m| m.name)
        .collect()
}

/// Resolves `model = "auto"` on an Ollama provider to the best installed RAM/VRAM-safe model.
/// Manual model names pass through unchanged with zero network overhead.
pub async fn resolve_auto_model_for_provider(
    cfg: &ProviderConfig,
    vram_total_mb: Option<u64>,
    total_ram_mb: u64,
) -> Result<ProviderConfig> {
    if !provider_model_is_auto(cfg) {
        return Ok(cfg.clone());
    }
    let base_url = cfg
        .base_url
        .as_deref()
        .unwrap_or("http://127.0.0.1:11434/v1");
    let infos = probe_ollama_model_infos(base_url).await;
    if infos.is_empty() {
        bail!(
            "model = \"auto\" could not reach Ollama at {base_url} or no models are installed. Start Ollama and run `ollama pull qwen3:4b`, or set an explicit model via `crux model set <MODEL>`."
        );
    }
    let num_ctx = cfg.num_ctx.unwrap_or(DEFAULT_OLLAMA_NUM_CTX);
    let Some(chosen) = pick_best_model_for_hardware(&infos, vram_total_mb, total_ram_mb, num_ctx)
    else {
        bail!(
            "model = \"auto\" found no installed Ollama model fitting safe RAM budget (<= 70% of {:.1} GiB RAM). Pull a smaller model/quant or override manually via `crux model set <MODEL>`.",
            total_ram_mb as f64 / 1024.0
        );
    };
    let mut resolved = cfg.clone();
    resolved.model = chosen;
    Ok(resolved)
}

/// Checks if a configured model name matches any installed model (case-insensitive, handles implicit `:latest`).
pub fn model_matches_installed(configured: &str, installed: &[String]) -> bool {
    let target = configured.trim().to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    let target_with_latest = if target.contains(':') {
        target.clone()
    } else {
        format!("{target}:latest")
    };
    installed.iter().any(|raw| {
        let candidate = raw.trim().to_ascii_lowercase();
        if candidate == target || candidate == target_with_latest {
            return true;
        }
        if !candidate.contains(':') && format!("{candidate}:latest") == target {
            return true;
        }
        false
    })
}

/// Best-effort request telling Ollama to unload a model from VRAM immediately (`keep_alive: 0`).
/// Never errors out a completed scan job if the server is offline or non-Ollama.
pub async fn unload_ollama_model(base_url: &str, model: &str) -> bool {
    let Ok(client) = Client::builder().timeout(Duration::from_secs(3)).build() else {
        return false;
    };
    let root = derive_ollama_root(base_url);
    let url = format!("{root}/api/generate");
    let Ok(resp) = client
        .post(&url)
        .json(&json!({
            "model": model,
            "keep_alive": 0
        }))
        .send()
        .await
    else {
        return false;
    };
    resp.status().is_success()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn derives_ollama_root_and_matches_models() {
        assert_eq!(
            derive_ollama_root("http://127.0.0.1:11434/v1"),
            "http://127.0.0.1:11434"
        );
        assert_eq!(
            derive_ollama_root("http://127.0.0.1:11434/v1/"),
            "http://127.0.0.1:11434"
        );
        assert_eq!(
            derive_ollama_root("http://127.0.0.1:11434/"),
            "http://127.0.0.1:11434"
        );

        let installed = vec!["qwen3:4b".to_string(), "llama3.2:latest".to_string()];
        assert!(model_matches_installed("qwen3:4b", &installed));
        assert!(model_matches_installed("QWEN3:4B", &installed));
        assert!(model_matches_installed("llama3.2", &installed));
        assert!(!model_matches_installed("qwen2.5-coder:7b", &installed));

        assert!(is_likely_ollama_url("http://127.0.0.1:11434/v1"));
        assert!(is_likely_ollama_url("http://ollama.local:8080/v1"));
        assert!(!is_likely_ollama_url("https://openrouter.ai/api/v1"));
        assert!(!is_likely_ollama_url("http://127.0.0.1:1234/v1"));
    }

    #[tokio::test]
    async fn unloads_model_via_ollama_generate_keep_alive_zero() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"done":true}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(reply.as_bytes()).await;
            req
        });

        let ok = unload_ollama_model(&format!("http://{addr}/v1"), "qwen3:4b").await;
        let captured = server.await.unwrap();
        assert!(ok);
        assert!(captured.starts_with("POST /api/generate "));
        assert!(captured.contains("\"keep_alive\":0") || captured.contains("\"keep_alive\": 0"));
        assert!(captured.contains("\"model\":\"qwen3:4b\"") || captured.contains("\"model\": \"qwen3:4b\""));
    }
}
