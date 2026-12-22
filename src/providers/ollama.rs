use std::time::Duration;

use reqwest::Client;
use serde_json::json;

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

/// Probes an OpenAI-compatible or Ollama server for installed model names.
/// Tries `GET {base_url}/models` (`data[].id`) first, then falls back to `GET {ollama_root}/api/tags` (`models[].name`).
pub async fn probe_ollama_models(base_url: &str) -> Vec<String> {
    let Ok(client) = Client::builder()
        .timeout(Duration::from_millis(1500))
        .build()
    else {
        return Vec::new();
    };

    let base = base_url.trim().trim_end_matches('/');
    let models_url = format!("{base}/models");
    if let Ok(resp) = client.get(&models_url).send().await {
        if resp.status().is_success() {
            if let Ok(body) = resp.json::<serde_json::Value>().await {
                if let Some(arr) = body.get("data").and_then(|v| v.as_array()) {
                    let parsed: Vec<String> = arr
                        .iter()
                        .filter_map(|m| m.get("id").and_then(|n| n.as_str()).map(str::to_string))
                        .collect();
                    if !parsed.is_empty() {
                        return parsed;
                    }
                }
            }
        }
    }

    let root = derive_ollama_root(base);
    let tags_url = format!("{root}/api/tags");
    let Ok(resp) = client.get(&tags_url).send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(body) = resp.json::<serde_json::Value>().await else {
        return Vec::new();
    };
    body.get("models")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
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
