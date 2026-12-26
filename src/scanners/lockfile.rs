use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::reporters::model::Finding;
use crate::scanners::osv::{vuln_to_finding, OsvVuln};

pub const DEFAULT_OSV_API_BASE: &str = "https://api.osv.dev";
const MAX_DEPS_PER_BATCH: usize = 200;
const OSV_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LockfileDep {
    pub lockfile: String,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

#[derive(Serialize)]
struct OsvBatchRequest<'a> {
    queries: Vec<OsvQueryItem<'a>>,
}

#[derive(Serialize)]
struct OsvQueryItem<'a> {
    package: OsvPkgRef<'a>,
    version: &'a str,
}

#[derive(Serialize)]
struct OsvPkgRef<'a> {
    name: &'a str,
    ecosystem: &'a str,
}

#[derive(Deserialize)]
struct OsvBatchResponse {
    #[serde(default)]
    results: Vec<OsvBatchResultItem>,
}

#[derive(Deserialize)]
struct OsvBatchResultItem {
    #[serde(default)]
    vulns: Vec<OsvVuln>,
}

/// Discovers and parses supported lockfiles inside `target` (respects `.gitignore`, max 200 deps).
pub fn collect_lockfile_deps(target: &Path) -> Vec<LockfileDep> {
    collect_lockfile_deps_with_ignore(target, &[])
}

/// Discovers lockfiles while honoring `[graph].ignore` patterns (e.g. `demo-*/**`).
pub fn collect_lockfile_deps_with_ignore(target: &Path, ignore_patterns: &[String]) -> Vec<LockfileDep> {
    let root = if target.is_file() {
        target.parent().unwrap_or(target)
    } else {
        target
    };
    let mut deps = Vec::new();
    let mut seen = HashSet::new();

    let walker = WalkBuilder::new(root)
        .standard_filters(true)
        .max_depth(Some(4))
        .build();

    for entry in walker.flatten() {
        if deps.len() >= MAX_DEPS_PER_BATCH {
            break;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if !ignore_patterns.is_empty()
            && crate::core::graph::is_ignored_by_patterns(path, root, ignore_patterns)
        {
            continue;
        }
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        let parsed = match file_name.as_str() {
            "Cargo.lock" => parse_cargo_lock(&raw, &rel),
            "package-lock.json" => parse_package_lock(&raw, &rel),
            "requirements.txt" => parse_requirements_txt(&raw, &rel),
            "go.mod" => parse_go_mod(&raw, &rel),
            _ => Vec::new(),
        };

        for dep in parsed {
            if seen.insert((dep.ecosystem.clone(), dep.name.clone(), dep.version.clone())) {
                deps.push(dep);
                if deps.len() >= MAX_DEPS_PER_BATCH {
                    break;
                }
            }
        }
    }

    deps
}

/// Queries OSV.dev batch endpoint using ONLY `(ecosystem, name, version)` (never source code/secrets).
pub async fn query_osv_batch(
    client: &Client,
    api_base: &str,
    deps: &[LockfileDep],
) -> Result<Vec<Finding>> {
    if deps.is_empty() {
        return Ok(Vec::new());
    }

    let queries = deps
        .iter()
        .map(|d| OsvQueryItem {
            package: OsvPkgRef {
                name: &d.name,
                ecosystem: &d.ecosystem,
            },
            version: &d.version,
        })
        .collect();

    let url = format!("{}/v1/querybatch", api_base.trim_end_matches('/'));
    let payload = OsvBatchRequest { queries };
    let mut last_err: Option<anyhow::Error> = None;
    let mut batch_opt: Option<OsvBatchResponse> = None;

    for attempt in 1..=2 {
        match client
            .post(&url)
            .timeout(Duration::from_secs(OSV_TIMEOUT_SECS))
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let batch: OsvBatchResponse = resp
                    .json()
                    .await
                    .context("Failed to parse OSV batch JSON response")?;
                batch_opt = Some(batch);
                break;
            }
            Ok(resp) if (resp.status().is_server_error() || resp.status().as_u16() == 429) && attempt == 1 => {
                last_err = Some(anyhow::anyhow!("OSV API returned HTTP {}", resp.status()));
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            Ok(resp) => {
                anyhow::bail!("OSV API returned HTTP {}", resp.status());
            }
            Err(err) if attempt == 1 => {
                last_err = Some(anyhow::Error::new(err).context("Failed to reach OSV.dev batch API"));
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            Err(err) => {
                return Err(err).context("Failed to reach OSV.dev batch API");
            }
        }
    }

    let Some(batch) = batch_opt else {
        return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("OSV API request failed")));
    };

    let mut findings = Vec::new();
    for (dep, item) in deps.iter().zip(batch.results.into_iter()) {
        for vuln in item.vulns {
            let idx = findings.len();
            findings.push(vuln_to_finding(
                idx,
                &dep.lockfile,
                &dep.name,
                &dep.version,
                &dep.ecosystem,
                &vuln,
            ));
        }
    }
    Ok(findings)
}

pub fn parse_cargo_lock(raw: &str, lockfile: &str) -> Vec<LockfileDep> {
    let Ok(val) = toml::from_str::<toml::Value>(raw) else {
        return Vec::new();
    };
    let Some(pkgs) = val.get("package").and_then(toml::Value::as_array) else {
        return Vec::new();
    };
    pkgs.iter()
        .filter_map(|p| {
            // Only query external registry crates (entries that carry `source` or `checksum`).
            if p.get("source").is_none() && p.get("checksum").is_none() {
                return None;
            }
            let name = p.get("name")?.as_str()?.trim();
            let version = p.get("version")?.as_str()?.trim();
            if name.is_empty() || version.is_empty() {
                return None;
            }
            Some(LockfileDep {
                lockfile: lockfile.to_string(),
                ecosystem: "crates.io".to_string(),
                name: name.to_string(),
                version: version.to_string(),
            })
        })
        .collect()
}

pub fn parse_package_lock(raw: &str, lockfile: &str) -> Vec<LockfileDep> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();

    if let Some(packages) = val.get("packages").and_then(Value::as_object) {
        for (key, meta) in packages {
            let Some(raw_name) = key.rsplit("node_modules/").next() else {
                continue;
            };
            if key.is_empty() || raw_name.is_empty() {
                continue;
            }
            if let Some(ver) = meta.get("version").and_then(Value::as_str) {
                out.push(LockfileDep {
                    lockfile: lockfile.to_string(),
                    ecosystem: "npm".to_string(),
                    name: raw_name.to_string(),
                    version: ver.trim().to_string(),
                });
            }
        }
    } else if let Some(deps) = val.get("dependencies").and_then(Value::as_object) {
        for (name, meta) in deps {
            if let Some(ver) = meta.get("version").and_then(Value::as_str) {
                out.push(LockfileDep {
                    lockfile: lockfile.to_string(),
                    ecosystem: "npm".to_string(),
                    name: name.clone(),
                    version: ver.trim().to_string(),
                });
            }
        }
    }

    out
}

pub fn parse_requirements_txt(raw: &str, lockfile: &str) -> Vec<LockfileDep> {
    raw.lines()
        .filter_map(|line| {
            let cleaned = line.split('#').next()?.trim();
            let (name, ver) = cleaned.split_once("==")?;
            let name = name.split('[').next()?.trim();
            let ver = ver.split(';').next()?.trim();
            if name.is_empty() || ver.is_empty() {
                return None;
            }
            Some(LockfileDep {
                lockfile: lockfile.to_string(),
                ecosystem: "PyPI".to_string(),
                name: name.to_string(),
                version: ver.to_string(),
            })
        })
        .collect()
}

pub fn parse_go_mod(raw: &str, lockfile: &str) -> Vec<LockfileDep> {
    let mut out = Vec::new();
    let mut in_block = false;

    for line in raw.lines() {
        let trimmed = line.split("//").next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("require (") || trimmed == "require(" {
            in_block = true;
            continue;
        }
        if in_block && trimmed == ")" {
            in_block = false;
            continue;
        }

        let candidate = if in_block {
            Some(trimmed)
        } else {
            trimmed.strip_prefix("require ").map(str::trim)
        };
        if let Some(entry) = candidate {
            let mut parts = entry.split_whitespace();
            if let (Some(name), Some(ver)) = (parts.next(), parts.next()) {
                if ver.starts_with('v') {
                    out.push(LockfileDep {
                        lockfile: lockfile.to_string(),
                        ecosystem: "Go".to_string(),
                        name: name.to_string(),
                        version: ver.trim_start_matches('v').to_string(),
                    });
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporters::model::Severity;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_all_four_lockfile_formats() {
        let cargo = r#"
[[package]]
name = "local-app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let c_deps = parse_cargo_lock(cargo, "Cargo.lock");
        assert_eq!(c_deps.len(), 1);
        assert_eq!(c_deps[0].ecosystem, "crates.io");
        assert_eq!(c_deps[0].name, "serde");

        let npm = r#"{"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"}}}"#;
        let n_deps = parse_package_lock(npm, "package-lock.json");
        assert_eq!(n_deps.len(), 1);
        assert_eq!(n_deps[0].name, "lodash");

        let py = "requests==2.31.0 # http\nflask[async]==3.0.0; python_version>='3.8'\n";
        let p_deps = parse_requirements_txt(py, "requirements.txt");
        assert_eq!(p_deps.len(), 2);
        assert_eq!(p_deps[1].name, "flask");

        let go = "module example.com/app\nrequire (\n    golang.org/x/crypto v0.18.0\n)\n";
        let g_deps = parse_go_mod(go, "go.mod");
        assert_eq!(g_deps.len(), 1);
        assert_eq!(g_deps[0].version, "0.18.0");
    }

    #[tokio::test]
    async fn queries_mock_osv_batch_endpoint_and_maps_findings() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let _ = socket.read(&mut buf).await;

            let body = r#"{"results":[{"vulns":[{"id":"GHSA-test-0001","aliases":["CVE-2025-0001"],"summary":"Prototype pollution","database_specific":{"cvss_score":9.1},"affected":[{"ranges":[{"events":[{"fixed":"4.17.21"}]}]}]}]}]}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
        });

        let deps = vec![LockfileDep {
            lockfile: "package-lock.json".to_string(),
            ecosystem: "npm".to_string(),
            name: "lodash".to_string(),
            version: "4.17.20".to_string(),
        }];

        let client = Client::new();
        let findings = query_osv_batch(&client, &format!("http://{addr}"), &deps)
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::P0);
        assert_eq!(
            findings[0].evidence.as_ref().unwrap().rule_id.as_deref(),
            Some("CVE-2025-0001")
        );
        assert!(findings[0].evidence.as_ref().unwrap().verified);
    }

    #[test]
    fn respects_graph_ignore_patterns_for_demo_lockfiles() {
        let dir = tempfile::tempdir().unwrap();
        let demo = dir.path().join("demo-verifiable-document-issuer");
        let prod = dir.path().join("backend");
        fs::create_dir_all(&demo).unwrap();
        fs::create_dir_all(&prod).unwrap();
        fs::write(
            demo.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"node_modules/old-vuln":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        fs::write(
            prod.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"node_modules/real-pkg":{"version":"2.0.0"}}}"#,
        )
        .unwrap();

        let deps = collect_lockfile_deps_with_ignore(dir.path(), &["demo-*/**".to_string()]);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "real-pkg");
    }

    #[tokio::test]
    async fn retries_osv_batch_once_on_503_before_succeeding() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for attempt in 1..=2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 8192];
                let _ = socket.read(&mut buf).await;
                let reply = if attempt == 1 {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    let body = r#"{"results":[{"vulns":[{"id":"GHSA-retry-0001","summary":"Recovered on retry"}]}]}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });

        let deps = vec![LockfileDep {
            lockfile: "package-lock.json".to_string(),
            ecosystem: "npm".to_string(),
            name: "lodash".to_string(),
            version: "4.17.15".to_string(),
        }];
        let findings = query_osv_batch(&Client::new(), &format!("http://{addr}"), &deps)
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence.as_ref().unwrap().rule_id.as_deref(), Some("GHSA-retry-0001"));
    }
}
