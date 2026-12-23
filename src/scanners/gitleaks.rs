use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use chrono::Utc;
use serde::Deserialize;

use crate::reporters::model::{Evidence, Finding, FindingCategory, FindingSource, Severity};
use crate::scanners::{ScannerRunResult, StaticScanner};

pub struct GitleaksScanner;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GitleaksItem {
    #[serde(default)]
    rule_id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    file: String,
    #[serde(default)]
    start_line: usize,
    // Used ONLY in-memory to check JWT `exp` expiration; NEVER copied into Finding.
    #[serde(default)]
    secret: String,
}

struct GitleaksGroup {
    rule: String,
    summary: String,
    file_norm: String,
    lines: Vec<usize>,
    total_count: usize,
    all_expired_jwt: bool,
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity((input.len() * 3) / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            buf.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Some(buf)
}

fn is_expired_jwt(secret: &str) -> bool {
    let mut parts = secret.trim().split('.');
    let Some(header) = parts.next() else {
        return false;
    };
    let Some(payload) = parts.next() else {
        return false;
    };
    let Some(sig) = parts.next() else {
        return false;
    };
    if parts.next().is_some()
        || !header.starts_with("eyJ")
        || payload.is_empty()
        || sig.is_empty()
    {
        return false;
    }
    let Some(decoded) = decode_base64url(payload) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&decoded) else {
        return false;
    };
    let Some(exp) = val.get("exp").and_then(|v| v.as_i64()) else {
        return false;
    };
    exp < Utc::now().timestamp()
}

impl StaticScanner for GitleaksScanner {
    fn name(&self) -> &'static str {
        "gitleaks"
    }

    fn detect_version(&self) -> Option<String> {
        let out = Command::new("gitleaks").arg("version").output().ok()?;
        if !out.status.success() {
            return None;
        }
        let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if ver.is_empty() { None } else { Some(ver) }
    }

    fn scan(&self, target: &Path) -> Result<ScannerRunResult> {
        let stamp = format!("{}-{}", std::process::id(), Utc::now().timestamp_millis());
        let report_file = std::env::temp_dir().join(format!("crux-gitleaks-{stamp}.json"));
        let temp_cfg_file = if !target.join(".gitleaks.toml").is_file() {
            let p = std::env::temp_dir().join(format!("crux-gitleaks-cfg-{stamp}.toml"));
            let cfg_toml = r#"[extend]
useDefault = true

[allowlist]
description = "CRUX skip build/cache/vendor directories for fast scans"
paths = [
  '''(^|[\\/])(target|node_modules|\.next|\.nuxt|\.svelte-kit|dist|build|out|\.venv|venv|__pycache__|coverage|\.cache|\.git)([\\/]|$)''',
  '''(^|[\\/])\.env(\..+)?\.local$''',
]
"#;
            fs::write(&p, cfg_toml).ok().map(|_| p)
        } else {
            None
        };

        let mut cmd = Command::new("gitleaks");
        cmd.args(["detect", "--no-git", "--exit-code", "0", "--report-format", "json"]);
        if let Some(ref cfg_path) = temp_cfg_file {
            cmd.arg("--config").arg(cfg_path);
        }
        let status = cmd
            .arg("--source")
            .arg(target)
            .arg("--report-path")
            .arg(&report_file)
            .status()
            .context("Failed to spawn gitleaks")?;

        let raw = fs::read_to_string(&report_file).unwrap_or_default();
        let _ = fs::remove_file(&report_file);
        if let Some(cfg_path) = temp_cfg_file {
            let _ = fs::remove_file(cfg_path);
        }

        if !status.success() && raw.trim().is_empty() {
            return Ok(ScannerRunResult {
                scanner: self.name(),
                skipped: true,
                findings: Vec::new(),
                note: Some(format!("gitleaks exited with status {status}")),
            });
        }

        let findings = parse_gitleaks_json(&raw)?;
        Ok(ScannerRunResult {
            scanner: self.name(),
            skipped: false,
            findings,
            note: None,
        })
    }
}

/// Converts Gitleaks JSON into P0 Security findings while strictly omitting raw secret values.
pub fn parse_gitleaks_json(raw: &str) -> Result<Vec<Finding>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let items: Vec<GitleaksItem> =
        serde_json::from_str(trimmed).context("Failed to parse gitleaks JSON report")?;

    let mut groups: Vec<GitleaksGroup> = Vec::new();
    let mut group_index: HashMap<(String, String), usize> = HashMap::new();

    for item in items {
        let rule = if item.rule_id.is_empty() {
            "generic-secret".to_string()
        } else {
            item.rule_id
        };
        let summary = if item.description.is_empty() {
            "Potential hardcoded secret detected".to_string()
        } else {
            item.description
        };
        let file_norm = item.file.replace('\\', "/");
        let expired = is_expired_jwt(&item.secret);
        let key = (file_norm.to_ascii_lowercase(), rule.to_ascii_lowercase());

        if let Some(&idx) = group_index.get(&key) {
            let g = &mut groups[idx];
            g.total_count += 1;
            g.all_expired_jwt = g.all_expired_jwt && expired;
            if item.start_line > 0 && !g.lines.contains(&item.start_line) {
                g.lines.push(item.start_line);
            }
        } else {
            let mut lines = Vec::new();
            if item.start_line > 0 {
                lines.push(item.start_line);
            }
            group_index.insert(key, groups.len());
            groups.push(GitleaksGroup {
                rule,
                summary,
                file_norm,
                lines,
                total_count: 1,
                all_expired_jwt: expired,
            });
        }
    }

    let findings = groups
        .into_iter()
        .enumerate()
        .map(|(idx, g)| {
            let first_line = g.lines.first().copied();
            let mut description = format!("{} [value redacted: ***]", g.summary);
            if g.total_count > 1 {
                let sample: Vec<String> = g.lines.iter().take(5).map(|l| l.to_string()).collect();
                let suffix = if g.lines.len() > 5 { ", ..." } else { "" };
                if sample.is_empty() {
                    description.push_str(&format!(" ({} occurrences in this file)", g.total_count));
                } else {
                    description.push_str(&format!(
                        " ({} occurrences in this file; lines: {}{})",
                        g.total_count,
                        sample.join(", "),
                        suffix
                    ));
                }
            }
            if g.all_expired_jwt {
                description.push_str(" [expired JWT]");
            }

            let severity = if g.all_expired_jwt {
                Severity::P3
            } else {
                Severity::P0
            };

            Finding {
                id: format!("GITLEAKS-{:03}", idx + 1),
                severity,
                source: FindingSource::Static,
                category: FindingCategory::Security,
                file: g.file_norm.clone(),
                line: first_line,
                title: format!("Hardcoded Secret ({})", g.rule),
                description,
                fix_suggestion: "Revoke/rotate this credential immediately, remove it from source code, and reference it via an environment variable (`api_key_env`).".to_string(),
                evidence: Some(Evidence {
                    file: g.file_norm,
                    line_start: first_line,
                    line_end: first_line,
                    snippet: None, // Never store raw secret snippet.
                    rule_id: Some(g.rule),
                    verified: true,
                }),
            }
        })
        .collect();

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gitleaks_json_as_p0_without_leaking_raw_secret() {
        let dummy_credential = "DUMMY_FIXTURE_VALUE_MUST_NOT_ECHO_9999";
        let fixture = format!(
            r#"[
                {{
                    "RuleID": "generic-api-key",
                    "Description": "Hardcoded API Credential",
                    "File": "src/config/dev.rs",
                    "StartLine": 19,
                    "Secret": "{dummy_credential}",
                    "Match": "credential = \"{dummy_credential}\""
                }}
            ]"#
        );

        let findings = parse_gitleaks_json(&fixture).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::P0);
        assert_eq!(findings[0].source, FindingSource::Static);
        assert_eq!(findings[0].category, FindingCategory::Security);
        assert_eq!(findings[0].line, Some(19));

        // Secret Shield verification: raw value MUST NEVER appear anywhere in Finding!
        let serialized = serde_json::to_string(&findings[0]).unwrap();
        assert!(!serialized.contains(dummy_credential));
        assert!(findings[0].description.contains("***"));
    }

    fn encode_b64url_for_test(data: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 0x3F) as usize] as char);
            }
        }
        out
    }

    #[test]
    fn deduplicates_repeated_file_hits_and_downgrades_expired_jwt_without_echoing_secret() {
        let hdr = encode_b64url_for_test(br#"{"alg":"HS256","typ":"JWT"}"#);
        let expired_payload = encode_b64url_for_test(br#"{"sub":"u1","exp":1600000000}"#);
        let active_payload = encode_b64url_for_test(br#"{"sub":"u2","exp":4102444800}"#);
        let expired_jwt = format!("{hdr}.{expired_payload}.mockSigExpired");
        let active_jwt = format!("{hdr}.{active_payload}.mockSigActive");

        let fixture = format!(
            r#"[
                {{"RuleID":"jwt","Description":"JWT Token","File":"postman.json","StartLine":12,"Secret":"{expired_jwt}"}},
                {{"RuleID":"jwt","Description":"JWT Token","File":"postman.json","StartLine":45,"Secret":"{expired_jwt}"}},
                {{"RuleID":"jwt","Description":"JWT Token","File":"postman.json","StartLine":88,"Secret":"{expired_jwt}"}},
                {{"RuleID":"jwt","Description":"JWT Token","File":"active.json","StartLine":3,"Secret":"{active_jwt}"}}
            ]"#
        );

        let findings = parse_gitleaks_json(&fixture).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].file, "postman.json");
        assert_eq!(findings[0].severity, Severity::P3);
        assert!(findings[0].description.contains("3 occurrences"));
        assert!(findings[0].description.contains("[expired JWT]"));
        assert!(!serde_json::to_string(&findings[0]).unwrap().contains(&expired_jwt));

        assert_eq!(findings[1].file, "active.json");
        assert_eq!(findings[1].severity, Severity::P0);
        assert!(!findings[1].description.contains("[expired JWT]"));
        assert!(!serde_json::to_string(&findings[1]).unwrap().contains(&active_jwt));
    }
}
