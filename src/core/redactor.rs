use anyhow::{Context, Result};
use regex::Regex;

#[derive(Debug, Clone)]
pub struct RedactionResult {
    pub text: String,
    pub redactions_count: usize,
}

struct RedactionRule {
    regex: Regex,
    replacement: &'static str,
    skip_runtime_lookup: bool,
}

/// Shared redactor (Reuse >= 2: State Distiller, Prompt Builder, Server Logger).
pub struct Redactor {
    rules: Vec<RedactionRule>,
}

impl Redactor {
    pub fn new(custom_patterns: &[String]) -> Result<Self> {
        let mut rules = builtin_rules()?;
        for pattern in custom_patterns {
            let regex = Regex::new(pattern)
                .with_context(|| format!("Invalid custom redact_pattern regex: '{pattern}'"))?;
            rules.push(RedactionRule {
                regex,
                replacement: "[REDACTED:CUSTOM]",
                skip_runtime_lookup: false,
            });
        }
        Ok(Self { rules })
    }

    pub fn redact(&self, input: &str) -> RedactionResult {
        let mut current = input.to_string();
        let mut count = 0usize;

        for rule in &self.rules {
            if rule.skip_runtime_lookup {
                let mut rule_hits = 0usize;
                let replaced = rule.regex.replace_all(&current, |caps: &regex::Captures<'_>| {
                    let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                    if is_runtime_env_lookup(matched) {
                        matched.to_string()
                    } else {
                        rule_hits += 1;
                        rule.replacement.to_string()
                    }
                });
                if rule_hits > 0 {
                    count += rule_hits;
                    current = replaced.into_owned();
                }
            } else {
                let matches = rule.regex.find_iter(&current).count();
                if matches > 0 {
                    count += matches;
                    current = rule
                        .regex
                        .replace_all(&current, rule.replacement)
                        .into_owned();
                }
            }
        }

        RedactionResult {
            text: current,
            redactions_count: count,
        }
    }
}

fn is_runtime_env_lookup(matched: &str) -> bool {
    let lower = matched.to_ascii_lowercase();
    if lower.contains("||") || lower.contains("??") {
        return false;
    }
    [
        "process.env",
        "configservice",
        "config.get",
        "env.get",
        "std::env",
        "os.getenv",
        "os.environ",
        "getenv(",
        "env(",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn builtin_rules() -> Result<Vec<RedactionRule>> {
    // Ordered most-specific first to avoid partial matches.
    let specs: &[(&str, &'static str, bool)] = &[
        (r"(?i)Bearer\s+[A-Za-z0-9._\-]{12,}", "[REDACTED:SECRET]", false),
        (r"\bsk-[A-Za-z0-9_\-]{12,}\b", "[REDACTED:SECRET]", false),
        (r"\bAIza[0-9A-Za-z_\-]{16,}\b", "[REDACTED:SECRET]", false),
        (r"\bgh[pousr]_[A-Za-z0-9]{16,}\b", "[REDACTED:SECRET]", false),
        (
            r#"(?i)\b(?:api[_-]?key|secret|access[_-]?token|password)\s*[:=]\s*['"]?[^\s'"`,;]{6,}['"]?"#,
            "[REDACTED:SECRET]",
            true,
        ),
        (
            r#"(?i)\bfileId\s*[:=]\s*`?[A-Za-z0-9_\-]{8,}`?"#,
            "[REDACTED:FILE_ID]",
            false,
        ),
        (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED:IP]", false),
        (r#"[A-Za-z]:\\[^\s"'`,;)\]]+"#, "[REDACTED:PATH]", false),
        (
            r#"/(?:home|Users|opt|var|etc)/[^\s"'`,;)\]]+"#,
            "[REDACTED:PATH]",
            false,
        ),
    ];

    let mut rules = Vec::with_capacity(specs.len());
    for (pattern, replacement, skip_runtime_lookup) in specs {
        rules.push(RedactionRule {
            regex: Regex::new(pattern)?,
            replacement,
            skip_runtime_lookup: *skip_runtime_lookup,
        });
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_ips_paths_file_ids_secrets_and_custom_patterns() {
        let custom = vec![r"INTERNAL-\d{4}".to_string()];
        let redactor = Redactor::new(&custom).unwrap();

        let sample = "\
Host: 192.168.1.42
WinPath: C:\\Users\\demo\\secrets\\token.json
UnixPath: /opt/projects/demo-app/app.env
Drive: fileId: `1AbCdEfGhIjKlMnOpQr`
Key: sk-proj-1234567890abcdef
Auth: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig
Code: INTERNAL-9001";

        let res = redactor.redact(sample);
        assert!(res.redactions_count >= 7);
        assert!(!res.text.contains("192.168.1.42"));
        assert!(!res.text.contains("C:\\Users\\demo"));
        assert!(!res.text.contains("/opt/projects/demo-app"));
        assert!(!res.text.contains("1AbCdEfGhIjKlMnOpQr"));
        assert!(!res.text.contains("sk-proj-1234567890abcdef"));
        assert!(!res.text.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!res.text.contains("INTERNAL-9001"));
    }

    #[test]
    fn rejects_invalid_custom_regex() {
        assert!(Redactor::new(&["[unclosed".to_string()]).is_err());
    }

    #[test]
    fn preserves_runtime_env_and_config_secret_lookups_while_redacting_literals() {
        let redactor = Redactor::new(&[]).unwrap();

        let safe = "const secret = this.configService.get('JWT_REFRESH_SECRET');\nconst api_key = process.env.API_KEY;\nlet password = std::env::var(\"DB_PASS\").unwrap();\n";
        let safe_res = redactor.redact(safe);
        assert_eq!(safe_res.redactions_count, 0);
        assert_eq!(safe_res.text, safe);

        let unsafe_sample = "const secret = \"superHardcodedValue123\";\n";
        let unsafe_res = redactor.redact(unsafe_sample);
        assert_eq!(unsafe_res.redactions_count, 1);
        assert!(unsafe_res.text.contains("[REDACTED:SECRET]"));
        assert!(!unsafe_res.text.contains("superHardcodedValue123"));
    }
}
