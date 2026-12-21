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
            });
        }
        Ok(Self { rules })
    }

    pub fn redact(&self, input: &str) -> RedactionResult {
        let mut current = input.to_string();
        let mut count = 0usize;

        for rule in &self.rules {
            let matches = rule.regex.find_iter(&current).count();
            if matches > 0 {
                count += matches;
                current = rule
                    .regex
                    .replace_all(&current, rule.replacement)
                    .into_owned();
            }
        }

        RedactionResult {
            text: current,
            redactions_count: count,
        }
    }
}

fn builtin_rules() -> Result<Vec<RedactionRule>> {
    // Ordered most-specific first to avoid partial matches.
    let specs: &[(&str, &'static str)] = &[
        (r"(?i)Bearer\s+[A-Za-z0-9._\-]{12,}", "[REDACTED:SECRET]"),
        (r"\bsk-[A-Za-z0-9_\-]{12,}\b", "[REDACTED:SECRET]"),
        (r"\bAIza[0-9A-Za-z_\-]{16,}\b", "[REDACTED:SECRET]"),
        (r"\bgh[pousr]_[A-Za-z0-9]{16,}\b", "[REDACTED:SECRET]"),
        (
            r#"(?i)\b(?:api[_-]?key|secret|access[_-]?token|password)\s*[:=]\s*['"]?[^\s'"`,;]{6,}['"]?"#,
            "[REDACTED:SECRET]",
        ),
        (
            r#"(?i)\bfileId\s*[:=]\s*`?[A-Za-z0-9_\-]{8,}`?"#,
            "[REDACTED:FILE_ID]",
        ),
        (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED:IP]"),
        (r#"[A-Za-z]:\\[^\s"'`,;)\]]+"#, "[REDACTED:PATH]"),
        (
            r#"/(?:home|Users|opt|var|etc)/[^\s"'`,;)\]]+"#,
            "[REDACTED:PATH]",
        ),
    ];

    let mut rules = Vec::with_capacity(specs.len());
    for (pattern, replacement) in specs {
        rules.push(RedactionRule {
            regex: Regex::new(pattern)?,
            replacement,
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
}
