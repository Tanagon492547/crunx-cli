use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    P0,
    P1,
    P2,
    P3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingSource {
    Static,
    Ai,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingCategory {
    Security,
    Bug,
    Perf,
    Pdpa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScenarioType {
    Edge,
    Negative,
    Auth,
    Concurrency,
}

/// 0-Token Receipt Verifier evidence (§4.5).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Evidence {
    pub file: String,
    pub line_start: Option<usize>,
    pub line_end: Option<usize>,
    pub snippet: Option<String>,
    pub rule_id: Option<String>,
    #[serde(default)]
    pub verified: bool,
}

/// Token Ledger stats attached to every report (§4.6 & §4.7).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenStats {
    pub raw_context_tokens: usize,
    pub prompt_tokens: usize,
    pub completion_tokens: usize,
    pub distill_saved_tokens: usize,
    pub provider_mode: String,
    pub estimated_cloud_tokens_saved: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub source: FindingSource,
    pub category: FindingCategory,
    pub file: String,
    pub line: Option<usize>,
    pub title: String,
    pub description: String,
    pub fix_suggestion: String,
    #[serde(default)]
    pub evidence: Option<Evidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCase {
    pub title: String,
    pub target_file: String,
    pub scenario_type: ScenarioType,
    pub steps: Vec<String>,
    pub expected_result: String,
    pub code_snippet: Option<String>,
    #[serde(default)]
    pub evidence: Option<Evidence>,
}

/// JSON Intermediate Report (§4.7) saved alongside `.md` for checkpoints and structured tooling.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub job_id: String,
    pub project_id: String,
    pub actor: String,
    pub project_name: String,
    pub target_scope: String,
    pub model: String,
    pub created_at: String,
    pub duration_ms: u64,
    pub token_stats: TokenStats,
    pub findings: Vec<Finding>,
    pub test_cases: Vec<TestCase>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct LlmScanPayload {
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub test_cases: Vec<TestCase>,
}

/// Parses LLM JSON output (raw JSON or ```json fenced block).
/// Falls back cleanly to a single P3 informational finding if a small local model returns prose.
pub fn parse_llm_scan_payload(raw: &str, default_file: &str) -> LlmScanPayload {
    let trimmed = raw.trim();
    if let Ok(parsed) = serde_json::from_str::<LlmScanPayload>(trimmed) {
        return parsed;
    }

    if let Some(json_slice) = extract_json_object(trimmed) {
        if let Ok(parsed) = serde_json::from_str::<LlmScanPayload>(json_slice) {
            return parsed;
        }
    }

    if let Some(salvaged) = salvage_truncated_payload(trimmed) {
        return salvaged;
    }

    if trimmed.is_empty() {
        return LlmScanPayload::default();
    }

    LlmScanPayload {
        findings: vec![Finding {
            id: "AI-RAW-01".to_string(),
            severity: Severity::P3,
            source: FindingSource::Ai,
            category: FindingCategory::Bug,
            file: default_file.to_string(),
            line: None,
            title: "Unstructured AI Review Notes".to_string(),
            description: trimmed.chars().take(1200).collect(),
            fix_suggestion: "Review the notes above or switch to a JSON-capable local model.".to_string(),
            evidence: None,
        }],
        test_cases: Vec::new(),
    }
}

fn extract_json_object(text: &str) -> Option<&str> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if end > start {
        Some(&text[start..=end])
    } else {
        None
    }
}

/// Recovers every complete `{...}` `Finding` / `TestCase` from a truncated JSON array
/// (e.g., when a local LLM hits `num_predict` / `max_output_tokens` mid-response).
fn salvage_truncated_payload(raw: &str) -> Option<LlmScanPayload> {
    let findings: Vec<Finding> = extract_complete_array_objects(raw, "findings")
        .into_iter()
        .filter_map(|slice| serde_json::from_str::<Finding>(slice).ok())
        .collect();
    let test_cases: Vec<TestCase> = extract_complete_array_objects(raw, "test_cases")
        .into_iter()
        .filter_map(|slice| serde_json::from_str::<TestCase>(slice).ok())
        .collect();

    if findings.is_empty() && test_cases.is_empty() {
        None
    } else {
        Some(LlmScanPayload {
            findings,
            test_cases,
        })
    }
}

fn extract_complete_array_objects<'a>(raw: &'a str, key: &str) -> Vec<&'a str> {
    let needle = format!("\"{key}\"");
    let Some(key_pos) = raw.find(&needle) else {
        return Vec::new();
    };
    let rest = &raw[key_pos + needle.len()..];
    let Some(colon_off) = rest.find(':') else {
        return Vec::new();
    };
    let after_colon = &rest[colon_off + 1..];
    let trimmed_ws = after_colon.trim_start();
    if !trimmed_ws.starts_with('[') {
        return Vec::new();
    }
    let arr_start = (key_pos + needle.len() + colon_off + 1)
        + (after_colon.len() - trimmed_ws.len())
        + 1;
    let slice = &raw[arr_start..];

    let mut objects = Vec::new();
    let mut in_string = false;
    let mut escape = false;
    let mut depth = 0usize;
    let mut obj_start: Option<usize> = None;

    for (i, ch) in slice.char_indices() {
        if in_string {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            '}' => {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(start) = obj_start.take() {
                            objects.push(&slice[start..=i]);
                        }
                    }
                }
            }
            ']' if depth == 0 => break,
            _ => {}
        }
    }

    objects
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fenced_json_payload() {
        let raw = "Here is the analysis:\n```json\n{\n  \"findings\": [{\n    \"id\": \"SEC-1\",\n    \"severity\": \"P0\",\n    \"source\": \"ai\",\n    \"category\": \"security\",\n    \"file\": \"src/auth.rs\",\n    \"line\": 42,\n    \"title\": \"Missing signature check\",\n    \"description\": \"JWT not verified\",\n    \"fix_suggestion\": \"Verify HMAC signature\"\n  }],\n  \"test_cases\": []\n}\n```";
        let payload = parse_llm_scan_payload(raw, "src/auth.rs");
        assert_eq!(payload.findings.len(), 1);
        assert_eq!(payload.findings[0].severity, Severity::P0);
        assert_eq!(payload.findings[0].line, Some(42));
    }

    #[test]
    fn falls_back_gracefully_on_plain_text_reply() {
        let payload = parse_llm_scan_payload("Looks mostly safe, consider checking nulls.", "src/a.rs");
        assert_eq!(payload.findings.len(), 1);
        assert_eq!(payload.findings[0].severity, Severity::P3);
        assert!(payload.findings[0].description.contains("Looks mostly safe"));
    }

    #[test]
    fn salvages_complete_items_from_truncated_json_output() {
        let truncated_findings = r#"{
  "findings": [
    {
      "id": "SEC-01",
      "severity": "P1",
      "source": "ai",
      "category": "security",
      "file": "apps/web/editor.tsx",
      "line": 12,
      "title": "Missing auth check",
      "description": "Allows unauthenticated update {id}",
      "fix_suggestion": "Check session role.",
      "evidence": null
    },
    {
      "id": "SEC-02",
      "severity": "P2",
      "source": "ai",
      "category": "security",
      "file": "apps/web/editor.tsx",
      "line": 44,
      "title": "Truncated item",
      "description": "Cut off mid-field",
      "evidence": {
        "file": "apps/web/editor.tsx",
        "line_end":"#;

        let parsed = parse_llm_scan_payload(truncated_findings, "fallback.tsx");
        assert_eq!(parsed.findings.len(), 1);
        assert_eq!(parsed.findings[0].title, "Missing auth check");
        assert_eq!(parsed.findings[0].severity, Severity::P1);
        assert_ne!(parsed.findings[0].id, "AI-RAW-01");

        let truncated_tests = r#"{
  "test_cases": [
    {
      "title": "Rejects unauthorized edit",
      "target_file": "apps/web/editor.tsx",
      "scenario_type": "auth",
      "steps": ["Send PUT without token"],
      "expected_result": "Returns 401",
      "code_snippet": null,
      "evidence": null
    },
    {
      "title": "Cut off test",
      "target_file": "apps/web/editor.tsx""#;
        let parsed_t = parse_llm_scan_payload(truncated_tests, "fallback.tsx");
        assert_eq!(parsed_t.findings.len(), 0);
        assert_eq!(parsed_t.test_cases.len(), 1);
        assert_eq!(parsed_t.test_cases[0].title, "Rejects unauthorized edit");
    }
}
