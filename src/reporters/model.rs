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

/// JSON Intermediate Report (§4.7) saved alongside `.md` for checkpoints and Phase 4 HTML export.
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
}
