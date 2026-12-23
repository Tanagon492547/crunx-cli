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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanTaskExpectation {
    Findings(FindingCategory),
    TestCases,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct LlmScanPayload {
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub test_cases: Vec<TestCase>,
}

#[derive(Debug, Deserialize)]
struct LenientScanPayload {
    #[serde(default)]
    findings: Vec<serde_json::Value>,
    #[serde(default)]
    test_cases: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum LenientEvidence {
    Plain(String),
    Object {
        file: Option<String>,
        line_start: Option<usize>,
        line_end: Option<usize>,
        snippet: Option<String>,
        explanation: Option<String>,
        rule_id: Option<String>,
        verified: Option<bool>,
    },
}

#[derive(Debug, Deserialize)]
struct LenientFinding {
    id: Option<String>,
    severity: Option<String>,
    source: Option<FindingSource>,
    category: Option<String>,
    file: Option<String>,
    line: Option<usize>,
    title: String,
    #[serde(alias = "explanation", alias = "details", alias = "summary")]
    description: Option<String>,
    #[serde(
        alias = "suggestion",
        alias = "recommendation",
        alias = "fix",
        alias = "remediation"
    )]
    fix_suggestion: Option<String>,
    evidence: Option<LenientEvidence>,
}

#[derive(Debug, Deserialize)]
struct LenientTestCase {
    title: String,
    #[serde(alias = "file")]
    target_file: Option<String>,
    scenario_type: Option<String>,
    #[serde(default)]
    steps: Vec<String>,
    expected_result: Option<String>,
    code_snippet: Option<String>,
    evidence: Option<LenientEvidence>,
}

/// Parses LLM JSON output (raw JSON or ```json fenced block) assuming a findings task.
/// Falls back cleanly to a single P3 informational finding only if a small local model returns prose.
pub fn parse_llm_scan_payload(raw: &str, default_file: &str) -> LlmScanPayload {
    parse_llm_scan_payload_for_task(
        raw,
        default_file,
        ScanTaskExpectation::Findings(FindingCategory::Security),
    )
}

/// Task-aware LLM JSON parser with lenient schema normalization and truncated-JSON salvage.
/// Never emits bogus `AI-RAW-01` Bug findings for `TestCases` chunks or unparseable raw JSON dumps.
pub fn parse_llm_scan_payload_for_task(
    raw: &str,
    default_file: &str,
    expectation: ScanTaskExpectation,
) -> LlmScanPayload {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return LlmScanPayload::default();
    }

    if let Ok(parsed) = serde_json::from_str::<LlmScanPayload>(trimmed) {
        return parsed;
    }

    if let Some(json_slice) = extract_json_object(trimmed) {
        if let Ok(parsed) = serde_json::from_str::<LlmScanPayload>(json_slice) {
            return parsed;
        }
        if let Some(lenient) = parse_lenient_payload(json_slice, default_file, expectation) {
            return lenient;
        }
    }

    if let Some(lenient) = parse_lenient_payload(trimmed, default_file, expectation) {
        return lenient;
    }

    if let Some(salvaged) = salvage_truncated_payload(trimmed, default_file, expectation) {
        return salvaged;
    }

    // Never turn a Test micro-task or unparseable JSON/fenced block into a bogus Bug finding.
    if expectation == ScanTaskExpectation::TestCases
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.starts_with("```")
    {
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

fn parse_lenient_payload(
    json_str: &str,
    default_file: &str,
    expectation: ScanTaskExpectation,
) -> Option<LlmScanPayload> {
    let raw_payload: LenientScanPayload = serde_json::from_str(json_str).ok()?;
    let default_category = match expectation {
        ScanTaskExpectation::Findings(cat) => cat,
        ScanTaskExpectation::TestCases => FindingCategory::Bug,
    };

    let mut findings = Vec::new();
    for (idx, val) in raw_payload.findings.into_iter().enumerate() {
        if let Some(f) = convert_finding_value(val, idx, default_file, default_category) {
            findings.push(f);
        }
    }
    let mut test_cases = Vec::new();
    for val in raw_payload.test_cases {
        if let Some(tc) = convert_test_case_value(val, default_file) {
            test_cases.push(tc);
        }
    }

    Some(LlmScanPayload {
        findings,
        test_cases,
    })
}

fn convert_finding_value(
    val: serde_json::Value,
    idx: usize,
    default_file: &str,
    default_category: FindingCategory,
) -> Option<Finding> {
    if let Ok(strict) = serde_json::from_value::<Finding>(val.clone()) {
        return Some(strict);
    }
    let lf: LenientFinding = serde_json::from_value(val).ok()?;
    let title = lf.title.trim().to_string();
    if title.is_empty() {
        return None;
    }

    let (ev_file, ev_line, ev_explanation, raw_evidence) = match lf.evidence {
        Some(LenientEvidence::Plain(snippet)) => (
            None,
            None,
            None,
            Some((None, None, None, Some(snippet), None, false)),
        ),
        Some(LenientEvidence::Object {
            file,
            line_start,
            line_end,
            snippet,
            explanation,
            rule_id,
            verified,
        }) => (
            file.clone(),
            line_start,
            explanation,
            Some((
                file,
                line_start,
                line_end,
                snippet,
                rule_id,
                verified.unwrap_or(false),
            )),
        ),
        None => (None, None, None, None),
    };

    let file = lf
        .file
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ev_file.filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| default_file.to_string());
    let line = lf.line.or(ev_line);
    let evidence = raw_evidence.map(|(ef, ls, le, snip, rule_id, verified)| Evidence {
        file: ef.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| file.clone()),
        line_start: ls.or(line),
        line_end: le.or(ls).or(line),
        snippet: snip.filter(|s| !s.trim().is_empty()),
        rule_id,
        verified,
    });

    let description = lf
        .description
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ev_explanation.filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| title.clone());

    Some(Finding {
        id: lf
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("AI-{:02}", idx + 1)),
        severity: parse_lenient_severity(lf.severity.as_deref()),
        source: lf.source.unwrap_or(FindingSource::Ai),
        category: parse_lenient_category(lf.category.as_deref(), default_category),
        file,
        line,
        title,
        description,
        fix_suggestion: lf.fix_suggestion.unwrap_or_default(),
        evidence,
    })
}

fn convert_test_case_value(val: serde_json::Value, default_file: &str) -> Option<TestCase> {
    if let Ok(strict) = serde_json::from_value::<TestCase>(val.clone()) {
        return Some(strict);
    }
    let ltc: LenientTestCase = serde_json::from_value(val).ok()?;
    let title = ltc.title.trim().to_string();
    if title.is_empty() {
        return None;
    }

    let (ev_file, raw_evidence) = match ltc.evidence {
        Some(LenientEvidence::Plain(snippet)) => (
            None,
            Some((None, None, None, Some(snippet), None, false)),
        ),
        Some(LenientEvidence::Object {
            file,
            line_start,
            line_end,
            snippet,
            rule_id,
            verified,
            ..
        }) => (
            file.clone(),
            Some((
                file,
                line_start,
                line_end,
                snippet,
                rule_id,
                verified.unwrap_or(false),
            )),
        ),
        None => (None, None),
    };

    let target_file = ltc
        .target_file
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ev_file.filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| default_file.to_string());
    let evidence = raw_evidence.map(|(ef, ls, le, snip, rule_id, verified)| Evidence {
        file: ef
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| target_file.clone()),
        line_start: ls,
        line_end: le.or(ls),
        snippet: snip.filter(|s| !s.trim().is_empty()),
        rule_id,
        verified,
    });

    Some(TestCase {
        title,
        target_file,
        scenario_type: parse_lenient_scenario(ltc.scenario_type.as_deref()),
        steps: ltc.steps,
        expected_result: ltc.expected_result.unwrap_or_default(),
        code_snippet: ltc.code_snippet,
        evidence,
    })
}

fn parse_lenient_severity(raw: Option<&str>) -> Severity {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("p0" | "critical" | "blocker") => Severity::P0,
        Some("p1" | "high" | "major" | "error") => Severity::P1,
        Some("p2" | "medium" | "moderate" | "warning" | "warn") => Severity::P2,
        Some("p3" | "low" | "info" | "informational" | "minor") => Severity::P3,
        _ => Severity::P2,
    }
}

fn parse_lenient_category(raw: Option<&str>, default_cat: FindingCategory) -> FindingCategory {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("security" | "sec" | "vuln" | "vulnerability") => FindingCategory::Security,
        Some("bug" | "defect" | "correctness" | "reliability") => FindingCategory::Bug,
        Some("perf" | "performance") => FindingCategory::Perf,
        Some("pdpa" | "privacy" | "pii") => FindingCategory::Pdpa,
        _ => default_cat,
    }
}

fn parse_lenient_scenario(raw: Option<&str>) -> ScenarioType {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("edge") => ScenarioType::Edge,
        Some("negative") => ScenarioType::Negative,
        Some("auth" | "security") => ScenarioType::Auth,
        Some("concurrency" | "race") => ScenarioType::Concurrency,
        _ => ScenarioType::Edge,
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
fn salvage_truncated_payload(
    raw: &str,
    default_file: &str,
    expectation: ScanTaskExpectation,
) -> Option<LlmScanPayload> {
    let default_category = match expectation {
        ScanTaskExpectation::Findings(cat) => cat,
        ScanTaskExpectation::TestCases => FindingCategory::Bug,
    };

    let findings: Vec<Finding> = extract_complete_array_objects(raw, "findings")
        .into_iter()
        .enumerate()
        .filter_map(|(idx, slice)| {
            serde_json::from_str::<serde_json::Value>(slice)
                .ok()
                .and_then(|val| convert_finding_value(val, idx, default_file, default_category))
        })
        .collect();
    let test_cases: Vec<TestCase> = extract_complete_array_objects(raw, "test_cases")
        .into_iter()
        .filter_map(|slice| {
            serde_json::from_str::<serde_json::Value>(slice)
                .ok()
                .and_then(|val| convert_test_case_value(val, default_file))
        })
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

    #[test]
    fn parses_lenient_cloud_payload_matching_e894ab9b_chunk0_and_chunk1() {
        let chunk0 = r#"{
  "findings": [
    {
      "file": "src/app/(dashboard)/dashboard/page.tsx",
      "line": 44,
      "severity": "high",
      "title": "Hardcoded seed API secret shipped in client bundle",
      "evidence": {
        "snippet": "headers: { \"x-seed-secret\": \"placeholder\" }",
        "explanation": "Destructive reset endpoint credential embedded in client component."
      },
      "suggestion": "Remove secret from client bundle and check admin session."
    },
    {
      "file": "src/app/login/page.tsx",
      "line": 27,
      "severity": "medium",
      "title": "Open redirect via from query parameter",
      "evidence": {
        "snippet": "window.location.href = targetUrl;",
        "explanation": "targetUrl comes from searchParams.get('from')."
      },
      "suggestion": "Validate same-origin relative path."
    }
  ]
}"#;
        let parsed0 = parse_llm_scan_payload_for_task(
            chunk0,
            "next.config.ts",
            ScanTaskExpectation::Findings(FindingCategory::Security),
        );
        assert_eq!(parsed0.findings.len(), 2);
        assert_eq!(parsed0.findings[0].id, "AI-01");
        assert_eq!(parsed0.findings[0].severity, Severity::P1);
        assert_eq!(parsed0.findings[0].source, FindingSource::Ai);
        assert_eq!(parsed0.findings[0].category, FindingCategory::Security);
        assert_eq!(parsed0.findings[0].file, "src/app/(dashboard)/dashboard/page.tsx");
        assert_eq!(parsed0.findings[0].line, Some(44));
        assert!(parsed0.findings[0].description.contains("client component"));
        assert!(parsed0.findings[0].fix_suggestion.contains("admin session"));
        assert_eq!(parsed0.findings[1].severity, Severity::P2);
        assert_eq!(parsed0.findings[1].file, "src/app/login/page.tsx");

        let chunk1 = r#"{
  "findings": [
    {
      "file": "src/app/api/seed/route.ts",
      "line": 75,
      "severity": "high",
      "title": "Hardcoded fallback seed secret",
      "evidence": "const configuredSecret = process.env.ADMIN_SEED_SECRET || \"placeholder\";",
      "description": "Falls back to literal secret if env var is unset.",
      "recommendation": "Fail closed when ADMIN_SEED_SECRET is missing."
    },
    {
      "file": "src/app/api/withdrawals/route.ts",
      "line": 79,
      "severity": "high",
      "title": "Weak withdrawalId collision risk",
      "evidence": "const withdrawalId = `WD-${year}-${Date.now().toString().slice(-4)}`;",
      "description": "Low entropy ID can overwrite records via t.set.",
      "recommendation": "Use crypto.randomUUID()."
    }
  ]
}"#;
        let parsed1 = parse_llm_scan_payload_for_task(
            chunk1,
            "src/app/api/members/[id]/route.ts",
            ScanTaskExpectation::Findings(FindingCategory::Security),
        );
        assert_eq!(parsed1.findings.len(), 2);
        assert_eq!(parsed1.findings[0].file, "src/app/api/seed/route.ts");
        assert_eq!(parsed1.findings[0].severity, Severity::P1);
        assert_eq!(parsed1.findings[0].fix_suggestion, "Fail closed when ADMIN_SEED_SECRET is missing.");
        assert_eq!(
            parsed1.findings[0].evidence.as_ref().unwrap().file,
            "src/app/api/seed/route.ts"
        );
        assert_eq!(
            parsed1.findings[0].evidence.as_ref().unwrap().line_start,
            Some(75)
        );
        assert_eq!(parsed1.findings[1].file, "src/app/api/withdrawals/route.ts");
    }

    #[test]
    fn salvages_lenient_truncated_findings_without_ai_raw_fallback() {
        let truncated = r#"{
  "findings": [
    {
      "file": "src/app/login/page.tsx",
      "line": 27,
      "severity": "medium",
      "title": "Open redirect via from param",
      "evidence": { "snippet": "window.location.href = targetUrl;", "explanation": "Unvalidated redirect." },
      "suggestion": "Allow relative paths only."
    },
    {
      "file": "src/app/api/seed/route.ts",
      "line": 75,
      "severity": "high",
      "title": "Cut off mid-object""#;
        let parsed = parse_llm_scan_payload_for_task(
            truncated,
            "next.config.ts",
            ScanTaskExpectation::Findings(FindingCategory::Security),
        );
        assert_eq!(parsed.findings.len(), 1);
        assert_eq!(parsed.findings[0].file, "src/app/login/page.tsx");
        assert_eq!(parsed.findings[0].severity, Severity::P2);
        assert_ne!(parsed.findings[0].id, "AI-RAW-01");
    }

    #[test]
    fn truncated_test_json_never_emits_bug_finding() {
        let truncated_test = r#"{
  "test_cases": [
    {
      "code_snippet": "src/app/(dashboard)/dashboard/page.tsx",
      "evidence": {
        "file": "src/app/(dashboard)/dashboard/page.tsx""#;
        let parsed = parse_llm_scan_payload_for_task(
            truncated_test,
            "next.config.ts",
            ScanTaskExpectation::TestCases,
        );
        assert!(parsed.findings.is_empty());
        assert!(parsed.test_cases.is_empty());
    }

    #[test]
    fn unparseable_truncated_security_json_does_not_misattribute_first_file() {
        let broken_json = r#"{"findings":[{"file":"src/app/login/page.tsx","title":"Open redirect""#;
        let parsed = parse_llm_scan_payload_for_task(
            broken_json,
            "next.config.ts",
            ScanTaskExpectation::Findings(FindingCategory::Security),
        );
        assert!(parsed.findings.is_empty());
        assert!(parsed.test_cases.is_empty());
    }
}
