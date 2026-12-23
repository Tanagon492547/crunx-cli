use crate::reporters::model::{Finding, ScanReport, Severity};
use crate::reporters::Reporter;

pub struct MarkdownReporter;

impl Reporter for MarkdownReporter {
    fn extension(&self) -> &'static str {
        "md"
    }

    fn render(&self, report: &ScanReport) -> String {
        let mut sorted: Vec<&Finding> = report.findings.iter().collect();
        sorted.sort_by_key(|f| f.severity);

        let p0 = count_sev(&sorted, Severity::P0);
        let p1 = count_sev(&sorted, Severity::P1);
        let p2 = count_sev(&sorted, Severity::P2);
        let p3 = count_sev(&sorted, Severity::P3);
        let ts = &report.token_stats;

        let mut out = String::new();
        out.push_str(&format!("# CRUX Scan Report — `{}`\n\n", report.project_name));
        out.push_str(&format!(
            "- **Job ID:** `{}`\n- **Project ID:** `{}`\n- **Actor:** `{}`\n- **Target Scope:** `{}`\n- **Model:** `{}` (`{}`)\n- **Created At:** `{}`\n- **Duration:** `{} ms`\n- **Token Ledger:** raw `{}` → prompt `{}` / completion `{}` (distill saved `{}` | est. Cloud saved `{}`)\n\n",
            report.job_id,
            report.project_id,
            report.actor,
            report.target_scope,
            report.model,
            ts.provider_mode,
            report.created_at,
            report.duration_ms,
            ts.raw_context_tokens,
            ts.prompt_tokens,
            ts.completion_tokens,
            ts.distill_saved_tokens,
            ts.estimated_cloud_tokens_saved,
        ));

        out.push_str("## Summary\n\n");
        out.push_str(&format!(
            "| P0 Critical | P1 High | P2 Medium | P3 Low | Test Cases |\n| :---: | :---: | :---: | :---: | :---: |\n| {} | {} | {} | {} | {} |\n\n_Confidence Guide: Baseline pre-check only — verify `Static` & verified `P0–P2` findings against real code before fixing; treat `[UNVERIFIED]` or local-model `P3` items as low-confidence hints._\n\n",
            p0, p1, p2, p3, report.test_cases.len()
        ));

        out.push_str("## Findings (Sorted P0 -> P3)\n\n");
        if sorted.is_empty() {
            out.push_str("_No findings reported._\n\n");
        } else {
            for f in sorted {
                let loc = match f.line {
                    Some(line) => format!("{}:{}", f.file, line),
                    None => f.file.clone(),
                };
                let unverified_badge = match f.evidence.as_ref() {
                    Some(ev) if !ev.verified => " `[UNVERIFIED]`",
                    _ => "",
                };
                let rule_part = f
                    .evidence
                    .as_ref()
                    .and_then(|ev| ev.rule_id.as_deref())
                    .map(|r| format!(" | **Rule:** `{r}`"))
                    .unwrap_or_default();
                let evidence_line = f
                    .evidence
                    .as_ref()
                    .and_then(|ev| ev.snippet.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        let compact: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
                        let truncated: String = compact.chars().take(160).collect();
                        let safe = truncated.replace('`', "'");
                        format!("- **Evidence:** `{safe}`\n")
                    })
                    .unwrap_or_default();
                out.push_str(&format!(
                    "### [{:?}]{} {} — `{}`\n- **ID:** `{}` | **Source:** `{:?}` | **Category:** `{:?}`{}\n{}- **Details:** {}\n- **Fix Suggestion:** {}\n\n",
                    f.severity,
                    unverified_badge,
                    f.title,
                    loc,
                    f.id,
                    f.source,
                    f.category,
                    rule_part,
                    evidence_line,
                    f.description,
                    f.fix_suggestion
                ));
            }
        }

        out.push_str("## Suggested Test Cases\n\n");
        if report.test_cases.is_empty() {
            out.push_str("_No test cases generated._\n");
        } else {
            for (idx, tc) in report.test_cases.iter().enumerate() {
                let unverified_badge = match tc.evidence.as_ref() {
                    Some(ev) if !ev.verified => " `[UNVERIFIED]`",
                    _ => "",
                };
                out.push_str(&format!(
                    "### {}.{} {} (`{}` · `{:?}`)\n",
                    idx + 1,
                    unverified_badge,
                    tc.title,
                    tc.target_file,
                    tc.scenario_type
                ));
                for step in &tc.steps {
                    out.push_str(&format!("- {}\n", step));
                }
                out.push_str(&format!("- **Expected:** {}\n", tc.expected_result));
                if let Some(ref snippet) = tc.code_snippet {
                    out.push_str(&format!("\n```\n{}\n```\n", snippet));
                }
                out.push('\n');
            }
        }

        out.push_str(
            "\n---\n> **Scope & Disclaimer:** CRUX is a local **baseline pre-check** built to reduce Cloud AI token spend and act as an offline/urgent fallback — it does **not** replace expert/senior review.\n> **Project Flow/Spec Docs:** For flow-accurate security checks and test cases, list your spec/flow docs under `state_files` in `.crux.toml` (otherwise CRUX only tests what is visible in code).\n> **Feedback Loop:** Always report false positives, valid issues, or accepted risks via `crux feedback <ID> --verdict fp|valid|wontfix --reason \"...\"` (or MCP `submit_feedback`), and export anonymized diagnostics with `crux feedback --export`.\n",
        );
        out
    }
}

fn count_sev(findings: &[&Finding], target: Severity) -> usize {
    findings.iter().filter(|f| f.severity == target).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporters::model::{Evidence, FindingCategory, FindingSource, TokenStats};

    #[test]
    fn renders_findings_sorted_p0_to_p3_and_marks_unverified() {
        let report = ScanReport {
            job_id: "a1b2c3".to_string(),
            project_id: "demo-12345678".to_string(),
            actor: "athen".to_string(),
            project_name: "demo".to_string(),
            target_scope: "src/lib.rs".to_string(),
            model: "local:7b".to_string(),
            created_at: "2026-12-19T01:55:00Z".to_string(),
            duration_ms: 420,
            token_stats: TokenStats {
                raw_context_tokens: 2000,
                prompt_tokens: 800,
                completion_tokens: 150,
                distill_saved_tokens: 1200,
                provider_mode: "local".to_string(),
                estimated_cloud_tokens_saved: 2150,
            },
            findings: vec![
                Finding {
                    id: "F2".to_string(),
                    severity: Severity::P2,
                    source: FindingSource::Ai,
                    category: FindingCategory::Perf,
                    file: "src/a.rs".to_string(),
                    line: Some(10),
                    title: "Medium issue".to_string(),
                    description: "Extra alloc".to_string(),
                    fix_suggestion: "Reuse buffer".to_string(),
                    evidence: Some(Evidence {
                        file: "src/a.rs".to_string(),
                        line_start: Some(10),
                        line_end: Some(10),
                        snippet: None,
                        rule_id: None,
                        verified: false,
                    }),
                },
                Finding {
                    id: "F0".to_string(),
                    severity: Severity::P0,
                    source: FindingSource::Ai,
                    category: FindingCategory::Security,
                    file: "src/b.rs".to_string(),
                    line: Some(5),
                    title: "Critical issue".to_string(),
                    description: "SQL injection".to_string(),
                    fix_suggestion: "Use parameterized query".to_string(),
                    evidence: Some(Evidence {
                        file: "src/b.rs".to_string(),
                        line_start: Some(5),
                        line_end: Some(5),
                        snippet: Some("raw_sql".to_string()),
                        rule_id: None,
                        verified: true,
                    }),
                },
            ],
            test_cases: Vec::new(),
        };

        let md = MarkdownReporter.render(&report);
        let p0_pos = md.find("[P0] Critical issue").unwrap();
        let p2_pos = md.find("[P2] `[UNVERIFIED]` Medium issue").unwrap();
        assert!(p0_pos < p2_pos);
        assert!(md.contains("distill saved `1200`"));
        assert!(!md.contains("[P0] `[UNVERIFIED]`"));
    }
}
