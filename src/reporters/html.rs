use std::fmt::Write as _;

use crate::reporters::html_style::{REPORT_CSS, REPORT_FILTER_JS};
use crate::reporters::model::{Finding, ScanReport, Severity};
use crate::reporters::Reporter;

/// Zero-token, 100% offline single-file HTML5 reporter with strict XSS escaping.
pub struct HtmlReporter;

impl Reporter for HtmlReporter {
    fn extension(&self) -> &'static str {
        "html"
    }

    fn render(&self, report: &ScanReport) -> String {
        let mut sorted: Vec<&Finding> = report.findings.iter().collect();
        sorted.sort_by_key(|f| f.severity);

        let p0 = count_sev(&sorted, Severity::P0);
        let p1 = count_sev(&sorted, Severity::P1);
        let p2 = count_sev(&sorted, Severity::P2);
        let p3 = count_sev(&sorted, Severity::P3);
        let unverified = sorted
            .iter()
            .filter(|f| f.evidence.as_ref().is_some_and(|e| !e.verified))
            .count();
        let ts = &report.token_stats;

        let mut out = String::with_capacity(8192);
        let _ = write!(
            out,
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CRUX Report — {}</title>
<style>{REPORT_CSS}</style>
</head>
<body>
<div class="container">
<header>
  <h1>CRUX Scan Report — {}</h1>
  <div class="meta">
    <span>Job: <code>{}</code></span>
    <span>Project ID: <code>{}</code></span>
    <span>Actor: <code>{}</code></span>
    <span>Scope: <code>{}</code></span>
    <span>Model: <code>{}</code> (<code>{}</code>)</span>
    <span>Created: <code>{}</code></span>
    <span>Duration: <code>{} ms</code></span>
  </div>
</header>

<section class="kpi-grid">
  <div class="kpi p0"><span class="num">{}</span><span class="label">P0 Critical</span></div>
  <div class="kpi p1"><span class="num">{}</span><span class="label">P1 High</span></div>
  <div class="kpi p2"><span class="num">{}</span><span class="label">P2 Medium</span></div>
  <div class="kpi p3"><span class="num">{}</span><span class="label">P3 Low</span></div>
  <div class="kpi"><span class="num">{}</span><span class="label">Test Cases</span></div>
</section>

<section class="card">
  <strong>Token Ledger (0-Token Distill &amp; Receipt Verification)</strong>
  <div class="ledger">
    <div class="ledger-item"><span class="k">Raw Context Tokens</span><span class="v">{}</span></div>
    <div class="ledger-item"><span class="k">Prompt Tokens Sent</span><span class="v">{}</span></div>
    <div class="ledger-item"><span class="k">Completion Tokens</span><span class="v">{}</span></div>
    <div class="ledger-item"><span class="k">Distill / Skeleton Saved</span><span class="v">{}</span></div>
    <div class="ledger-item"><span class="k">Est. Cloud Tokens Saved</span><span class="v">{}</span></div>
  </div>
</section>

<h2>Findings (Sorted P0 &rarr; P3)</h2>
"#,
            escape_html(&report.project_name),
            escape_html(&report.project_name),
            escape_html(&report.job_id),
            escape_html(&report.project_id),
            escape_html(&report.actor),
            escape_html(&report.target_scope),
            escape_html(&report.model),
            escape_html(&ts.provider_mode),
            escape_html(&report.created_at),
            report.duration_ms,
            p0,
            p1,
            p2,
            p3,
            report.test_cases.len(),
            ts.raw_context_tokens,
            ts.prompt_tokens,
            ts.completion_tokens,
            ts.distill_saved_tokens,
            ts.estimated_cloud_tokens_saved,
        );

        let _ = write!(
            out,
            r#"<div class="toolbar">
  <button class="filter-btn active" data-filter="all">All ({})</button>
  <button class="filter-btn" data-filter="P0">P0 ({p0})</button>
  <button class="filter-btn" data-filter="P1">P1 ({p1})</button>
  <button class="filter-btn" data-filter="P2">P2 ({p2})</button>
  <button class="filter-btn" data-filter="P3">P3 ({p3})</button>
  <button class="filter-btn" data-filter="unverified">Unverified ({unverified})</button>
  <span class="visible-count" id="visible-count"></span>
</div>
"#,
            sorted.len()
        );

        if sorted.is_empty() {
            out.push_str(r#"<div class="card empty">No findings reported.</div>"#);
        } else {
            for f in sorted {
                let sev = format!("{:?}", f.severity);
                let loc = match f.line {
                    Some(line) => format!("{}:{}", f.file, line),
                    None => f.file.clone(),
                };
                let (verified_attr, badge_html) = match f.evidence.as_ref() {
                    Some(ev) if ev.verified => {
                        ("true", r#"<span class="badge badge-verified">VERIFIED</span>"#)
                    }
                    Some(_) => (
                        "false",
                        r#"<span class="badge badge-unverified">[UNVERIFIED]</span>"#,
                    ),
                    None => ("true", ""),
                };
                let rule_html = f
                    .evidence
                    .as_ref()
                    .and_then(|ev| ev.rule_id.as_deref())
                    .map(|r| format!(r#" &middot; <span class="rule">Rule: <code>{}</code></span>"#, escape_html(r)))
                    .unwrap_or_default();
                let snippet_html = f
                    .evidence
                    .as_ref()
                    .and_then(|ev| ev.snippet.as_deref())
                    .map(|s| format!("<pre><code>{}</code></pre>", escape_html(s)))
                    .unwrap_or_default();

                let _ = write!(
                    out,
                    r#"<article class="finding-card" data-severity="{sev}" data-verified="{verified_attr}">
  <div class="finding-head">
    <span class="badge sev-{sev}">{sev}</span>{badge_html}
    <span class="finding-title">{}</span>
  </div>
  <div class="finding-sub">
    <span class="loc"><code>{}</code></span> &middot; ID: <code>{}</code> &middot; Source: <code>{:?}</code> &middot; Category: <code>{:?}</code>{rule_html}
  </div>
  <p><strong>Details:</strong> {}</p>
  <p><strong>Fix Suggestion:</strong> {}</p>
  {snippet_html}
</article>
"#,
                    escape_html(&f.title),
                    escape_html(&loc),
                    escape_html(&f.id),
                    f.source,
                    f.category,
                    escape_html(&f.description),
                    escape_html(&f.fix_suggestion),
                );
            }
        }

        out.push_str("<h2>Suggested Test Cases</h2>\n");
        if report.test_cases.is_empty() {
            out.push_str(r#"<div class="card empty">No test cases generated.</div>"#);
        } else {
            for (idx, tc) in report.test_cases.iter().enumerate() {
                let badge_html = match tc.evidence.as_ref() {
                    Some(ev) if !ev.verified => {
                        r#"<span class="badge badge-unverified">[UNVERIFIED]</span>"#
                    }
                    _ => "",
                };
                let steps_html = tc
                    .steps
                    .iter()
                    .map(|s| format!("<li>{}</li>", escape_html(s)))
                    .collect::<String>();
                let code_html = tc
                    .code_snippet
                    .as_deref()
                    .map(|c| format!("<pre><code>{}</code></pre>", escape_html(c)))
                    .unwrap_or_default();

                let _ = write!(
                    out,
                    r#"<article class="test-card">
  <div class="finding-head">
    <span class="badge sev-P3">{:?}</span>{badge_html}
    <span class="finding-title">{}. {}</span>
  </div>
  <div class="finding-sub"><span class="loc"><code>{}</code></span></div>
  <ul>{steps_html}</ul>
  <p><strong>Expected:</strong> {}</p>
  {code_html}
</article>
"#,
                    tc.scenario_type,
                    idx + 1,
                    escape_html(&tc.title),
                    escape_html(&tc.target_file),
                    escape_html(&tc.expected_result),
                );
            }
        }

        let _ = write!(
            out,
            r#"<footer>Generated offline by CRUX &middot; 0 LLM tokens used for HTML rendering.</footer>
</div>
<script>{REPORT_FILTER_JS}</script>
</body>
</html>
"#
        );

        out
    }
}

/// Strictly escapes all untrusted text before interpolation into HTML or attributes.
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn count_sev(findings: &[&Finding], target: Severity) -> usize {
    findings.iter().filter(|f| f.severity == target).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporters::model::{
        Evidence, FindingCategory, FindingSource, ScenarioType, TestCase, TokenStats,
    };

    fn sample_report(project_name: &str) -> ScanReport {
        ScanReport {
            job_id: "h1a2b3".to_string(),
            project_id: "demo-12345678".to_string(),
            actor: "athen".to_string(),
            project_name: project_name.to_string(),
            target_scope: "src/lib.rs".to_string(),
            model: "local:7b".to_string(),
            created_at: "2026-12-21T20:00:00Z".to_string(),
            duration_ms: 350,
            token_stats: TokenStats {
                raw_context_tokens: 4200,
                prompt_tokens: 1200,
                completion_tokens: 240,
                distill_saved_tokens: 3000,
                provider_mode: "local".to_string(),
                estimated_cloud_tokens_saved: 4440,
            },
            findings: vec![
                Finding {
                    id: "F2".to_string(),
                    severity: Severity::P2,
                    source: FindingSource::Ai,
                    category: FindingCategory::Perf,
                    file: "src/a.rs".to_string(),
                    line: Some(12),
                    title: "Medium alloc".to_string(),
                    description: "Repeated allocation".to_string(),
                    fix_suggestion: "Reuse buffer".to_string(),
                    evidence: Some(Evidence {
                        file: "src/a.rs".to_string(),
                        line_start: Some(12),
                        line_end: Some(12),
                        snippet: Some("Vec::new()".to_string()),
                        rule_id: None,
                        verified: false,
                    }),
                },
                Finding {
                    id: "F0".to_string(),
                    severity: Severity::P0,
                    source: FindingSource::Static,
                    category: FindingCategory::Security,
                    file: "src/b.rs".to_string(),
                    line: Some(4),
                    title: "Critical injection".to_string(),
                    description: "Unsanitized SQL".to_string(),
                    fix_suggestion: "Parameterize query".to_string(),
                    evidence: Some(Evidence {
                        file: "src/b.rs".to_string(),
                        line_start: Some(4),
                        line_end: Some(4),
                        snippet: Some("query(&raw)".to_string()),
                        rule_id: Some("SQLI-001".to_string()),
                        verified: true,
                    }),
                },
            ],
            test_cases: vec![TestCase {
                title: "Reject bad input".to_string(),
                target_file: "src/b.rs".to_string(),
                scenario_type: ScenarioType::Negative,
                steps: vec!["Pass SQL metachar".to_string()],
                expected_result: "Returns 400".to_string(),
                code_snippet: Some("assert!(err.is_some());".to_string()),
                evidence: None,
            }],
        }
    }

    #[test]
    fn renders_offline_html_sorted_p0_to_p3_with_ledger_and_badges() {
        let html = HtmlReporter.render(&sample_report("demo-app"));

        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(!html.contains("http://") && !html.contains("https://"));
        assert!(html.contains("4200"));
        assert!(html.contains("3000"));
        assert!(html.contains("4440"));
        assert!(html.contains("[UNVERIFIED]"));
        assert!(html.contains("VERIFIED"));

        let p0_pos = html.find("Critical injection").unwrap();
        let p2_pos = html.find("Medium alloc").unwrap();
        assert!(p0_pos < p2_pos);
    }

    #[test]
    fn neutralizes_xss_payloads_in_all_untrusted_fields() {
        let xss = r#"<script>alert("xss")</script>'"><img src=x onerror=alert(1)>"#;
        let mut report = sample_report(xss);
        report.findings[0].title = xss.to_string();
        report.findings[0].description = xss.to_string();
        report.findings[0].evidence.as_mut().unwrap().snippet = Some(xss.to_string());
        report.test_cases[0].code_snippet = Some(xss.to_string());

        let html = HtmlReporter.render(&report);
        assert!(!html.contains(r#"<script>alert("xss")</script>"#));
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
    }
}
