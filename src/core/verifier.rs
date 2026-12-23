use std::fs;
use std::path::{Path, PathBuf};

use crate::reporters::model::{Evidence, Finding, FindingSource, Severity, TestCase};

const LINE_TOLERANCE: usize = 2;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationSummary {
    pub verified_count: usize,
    pub unverified_count: usize,
    pub dropped_hallucinated_count: usize,
}

/// 0-Token Receipt Verifier (§4.5):
/// Verifies every finding and test case against real files on disk within `project_root`.
/// AI findings referencing nonexistent or out-of-root files are dropped outright, and AI findings
/// missing a verbatim snippet are marked `[UNVERIFIED]` and capped at `P3`.
pub fn verify_receipts(
    project_root: &Path,
    findings: &mut Vec<Finding>,
    test_cases: &mut [TestCase],
) -> VerificationSummary {
    let canonical_root = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let mut summary = VerificationSummary::default();
    let mut kept = Vec::with_capacity(findings.len());

    for mut finding in findings.drain(..) {
        let mut ev = finding.evidence.take().unwrap_or_else(|| Evidence {
            file: finding.file.clone(),
            line_start: finding.line,
            line_end: finding.line,
            snippet: None,
            rule_id: None,
            verified: false,
        });
        if ev.file.trim().is_empty() {
            ev.file = finding.file.clone();
        }

        let is_static = finding.source == FindingSource::Static;
        // Drop hallucinated AI findings whose cited file does not exist inside the project root.
        if !is_static && !file_exists_in_root(&canonical_root, &ev.file) {
            summary.dropped_hallucinated_count += 1;
            continue;
        }

        ev.verified = verify_evidence(&canonical_root, &mut ev, is_static, !is_static);
        if ev.verified {
            if ev.line_start.is_some() {
                finding.line = ev.line_start;
            }
            summary.verified_count += 1;
        } else {
            // Strict [UNVERIFIED] Gate: never allow unverified AI hallucinations to stay P0/P1/P2.
            if !is_static && finding.severity < Severity::P3 {
                finding.severity = Severity::P3;
            }
            summary.unverified_count += 1;
        }
        finding.evidence = Some(ev);
        kept.push(finding);
    }
    *findings = kept;

    for tc in test_cases.iter_mut() {
        let mut ev = tc.evidence.take().unwrap_or_else(|| Evidence {
            file: tc.target_file.clone(),
            line_start: None,
            line_end: None,
            snippet: None,
            rule_id: None,
            verified: false,
        });
        if ev.file.trim().is_empty() {
            ev.file = tc.target_file.clone();
        }

        ev.verified = verify_evidence(&canonical_root, &mut ev, false, false);
        if ev.verified {
            summary.verified_count += 1;
        } else {
            summary.unverified_count += 1;
        }
        tc.evidence = Some(ev);
    }

    // Mask any raw secret values copied into AI descriptions/fixes/snippets/test cases AFTER verifying against disk.
    redact_report_secrets(findings, test_cases, &[]);

    summary
}

/// Shared Secret-Shield pass (Reuse >= 2: `verify_receipts`, direct report sanitization):
/// Scrubs recognized tokens and literal secret assignments from finding prose and evidence snippets
/// so verified hardcoded-secret findings pinpoint the line without printing raw secret values.
pub fn redact_finding_secrets(findings: &mut [Finding], custom_patterns: &[String]) {
    redact_report_secrets(findings, &mut [], custom_patterns);
}

fn is_env_var_identifier(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && trimmed.contains('_')
}

fn harvest_and_replace_regex(
    text: &str,
    re: &regex::Regex,
    harvested: &mut std::collections::HashSet<String>,
) -> String {
    re.replace_all(text, |caps: &regex::Captures<'_>| {
        let prefix = &caps[1];
        let val = &caps[2];
        let suffix = &caps[3];
        if val.len() >= 6 && !val.contains("[REDACTED:") && !is_env_var_identifier(val) {
            harvested.insert(val.to_string());
        }
        format!("{prefix}[REDACTED:SECRET]{suffix}")
    })
    .into_owned()
}

/// Harvest-and-sweep Secret Shield across ALL finding fields AND suggested test cases.
/// Any literal secret captured in an assignment/fallback/prose pattern is subsequently replaced
/// wherever it appears verbatim in titles, descriptions, fix suggestions, or test cases.
pub fn redact_report_secrets(
    findings: &mut [Finding],
    test_cases: &mut [TestCase],
    custom_patterns: &[String],
) {
    let redactor = crate::core::redactor::Redactor::new(custom_patterns)
        .or_else(|_| crate::core::redactor::Redactor::new(&[]))
        .ok();
    let assign_re = regex::Regex::new(
        r#"(?i)((?:secret|token|password|passwd|api[_-]?key|private[_-]?key)[^\n"'`\\]{0,36}(?:\\?"\s*)?(?:[:=]|(?:\|\||\?\?))\s*(?:\\"|['"`]))((?:\\[^"]|[^'"`\n\\]){4,})((?:\\"|['"`]))"#,
    )
    .ok();
    let prose_re = regex::Regex::new(
        r#"(?i)((?:literal|fallback|hardcoded)\s+(?:string\s+|value\s+|secret\s+)?(?:\\"|['"`]))((?:\\[^"]|[^'"`\n\\]){6,})((?:\\"|['"`]))"#,
    )
    .ok();

    let mut harvested: std::collections::HashSet<String> = std::collections::HashSet::new();

    for f in findings.iter_mut() {
        if let Some(ref r) = redactor {
            f.description = r.redact(&f.description).text;
            f.fix_suggestion = r.redact(&f.fix_suggestion).text;
            if let Some(ref mut ev) = f.evidence {
                if let Some(ref snip) = ev.snippet {
                    ev.snippet = Some(r.redact(snip).text);
                }
            }
        }
        let lower_meta = format!("{} {} {}", f.title, f.description, f.fix_suggestion)
            .to_ascii_lowercase();
        let is_secret_related = [
            "secret",
            "password",
            "credential",
            "api key",
            "private key",
            "hardcoded",
            "token",
        ]
        .iter()
        .any(|k| lower_meta.contains(k));
        if is_secret_related {
            if let Some(ref re) = assign_re {
                f.description = harvest_and_replace_regex(&f.description, re, &mut harvested);
                f.fix_suggestion = harvest_and_replace_regex(&f.fix_suggestion, re, &mut harvested);
                if let Some(ref mut ev) = f.evidence {
                    if let Some(ref snip) = ev.snippet {
                        ev.snippet = Some(harvest_and_replace_regex(snip, re, &mut harvested));
                    }
                }
            }
            if let Some(ref re) = prose_re {
                f.description = harvest_and_replace_regex(&f.description, re, &mut harvested);
                f.fix_suggestion = harvest_and_replace_regex(&f.fix_suggestion, re, &mut harvested);
                if let Some(ref mut ev) = f.evidence {
                    if let Some(ref snip) = ev.snippet {
                        ev.snippet = Some(harvest_and_replace_regex(snip, re, &mut harvested));
                    }
                }
            }
        }
    }

    for tc in test_cases.iter_mut() {
        if let Some(ref r) = redactor {
            tc.title = r.redact(&tc.title).text;
            for step in &mut tc.steps {
                *step = r.redact(step).text;
            }
            tc.expected_result = r.redact(&tc.expected_result).text;
            if let Some(ref snip) = tc.code_snippet {
                tc.code_snippet = Some(r.redact(snip).text);
            }
            if let Some(ref mut ev) = tc.evidence {
                if let Some(ref snip) = ev.snippet {
                    ev.snippet = Some(r.redact(snip).text);
                }
            }
        }
        if let Some(ref re) = assign_re {
            for step in &mut tc.steps {
                *step = harvest_and_replace_regex(step, re, &mut harvested);
            }
            tc.expected_result = harvest_and_replace_regex(&tc.expected_result, re, &mut harvested);
            if let Some(ref snip) = tc.code_snippet {
                tc.code_snippet = Some(harvest_and_replace_regex(snip, re, &mut harvested));
            }
            if let Some(ref mut ev) = tc.evidence {
                if let Some(ref snip) = ev.snippet {
                    ev.snippet = Some(harvest_and_replace_regex(snip, re, &mut harvested));
                }
            }
        }
    }

    if !harvested.is_empty() {
        let mut literals: Vec<String> = harvested.into_iter().collect();
        literals.sort_by(|a, b| b.len().cmp(&a.len()));
        for lit in &literals {
            for f in findings.iter_mut() {
                if f.title.contains(lit.as_str()) {
                    f.title = f.title.replace(lit.as_str(), "[REDACTED:SECRET]");
                }
                if f.description.contains(lit.as_str()) {
                    f.description = f.description.replace(lit.as_str(), "[REDACTED:SECRET]");
                }
                if f.fix_suggestion.contains(lit.as_str()) {
                    f.fix_suggestion = f.fix_suggestion.replace(lit.as_str(), "[REDACTED:SECRET]");
                }
                if let Some(ref mut ev) = f.evidence {
                    if let Some(ref snip) = ev.snippet {
                        if snip.contains(lit.as_str()) {
                            ev.snippet = Some(snip.replace(lit.as_str(), "[REDACTED:SECRET]"));
                        }
                    }
                }
            }
            for tc in test_cases.iter_mut() {
                if tc.title.contains(lit.as_str()) {
                    tc.title = tc.title.replace(lit.as_str(), "[REDACTED:SECRET]");
                }
                for step in &mut tc.steps {
                    if step.contains(lit.as_str()) {
                        *step = step.replace(lit.as_str(), "[REDACTED:SECRET]");
                    }
                }
                if tc.expected_result.contains(lit.as_str()) {
                    tc.expected_result = tc
                        .expected_result
                        .replace(lit.as_str(), "[REDACTED:SECRET]");
                }
                if let Some(ref snip) = tc.code_snippet {
                    if snip.contains(lit.as_str()) {
                        tc.code_snippet = Some(snip.replace(lit.as_str(), "[REDACTED:SECRET]"));
                    }
                }
                if let Some(ref mut ev) = tc.evidence {
                    if let Some(ref snip) = ev.snippet {
                        if snip.contains(lit.as_str()) {
                            ev.snippet = Some(snip.replace(lit.as_str(), "[REDACTED:SECRET]"));
                        }
                    }
                }
            }
        }
    }
}

fn file_exists_in_root(canonical_root: &Path, raw_file: &str) -> bool {
    let trimmed = raw_file.trim();
    if trimmed.is_empty() {
        return false;
    }
    let p = PathBuf::from(trimmed);
    let candidate = if p.is_absolute() {
        p
    } else {
        canonical_root.join(p)
    };
    let Ok(canon_file) = fs::canonicalize(&candidate) else {
        return false;
    };
    canon_file.starts_with(canonical_root) && canon_file.is_file()
}

fn verify_evidence(
    canonical_root: &Path,
    ev: &mut Evidence,
    is_static: bool,
    require_snippet: bool,
) -> bool {
    let raw_file = ev.file.trim();
    if raw_file.is_empty() {
        return false;
    }

    let candidate = {
        let p = PathBuf::from(raw_file);
        if p.is_absolute() {
            p
        } else {
            canonical_root.join(p)
        }
    };

    let Ok(canon_file) = fs::canonicalize(&candidate) else {
        return false;
    };
    // UE-02: Never verify files outside the locked project root.
    if !canon_file.starts_with(canonical_root) || !canon_file.is_file() {
        return false;
    }

    let Ok(content) = fs::read_to_string(&canon_file) else {
        return false;
    };
    let lines: Vec<&str> = content.lines().collect();
    let total_lines = lines.len();

    if let Some(ls) = ev.line_start {
        if ls == 0 || ls > total_lines {
            return false;
        }
    }
    if let Some(le) = ev.line_end {
        if le == 0 || le > total_lines {
            return false;
        }
    }

    // Static scanner findings already come from deterministic tools/lockfiles.
    if is_static {
        return true;
    }

    let Some(ref snip) = ev.snippet else {
        // AI security/bug findings MUST include a verbatim snippet to be considered verified.
        return !require_snippet;
    };
    let needle = normalize_ws(snip);
    if needle.is_empty() {
        return !require_snippet;
    }

    let (start_idx, end_idx) = match ev.line_start {
        Some(ls) => {
            let le = ev.line_end.unwrap_or(ls).max(ls);
            let s = ls.saturating_sub(1 + LINE_TOLERANCE);
            let e = (le + LINE_TOLERANCE).min(total_lines);
            (s, e)
        }
        None => (0, total_lines),
    };

    let window = lines[start_idx..end_idx].join("\n");
    if normalize_ws(&window).contains(&needle) {
        return true;
    }

    // Auto-line relocation for small local models that quote real code with an off-by-N line number.
    // Pass 1: exact single-line match (avoids matching the preceding line via pair window).
    if needle.len() >= 12 {
        for (i, line) in lines.iter().enumerate() {
            if normalize_ws(line).contains(&needle) {
                let relocated = i + 1;
                ev.line_start = Some(relocated);
                ev.line_end = Some(relocated);
                return true;
            }
        }
        // Pass 2: 2-line adjacent match for wrapped snippets.
        for i in 0..lines.len().saturating_sub(1) {
            let pair = format!("{}\n{}", lines[i], lines[i + 1]);
            if normalize_ws(&pair).contains(&needle) {
                ev.line_start = Some(i + 1);
                ev.line_end = Some(i + 2);
                return true;
            }
        }
    }

    false
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporters::model::{FindingCategory, ScenarioType, Severity};
    use tempfile::tempdir;

    fn make_finding(file: &str, line: Option<usize>, snippet: Option<&str>) -> Finding {
        Finding {
            id: "AI-1".to_string(),
            severity: Severity::P1,
            source: FindingSource::Ai,
            category: FindingCategory::Security,
            file: file.to_string(),
            line,
            title: "Test finding".to_string(),
            description: "desc".to_string(),
            fix_suggestion: "fix".to_string(),
            evidence: Some(Evidence {
                file: file.to_string(),
                line_start: line,
                line_end: line,
                snippet: snippet.map(str::to_string),
                rule_id: None,
                verified: false,
            }),
        }
    }

    #[test]
    fn verifies_real_receipt_and_flags_hallucinations() {
        let outer = tempdir().unwrap();
        let outside = outer.path().join("outside.rs");
        fs::write(&outside, "fn outside_secret() {}\n").unwrap();

        let repo = outer.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(
            repo.join("src/auth.rs"),
            "pub fn check(token: &str) -> bool {\n    !token.is_empty()\n}\n",
        )
        .unwrap();

        let mut findings = vec![
            make_finding("src/auth.rs", Some(2), Some("!token.is_empty()")),
            make_finding("src/auth.rs", Some(99), Some("!token.is_empty()")),
            make_finding("src/auth.rs", Some(2), Some("eval(user_input)")),
            make_finding("src/auth.rs", Some(2), None),
            make_finding("logo.svg", Some(1000), Some("M16.5107")),
            make_finding("../outside.rs", Some(1), Some("outside_secret")),
        ];
        let mut tests = vec![TestCase {
            title: "Rejects empty token".to_string(),
            target_file: "src/auth.rs".to_string(),
            scenario_type: ScenarioType::Negative,
            steps: vec!["Call check(\"\")".to_string()],
            expected_result: "Returns false".to_string(),
            code_snippet: None,
            evidence: None,
        }];

        let summary = verify_receipts(&repo, &mut findings, &mut tests);
        assert_eq!(summary.dropped_hallucinated_count, 2, "nonexistent & out-of-root AI files must be dropped");
        assert_eq!(findings.len(), 4);
        assert!(findings[0].evidence.as_ref().unwrap().verified);
        assert_eq!(findings[0].severity, Severity::P1);
        assert!(!findings[1].evidence.as_ref().unwrap().verified);
        assert_eq!(findings[1].severity, Severity::P3, "unverified AI finding must be capped at P3");
        assert!(!findings[2].evidence.as_ref().unwrap().verified);
        assert_eq!(findings[2].severity, Severity::P3, "unverified AI finding must be capped at P3");
        assert!(!findings[3].evidence.as_ref().unwrap().verified);
        assert_eq!(findings[3].severity, Severity::P3, "AI finding without snippet must be [UNVERIFIED]/P3");
        assert!(tests[0].evidence.as_ref().unwrap().verified);
        assert_eq!(summary.verified_count, 2);
        assert_eq!(summary.unverified_count, 3);
    }

    #[test]
    fn relocates_in_bounds_wrong_line_number_to_real_snippet_line() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/widget.ts"),
            "// line 1\n// line 2\n// line 3\n// line 4\n// line 5\nconst sel = \"#emblaId-\" + id.toString();\n// line 7\n",
        )
        .unwrap();

        let mut findings = vec![make_finding(
            "src/widget.ts",
            Some(1),
            Some("const sel = \"#emblaId-\" + id.toString();"),
        )];
        let mut tests = Vec::new();
        let summary = verify_receipts(dir.path(), &mut findings, &mut tests);

        assert_eq!(summary.verified_count, 1);
        assert_eq!(summary.unverified_count, 0);
        assert_eq!(findings[0].line, Some(6));
        assert!(findings[0].evidence.as_ref().unwrap().verified);
        assert_eq!(findings[0].evidence.as_ref().unwrap().line_start, Some(6));
    }

    #[test]
    fn redacts_hardcoded_secret_values_in_verified_ai_evidence_after_verification() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src/app/dashboard")).unwrap();
        let dummy_val = format!("dev-seed-{}", "fallback-value-9876");
        let line_code = format!(
            "\"x-seed-secret\": process.env.NEXT_PUBLIC_SEED_SECRET || \"{dummy_val}\""
        );
        fs::write(
            dir.path().join("src/app/dashboard/page.tsx"),
            format!("export function callSeed() {{\n  return {{\n    {line_code}\n  }};\n}}\n"),
        )
        .unwrap();

        let mut finding = make_finding(
            "src/app/dashboard/page.tsx",
            Some(3),
            Some(&line_code),
        );
        finding.title = "Hardcoded fallback seed secret".to_string();
        finding.description = format!("Fallback secret literal '{dummy_val}' sent from client");
        let mut findings = vec![finding];
        let mut tests = Vec::new();

        let summary = verify_receipts(dir.path(), &mut findings, &mut tests);
        assert_eq!(summary.verified_count, 1);
        assert_eq!(findings[0].line, Some(3));
        assert!(findings[0].evidence.as_ref().unwrap().verified);
        let redacted_snip = findings[0]
            .evidence
            .as_ref()
            .unwrap()
            .snippet
            .as_deref()
            .unwrap();
        assert!(!redacted_snip.contains(&dummy_val));
        assert!(redacted_snip.contains("[REDACTED:SECRET]"));
    }

    #[test]
    fn redacts_json_escaped_secret_literals() {
        let dummy_val = format!("demo-seed-{}", "escaped-value-4321");
        let mut finding = make_finding("src/app/api/seed/route.ts", Some(75), None);
        finding.title = "Hardcoded fallback seed secret".to_string();
        finding.description = format!(
            "{{\"headers\":{{\"x-seed-secret\":\\\"{dummy_val}\\\"}},\"fallback\":\"process.env.ADMIN_SEED_SECRET || \\\"{dummy_val}\\\"\"}}"
        );
        let mut findings = vec![finding];
        redact_finding_secrets(&mut findings, &[]);
        assert!(
            !findings[0].description.contains(&dummy_val),
            "escaped secret leaked: {}",
            findings[0].description
        );
        assert!(findings[0].description.contains("[REDACTED:SECRET]"));
    }

    #[test]
    fn redacts_harvested_secret_across_details_fix_suggestion_and_test_cases() {
        let dummy_val = format!("demo-harvest-{}", "secret-token-7788");
        let mut finding = make_finding(
            "src/app/api/seed/route.ts",
            Some(75),
            Some(&format!(
                "const s = process.env.ADMIN_SEED_SECRET || \"{dummy_val}\";"
            )),
        );
        finding.title = "Hardcoded fallback seed secret".to_string();
        finding.description = format!(
            "If ADMIN_SEED_SECRET is unset, endpoint accepts '{dummy_val}' directly."
        );
        finding.fix_suggestion =
            format!("Remove '{dummy_val}' and require ADMIN_SEED_SECRET in env.");
        let mut findings = vec![finding];
        let mut test_cases = vec![TestCase {
            title: "Rejects default seed header".to_string(),
            target_file: "src/app/api/seed/route.ts".to_string(),
            scenario_type: ScenarioType::Auth,
            steps: vec![format!("POST /api/seed with header value {dummy_val}")],
            expected_result: "Returns 401 Unauthorized".to_string(),
            code_snippet: Some(format!("curl -H 'x-seed-secret: {dummy_val}' /api/seed")),
            evidence: None,
        }];

        redact_report_secrets(&mut findings, &mut test_cases, &[]);
        assert!(!findings[0].description.contains(&dummy_val));
        assert!(!findings[0].fix_suggestion.contains(&dummy_val));
        assert!(findings[0].description.contains("ADMIN_SEED_SECRET"));
        assert!(findings[0].fix_suggestion.contains("ADMIN_SEED_SECRET"));
        assert!(!test_cases[0].steps[0].contains(&dummy_val));
        assert!(!test_cases[0].code_snippet.as_deref().unwrap().contains(&dummy_val));
        assert!(test_cases[0].steps[0].contains("[REDACTED:SECRET]"));
    }
}
