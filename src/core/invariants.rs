use std::collections::HashSet;

use crate::core::estimate_tokens;

pub const DEFAULT_INVARIANT_BUDGET_TOKENS: usize = 250;

const INVARIANT_SECTION_HINTS: &[&str] = &[
    "non-negotiable",
    "กฎเหล็ก",
    "security",
    "guardrail",
    "hygiene",
    "ข้อห้าม",
];

const INVARIANT_LINE_KEYWORDS: &[&str] = &[
    "must ",
    "never ",
    "forbidden",
    "ห้าม",
    "บังคับ",
    "0700",
    "0600",
    "api_key_env",
    "zero-leak",
    "silent `stdout`",
    "ue-0",
];

/// 0-Token Invariant Memory extractor:
/// Pulls critical security & architectural rules from the distilled project brief
/// so every micro-task chunk keeps project guardrails in working memory.
pub fn extract_invariants(brief: &str, max_tokens: usize) -> Vec<String> {
    let budget = max_tokens.max(1);
    let mut rules = Vec::new();
    let mut seen = HashSet::new();
    let mut in_invariant_section = false;
    let mut used_tokens = 0usize;

    for raw_line in brief.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if trimmed.starts_with("## ") || trimmed.starts_with("### ") {
            let lower = trimmed.to_ascii_lowercase();
            in_invariant_section = INVARIANT_SECTION_HINTS.iter().any(|h| lower.contains(h));
            continue;
        }

        let is_bullet_or_numbered = trimmed.starts_with("- ")
            || trimmed.starts_with("* ")
            || trimmed
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit() && trimmed.contains(". "));

        let lower = trimmed.to_ascii_lowercase();
        let matches_keyword = INVARIANT_LINE_KEYWORDS.iter().any(|kw| lower.contains(kw));

        if !(matches_keyword || (in_invariant_section && is_bullet_or_numbered)) {
            continue;
        }

        let cleaned = clean_rule_line(trimmed);
        if cleaned.is_empty() || !seen.insert(cleaned.to_ascii_lowercase()) {
            continue;
        }

        let cost = estimate_tokens(&cleaned) + 2;
        if used_tokens + cost > budget {
            break;
        }
        used_tokens += cost;
        rules.push(cleaned);
    }

    rules
}

pub fn format_invariants_block(invariants: &[String]) -> String {
    if invariants.is_empty() {
        return String::new();
    }
    let mut out = String::from("## Project Invariants (Must Enforce)\n");
    for rule in invariants {
        out.push_str("- ");
        out.push_str(rule);
        out.push('\n');
    }
    out
}

fn clean_rule_line(line: &str) -> String {
    let stripped = line
        .trim_start_matches(['-', '*', ' '])
        .trim();
    let capped: String = stripped.chars().take(180).collect();
    capped.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_bilingual_invariants_within_token_budget() {
        let sample = "\
## 1. Overview
- Just general background text.

## 2. กฎเหล็กของโปรเจกต์ (Non-Negotiable Rules)
1. ห้ามเก็บ API Key ดิบใน `.toml` เด็ดขาด — ใช้ `api_key_env` เท่านั้น
2. โหมด `crux mcp` ห้ามพิมพ์ Banner ออก `stdout`
3. โฟลเดอร์รายงานสิทธิ์ `0700` และไฟล์รายงาน `0600`

## 3. Notes
- Services MUST validate inputs at trust boundaries.
";
        let rules = extract_invariants(sample, 120);
        assert!(rules.len() >= 3);
        assert!(rules.iter().any(|r| r.contains("api_key_env")));
        assert!(rules.iter().any(|r| r.contains("0700")));
        assert!(rules.iter().any(|r| r.contains("MUST validate inputs")));

        let block = format_invariants_block(&rules);
        assert!(estimate_tokens(&block) <= 135);
    }
}
