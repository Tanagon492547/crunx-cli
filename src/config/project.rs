use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectSection {
    pub name: Option<String>,
    pub state_files: Vec<String>,
    pub state_budget_tokens: usize,
    pub reports_dir: Option<PathBuf>,
}

impl Default for ProjectSection {
    fn default() -> Self {
        Self {
            name: None,
            state_files: vec![
                "docs-state-work/PROJECT-STATE.md".to_string(),
                "CLAUDE.md".to_string(),
            ],
            state_budget_tokens: 1200,
            reports_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IdentitySection {
    pub lane_file: String,
    pub rule_regex: String,
}

impl Default for IdentitySection {
    fn default() -> Self {
        Self {
            lane_file: ".lane".to_string(),
            rule_regex: r"lane\s+([a-zA-Z0-9_-]+)".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GraphSection {
    pub max_hops: usize,
    pub ignore: Vec<String>,
}

impl Default for GraphSection {
    fn default() -> Self {
        Self {
            max_hops: 2,
            ignore: vec![
                "node_modules/**".to_string(),
                "dist/**".to_string(),
                "target/**".to_string(),
                "**/vendor/**".to_string(),
                "**/factories/**".to_string(),
                "**/*.min.js".to_string(),
                "**/*.min.css".to_string(),
                "**/*.gen.ts".to_string(),
                "**/*.gen.js".to_string(),
                "**/*.generated.ts".to_string(),
                "**/*.generated.js".to_string(),
                "**/*.d.ts".to_string(),
                "**/*.spec.ts".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannersSection {
    pub enabled: Vec<String>,
    pub redact_patterns: Vec<String>,
    pub fp_ignore_paths: Vec<String>,
    pub cve_offline_only: bool,
}

impl Default for ScannersSection {
    fn default() -> Self {
        Self {
            enabled: vec![
                "semgrep".to_string(),
                "gitleaks".to_string(),
                "osv".to_string(),
            ],
            redact_patterns: Vec::new(),
            fp_ignore_paths: Vec::new(),
            cve_offline_only: false,
        }
    }
}

/// Optional team-shareable `.crux.toml` stored in a project repository.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectConfig {
    pub project: ProjectSection,
    pub identity: IdentitySection,
    pub graph: GraphSection,
    pub scanners: ScannersSection,
}
