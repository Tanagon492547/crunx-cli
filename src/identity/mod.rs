use std::fs;
use std::path::Path;
use std::process::Command;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::config::project::ProjectConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActorSource {
    CliFlag,
    LaneFile,
    RuleRegex,
    GitConfig,
    OsUser,
    Fallback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedActor {
    pub name: String,
    pub source: ActorSource,
}

/// 0-Token 5-tier identity resolver (stops at first match):
/// 1. `--actor` flag / MCP header
/// 2. `.lane` file in project root
/// 3. `rule_regex` match in `state_files`
/// 4. `git config user.name`
/// 5. OS username (`USERNAME` / `USER`)
pub fn resolve_actor(
    cli_actor: Option<&str>,
    project_root: &Path,
    project_cfg: &ProjectConfig,
) -> ResolvedActor {
    if let Some(raw) = cli_actor.and_then(non_empty_trimmed) {
        return ResolvedActor {
            name: sanitize_slug(raw),
            source: ActorSource::CliFlag,
        };
    }

    let lane_path = project_root.join(&project_cfg.identity.lane_file);
    if let Ok(content) = fs::read_to_string(&lane_path) {
        if let Some(line) = content.lines().find_map(non_empty_trimmed) {
            return ResolvedActor {
                name: sanitize_slug(line),
                source: ActorSource::LaneFile,
            };
        }
    }

    if let Ok(re) = Regex::new(&project_cfg.identity.rule_regex) {
        for rel in &project_cfg.project.state_files {
            if let Ok(content) = fs::read_to_string(project_root.join(rel)) {
                if let Some(caps) = re.captures(&content) {
                    let matched = caps.get(1).or_else(|| caps.get(0)).map(|m| m.as_str());
                    if let Some(raw) = matched.and_then(non_empty_trimmed) {
                        return ResolvedActor {
                            name: sanitize_slug(raw),
                            source: ActorSource::RuleRegex,
                        };
                    }
                }
            }
        }
    }

    if let Some(git_user) = read_git_user_name(project_root) {
        return ResolvedActor {
            name: sanitize_slug(&git_user),
            source: ActorSource::GitConfig,
        };
    }

    if let Some(os_user) = read_os_username() {
        return ResolvedActor {
            name: sanitize_slug(&os_user),
            source: ActorSource::OsUser,
        };
    }

    ResolvedActor {
        name: "unknown".to_string(),
        source: ActorSource::Fallback,
    }
}

/// Computes collision-resistant project ID: `<folder-slug>-<sha256(normalized_canonical_path)[0..8]>`.
pub fn compute_project_id(project_root: &Path) -> String {
    let canonical = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let normalized_path = normalize_canonical_path(&canonical);
    let folder_name = Path::new(&normalized_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "project".to_string());
    let slug = sanitize_slug(&folder_name);

    let digest = Sha256::digest(normalized_path.as_bytes());
    let hash8 = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    );

    format!("{slug}-{hash8}")
}

/// Strips Windows verbatim prefixes (`\\?\`, `\\?\UNC\`, `//?/`) and converts `\` to `/`
/// so `<hash8>` is consistent across Windows paths and normalized paths.
pub fn normalize_canonical_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"//{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else if let Some(rest) = raw.strip_prefix("//?/") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    stripped.replace('\\', "/")
}

pub fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;

    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }

    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

fn non_empty_trimmed(s: &str) -> Option<&str> {
    let t = s.trim();
    if t.is_empty() { None } else { Some(t) }
}

fn read_git_user_name(project_root: &Path) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(project_root)
        .args(["config", "user.name"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if val.is_empty() { None } else { Some(val) }
}

fn read_os_username() -> Option<String> {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .ok()
        .and_then(|s| non_empty_trimmed(&s).map(str::to_string))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resolves_actor_respecting_priority_order() {
        let dir = tempdir().unwrap();
        let cfg = ProjectConfig::default();

        // 1. CLI flag beats everything
        fs::write(dir.path().join(".lane"), "lane-from-file\n").unwrap();
        let by_flag = resolve_actor(Some("Athen Dev"), dir.path(), &cfg);
        assert_eq!(by_flag.name, "athen-dev");
        assert_eq!(by_flag.source, ActorSource::CliFlag);

        // 2. .lane file beats state_files rule_regex
        fs::write(dir.path().join("CLAUDE.md"), "Active lane dev_two").unwrap();
        let by_lane = resolve_actor(None, dir.path(), &cfg);
        assert_eq!(by_lane.name, "lane-from-file");
        assert_eq!(by_lane.source, ActorSource::LaneFile);

        // 3. rule_regex inside state_files when .lane is absent
        fs::remove_file(dir.path().join(".lane")).unwrap();
        let by_regex = resolve_actor(None, dir.path(), &cfg);
        assert_eq!(by_regex.name, "dev-two");
        assert_eq!(by_regex.source, ActorSource::RuleRegex);
    }

    #[test]
    fn project_id_avoids_collisions_for_identical_folder_names() {
        let dir = tempdir().unwrap();
        let repo_a = dir.path().join("client-a").join("backend");
        let repo_b = dir.path().join("client-b").join("backend");
        fs::create_dir_all(&repo_a).unwrap();
        fs::create_dir_all(&repo_b).unwrap();

        let id_a = compute_project_id(&repo_a);
        let id_b = compute_project_id(&repo_b);

        assert!(id_a.starts_with("backend-"));
        assert!(id_b.starts_with("backend-"));
        assert_eq!(id_a.len(), "backend-".len() + 8);
        assert_ne!(id_a, id_b);
    }

    #[test]
    fn normalizes_windows_verbatim_prefix() {
        assert_eq!(
            normalize_canonical_path(Path::new(r"\\?\D:\project\app")),
            "D:/project/app"
        );
        assert_eq!(
            normalize_canonical_path(Path::new(r"\\?\UNC\server\share\repo")),
            "//server/share/repo"
        );
        assert_eq!(
            normalize_canonical_path(Path::new("//?/D:/project/app")),
            "D:/project/app"
        );
    }
}
