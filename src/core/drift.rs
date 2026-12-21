use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::UNIX_EPOCH;

const SECONDS_PER_DAY: u64 = 86_400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriftStatus {
    Fresh,
    Stale { days_behind: u64 },
    NoStateFiles,
    NoGitCommits,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDriftReport {
    pub status: DriftStatus,
    pub latest_state_mtime: Option<u64>,
    pub latest_git_commit_ts: Option<u64>,
    pub stale_threshold_days: u32,
    pub advisory: Option<String>,
}

/// Checks whether project `state_files` lag behind latest `git log` commit (UE-05).
pub fn check_state_drift(
    project_root: &Path,
    state_files: &[String],
    stale_state_days: u32,
) -> StateDriftReport {
    let latest_state_mtime = find_latest_state_mtime(project_root, state_files);
    let latest_git_commit_ts = read_latest_git_commit_ts(project_root);
    evaluate_drift(latest_state_mtime, latest_git_commit_ts, stale_state_days)
}

pub fn evaluate_drift(
    latest_state_mtime: Option<u64>,
    latest_git_commit_ts: Option<u64>,
    stale_state_days: u32,
) -> StateDriftReport {
    let Some(state_ts) = latest_state_mtime else {
        return StateDriftReport {
            status: DriftStatus::NoStateFiles,
            latest_state_mtime: None,
            latest_git_commit_ts,
            stale_threshold_days: stale_state_days,
            advisory: None,
        };
    };

    let Some(git_ts) = latest_git_commit_ts else {
        return StateDriftReport {
            status: DriftStatus::NoGitCommits,
            latest_state_mtime: Some(state_ts),
            latest_git_commit_ts: None,
            stale_threshold_days: stale_state_days,
            advisory: None,
        };
    };

    let threshold_secs = u64::from(stale_state_days).saturating_mul(SECONDS_PER_DAY);
    if git_ts > state_ts && (git_ts - state_ts) > threshold_secs {
        let days_behind = (git_ts - state_ts) / SECONDS_PER_DAY;
        return StateDriftReport {
            status: DriftStatus::Stale { days_behind },
            latest_state_mtime: Some(state_ts),
            latest_git_commit_ts: Some(git_ts),
            stale_threshold_days: stale_state_days,
            advisory: Some(format!(
                "State files appear {days_behind} day(s) behind the latest git commit (threshold: {stale_state_days}d). Consider including `--diff`."
            )),
        };
    }

    StateDriftReport {
        status: DriftStatus::Fresh,
        latest_state_mtime: Some(state_ts),
        latest_git_commit_ts: Some(git_ts),
        stale_threshold_days: stale_state_days,
        advisory: None,
    }
}

fn find_latest_state_mtime(project_root: &Path, state_files: &[String]) -> Option<u64> {
    state_files
        .iter()
        .filter_map(|rel| fs::metadata(project_root.join(rel)).ok())
        .filter_map(|meta| meta.modified().ok())
        .filter_map(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .max()
}

fn read_latest_git_commit_ts(project_root: &Path) -> Option<u64> {
    let output = Command::new("git")
        .arg("-C")
        .arg(project_root)
        .args(["log", "-1", "--format=%ct"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn detects_fresh_and_stale_state_drift() {
        let base = 1_700_000_000u64;

        let fresh = evaluate_drift(Some(base), Some(base + 3 * SECONDS_PER_DAY), 7);
        assert_eq!(fresh.status, DriftStatus::Fresh);
        assert!(fresh.advisory.is_none());

        let stale = evaluate_drift(Some(base), Some(base + 10 * SECONDS_PER_DAY), 7);
        assert_eq!(stale.status, DriftStatus::Stale { days_behind: 10 });
        assert!(stale.advisory.unwrap().contains("10 day(s) behind"));
    }

    #[test]
    fn handles_missing_state_files_and_uncommitted_repo_gracefully() {
        let dir = tempdir().unwrap();
        let no_files = check_state_drift(dir.path(), &["PROJECT-STATE.md".to_string()], 7);
        assert_eq!(no_files.status, DriftStatus::NoStateFiles);

        fs::write(dir.path().join("PROJECT-STATE.md"), "# Active").unwrap();
        let no_git = check_state_drift(dir.path(), &["PROJECT-STATE.md".to_string()], 7);
        assert_eq!(no_git.status, DriftStatus::NoGitCommits);
    }
}
