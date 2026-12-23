use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::config::crux_home_dir;
use crate::fs_perm::{enforce_owner_only_dir, enforce_owner_only_file};

/// Validates that a secret env-var name contains only ASCII alphanumeric characters and `_`
/// (prevents path traversal when mapping `<ENV_NAME>` to `~/.crux/secrets/<ENV_NAME>.key`).
pub fn validate_secret_env_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        bail!("Secret environment variable name cannot be empty.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        bail!(
            "Invalid secret env name '{trimmed}': only ASCII letters, digits, and '_' are allowed."
        );
    }
    Ok(trimmed.to_string())
}

pub fn secret_file_path_in(home_dir: &Path, env_name: &str) -> Result<PathBuf> {
    let valid = validate_secret_env_name(env_name)?;
    Ok(home_dir.join("secrets").join(format!("{valid}.key")))
}

pub fn secret_file_path(env_name: &str) -> Result<PathBuf> {
    secret_file_path_in(&crux_home_dir()?, env_name)
}

pub fn write_provider_secret_in(home_dir: &Path, env_name: &str, value: &str) -> Result<PathBuf> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("API key value cannot be empty.");
    }
    let path = secret_file_path_in(home_dir, env_name)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create secrets directory {}", parent.display()))?;
        enforce_owner_only_dir(parent);
    }
    fs::write(&path, trimmed)
        .with_context(|| format!("Failed to write secret file {}", path.display()))?;
    enforce_owner_only_file(&path);
    Ok(path)
}

pub fn write_provider_secret(env_name: &str, value: &str) -> Result<PathBuf> {
    write_provider_secret_in(&crux_home_dir()?, env_name, value)
}

pub fn read_provider_secret_in(home_dir: &Path, env_name: &str) -> Option<String> {
    let path = secret_file_path_in(home_dir, env_name).ok()?;
    let raw = fs::read_to_string(&path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn read_provider_secret(env_name: &str) -> Option<String> {
    let home = crux_home_dir().ok()?;
    read_provider_secret_in(&home, env_name)
}

pub fn delete_provider_secret_in(home_dir: &Path, env_name: &str) -> Result<bool> {
    let path = secret_file_path_in(home_dir, env_name)?;
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(&path)
        .with_context(|| format!("Failed to remove secret file {}", path.display()))?;
    Ok(true)
}

pub fn delete_provider_secret(env_name: &str) -> Result<bool> {
    delete_provider_secret_in(&crux_home_dir()?, env_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn writes_reads_deletes_provider_secret_and_blocks_traversal() {
        let dir = tempdir().unwrap();
        assert!(validate_secret_env_name("../evil").is_err());
        assert!(validate_secret_env_name("BAD-NAME").is_err());
        assert!(validate_secret_env_name("").is_err());

        let fake_key = format!("{}{}", "test_key_", "1234567890abcdef");
        let saved = write_provider_secret_in(dir.path(), "PSU_API_KEY", &fake_key).unwrap();
        assert!(saved.ends_with(Path::new("secrets").join("PSU_API_KEY.key")));
        assert_eq!(
            read_provider_secret_in(dir.path(), "PSU_API_KEY").as_deref(),
            Some(fake_key.as_str())
        );
        assert!(delete_provider_secret_in(dir.path(), "PSU_API_KEY").unwrap());
        assert!(read_provider_secret_in(dir.path(), "PSU_API_KEY").is_none());
        assert!(!delete_provider_secret_in(dir.path(), "PSU_API_KEY").unwrap());
    }
}
