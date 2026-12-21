use std::path::Path;

/// Shared owner-only permission helper (Reuse >= 2: `config/` and `reporters/fs_guard.rs`).
/// - Unix: enforces `0700` on directories and `0600` on files.
/// - Windows (D2): relies on OS user-profile ACLs and logs a debug notice.
#[cfg(unix)]
pub fn enforce_owner_only_dir(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
pub fn enforce_owner_only_dir(path: &Path) {
    tracing::debug!(
        "Non-Unix OS: relying on OS user-profile ACLs for directory {}",
        path.display()
    );
}

#[cfg(unix)]
pub fn enforce_owner_only_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub fn enforce_owner_only_file(path: &Path) {
    tracing::debug!(
        "Non-Unix OS: relying on OS user-profile ACLs for file {}",
        path.display()
    );
}
