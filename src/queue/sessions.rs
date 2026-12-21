use anyhow::Result;
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::queue::QueueManager;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionValidation {
    Valid { actor: String },
    Expired,
    Invalid,
}

/// Computes SHA-256 hex hash so raw session tokens are NEVER stored in SQLite.
pub fn hash_session_token(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

impl QueueManager {
    pub fn create_session(
        &self,
        raw_token: &str,
        actor: &str,
        device_name: &str,
        ttl_days: u32,
    ) -> Result<i64> {
        let now_ms = Utc::now().timestamp_millis();
        let expires_at = if ttl_days == 0 {
            i64::MAX
        } else {
            now_ms.saturating_add(i64::from(ttl_days) * 86_400 * 1000)
        };
        let hash = hash_session_token(raw_token);
        let conn = self.lock_conn();
        let _ = conn.execute(
            "DELETE FROM sessions WHERE expires_at < ?1 AND expires_at < ?2",
            params![now_ms, i64::MAX],
        );
        conn.execute(
            "INSERT OR REPLACE INTO sessions (token_hash, actor, device_name, created_at, expires_at, revoked)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![hash, actor, device_name, now_ms, expires_at],
        )?;
        Ok(expires_at)
    }

    pub fn validate_session(&self, raw_token: &str) -> Result<SessionValidation> {
        let hash = hash_session_token(raw_token);
        let row: Option<(String, i64, i64)> = self
            .lock_conn()
            .query_row(
                "SELECT actor, expires_at, revoked FROM sessions WHERE token_hash = ?1",
                params![hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((actor, expires_at, revoked)) = row else {
            return Ok(SessionValidation::Invalid);
        };
        if revoked != 0 {
            return Ok(SessionValidation::Invalid);
        }
        let now_ms = Utc::now().timestamp_millis();
        if expires_at < now_ms {
            return Ok(SessionValidation::Expired);
        }
        Ok(SessionValidation::Valid { actor })
    }

    pub fn revoke_session(&self, raw_token: &str) -> Result<bool> {
        let hash = hash_session_token(raw_token);
        let affected = self.lock_conn().execute(
            "UPDATE sessions SET revoked = 1 WHERE token_hash = ?1 AND revoked = 0",
            params![hash],
        )?;
        Ok(affected > 0)
    }

    #[cfg(test)]
    pub fn force_expire_session_for_test(&self, raw_token: &str) -> Result<()> {
        let hash = hash_session_token(raw_token);
        let past = Utc::now().timestamp_millis() - 10_000;
        self.lock_conn().execute(
            "UPDATE sessions SET expires_at = ?1 WHERE token_hash = ?2",
            params![past, hash],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::machine::QueueConfig;
    use tempfile::tempdir;

    #[test]
    fn creates_validates_expires_and_revokes_hashed_sessions() {
        let dir = tempdir().unwrap();
        let qm = QueueManager::open(&dir.path().join("sess.db"), QueueConfig::default()).unwrap();

        let tok = "TEST_SESSION_PLACEHOLDER_001";
        let _ = qm.create_session(tok, "athen", "laptop-a", 30).unwrap();
        assert_eq!(
            qm.validate_session(tok).unwrap(),
            SessionValidation::Valid {
                actor: "athen".to_string()
            }
        );
        assert_eq!(
            qm.validate_session("WRONG_SESSION").unwrap(),
            SessionValidation::Invalid
        );

        // Verify raw token is NOT stored in DB
        let count_raw: i64 = qm
            .lock_conn()
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE token_hash = ?1",
                params![tok],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count_raw, 0);

        qm.force_expire_session_for_test(tok).unwrap();
        assert_eq!(qm.validate_session(tok).unwrap(), SessionValidation::Expired);

        let _ = qm.create_session(tok, "athen", "laptop-a", 30).unwrap();
        assert!(qm.revoke_session(tok).unwrap());
        assert_eq!(qm.validate_session(tok).unwrap(), SessionValidation::Invalid);
    }
}
