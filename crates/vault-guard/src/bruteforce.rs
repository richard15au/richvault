//! Persistent exponential-backoff Anti-Bruteforce guard.
//! Survives app restarts so closing and reopening RichVault cannot reset the lockout.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LockoutState {
    failed_attempts: u32,
    locked_until: Option<DateTime<Utc>>,
}

pub struct BruteForceGuard {
    state_path: PathBuf,
    state: LockoutState,
}

impl BruteForceGuard {
    pub fn load(state_path: impl AsRef<Path>) -> Self {
        let state_path = state_path.as_ref().to_path_buf();
        let state = std::fs::read_to_string(&state_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self { state_path, state }
    }

    /// Returns remaining lockout seconds if currently locked out, or `None` if unlocking is allowed.
    pub fn remaining_lockout_secs(&self, now: DateTime<Utc>) -> Option<u64> {
        let until = self.state.locked_until?;
        let secs = until.signed_duration_since(now).num_seconds();
        if secs > 0 {
            Some(secs as u64)
        } else {
            None
        }
    }

    pub fn failed_attempts(&self) -> u32 {
        self.state.failed_attempts
    }

    /// Records a failed unlock attempt and applies exponential backoff:
    /// - 1–2 fails: 0s (Argon2id cost already rate-limits)
    /// - 3rd fail: 15s
    /// - 4th fail: 60s
    /// - 5th fail: 300s (5m)
    /// - 6th+ fail: 900s (15m)
    pub fn record_failure(&mut self, now: DateTime<Utc>) -> Option<u64> {
        self.state.failed_attempts = self.state.failed_attempts.saturating_add(1);
        let penalty_secs: i64 = match self.state.failed_attempts {
            0..=2 => 0,
            3 => 15,
            4 => 60,
            5 => 300,
            _ => 900,
        };
        if penalty_secs > 0 {
            self.state.locked_until = Some(now + Duration::seconds(penalty_secs));
        }
        self.save();
        if penalty_secs > 0 {
            Some(penalty_secs as u64)
        } else {
            None
        }
    }

    /// Resets the failure counter on a valid unlock.
    pub fn record_success(&mut self) {
        self.state.failed_attempts = 0;
        self.state.locked_until = None;
        self.save();
    }

    fn save(&self) {
        if let Some(parent) = self.state_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&self.state) {
            let _ = std::fs::write(&self.state_path, json);
        }
    }
}
