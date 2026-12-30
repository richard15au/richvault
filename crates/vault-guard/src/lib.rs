pub mod bruteforce;
pub mod error;
pub mod face_check;
pub mod hello;
pub mod session_lock;

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use bruteforce::BruteForceGuard;

pub use error::GuardError;
pub use face_check::{
    default_face_checker, DevFaceChecker, FaceCheckOutcome, FaceCheckScheduler,
    FacePresenceChecker, DEFAULT_FACE_RECHECK_SECS,
};
pub use hello::{
    default_hello_provider, request_hello_async, DevHelloProvider, HelloAvailability,
    HelloProvider, HelloVerification,
};
pub use session_lock::{SessionEvent, SessionLockTrigger, SessionLockWatcher};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardPolicy {
    /// Cadence for silent webcam face presence checks (default: 2 hours).
    pub face_recheck_interval: Duration,
    /// Auto-lock when the workstation locks (`Win+L`).
    pub lock_on_session_lock: bool,
    /// Lock if the webcam is unavailable during a scheduled face check.
    pub strict_camera_policy: bool,
    /// Optional inactivity auto-lock timeout.
    pub idle_timeout: Option<Duration>,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        Self {
            face_recheck_interval: Duration::from_secs(DEFAULT_FACE_RECHECK_SECS),
            lock_on_session_lock: true,
            strict_camera_policy: false,
            idle_timeout: Some(Duration::from_secs(30 * 60)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnlockMethod {
    Passphrase,
    WindowsHello,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockReason {
    Manual,
    SessionLocked,
    FaceCheckFailed,
    IdleTimeout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardState {
    Locked {
        last_reason: Option<LockReason>,
    },
    Unlocked {
        unlocked_at: DateTime<Utc>,
        last_activity_at: DateTime<Utc>,
        method: UnlockMethod,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardEvent {
    Unlocked(UnlockMethod),
    FaceCheckPassed,
    AutoLocked(LockReason),
}

/// Coordinates Windows Hello unlock, 2-hour silent webcam face re-checks, and `Win+L` auto-lock.
pub struct VaultGuard {
    policy: GuardPolicy,
    state: GuardState,
    hello: Box<dyn HelloProvider>,
    face_checker: Box<dyn FacePresenceChecker>,
    face_scheduler: FaceCheckScheduler,
    session_watcher: SessionLockWatcher,
}

impl VaultGuard {
    pub fn new(
        policy: GuardPolicy,
        hello: Box<dyn HelloProvider>,
        face_checker: Box<dyn FacePresenceChecker>,
    ) -> Result<Self, GuardError> {
        let session_watcher = SessionLockWatcher::start()?;
        let face_scheduler = FaceCheckScheduler::new(policy.face_recheck_interval);
        Ok(Self {
            policy,
            state: GuardState::Locked { last_reason: None },
            hello,
            face_checker,
            face_scheduler,
            session_watcher,
        })
    }

    pub fn with_defaults() -> Result<Self, GuardError> {
        Self::new(
            GuardPolicy::default(),
            default_hello_provider(),
            default_face_checker(),
        )
    }

    pub fn state(&self) -> &GuardState {
        &self.state
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(self.state, GuardState::Unlocked { .. })
    }

    pub fn policy(&self) -> &GuardPolicy {
        &self.policy
    }

    /// Updates the active guard policy (e.g. face re-check interval, idle timeout, Win+L lock) live.
    pub fn update_policy(&mut self, policy: GuardPolicy) {
        self.face_scheduler.set_interval(policy.face_recheck_interval);
        self.policy = policy;
    }

    pub fn hello_availability(&self) -> HelloAvailability {
        self.hello.check_availability()
    }

    pub fn session_trigger(&self) -> SessionLockTrigger {
        self.session_watcher.trigger()
    }

    pub fn time_until_next_face_check(&self, now: DateTime<Utc>) -> Option<Duration> {
        if self.is_unlocked() {
            self.face_scheduler.time_until_next(now)
        } else {
            None
        }
    }

    /// Marks the vault as unlocked via master passphrase.
    pub fn mark_unlocked_with_passphrase(&mut self, now: DateTime<Utc>) -> GuardEvent {
        self.state = GuardState::Unlocked {
            unlocked_at: now,
            last_activity_at: now,
            method: UnlockMethod::Passphrase,
        };
        self.face_scheduler.record_verified(now);
        GuardEvent::Unlocked(UnlockMethod::Passphrase)
    }

    /// Marks the vault as unlocked after an asynchronous Windows Hello verification succeeds.
    pub fn mark_unlocked_with_hello(&mut self, now: DateTime<Utc>) -> GuardEvent {
        self.state = GuardState::Unlocked {
            unlocked_at: now,
            last_activity_at: now,
            method: UnlockMethod::WindowsHello,
        };
        self.face_scheduler.record_verified(now);
        GuardEvent::Unlocked(UnlockMethod::WindowsHello)
    }

    /// Prompts Windows Hello and unlocks if verified.
    pub fn unlock_with_hello(
        &mut self,
        prompt: &str,
        now: DateTime<Utc>,
    ) -> Result<GuardEvent, GuardError> {
        match self.hello.request_verification(prompt)? {
            HelloVerification::Verified => {
                self.state = GuardState::Unlocked {
                    unlocked_at: now,
                    last_activity_at: now,
                    method: UnlockMethod::WindowsHello,
                };
                self.face_scheduler.record_verified(now);
                Ok(GuardEvent::Unlocked(UnlockMethod::WindowsHello))
            }
            HelloVerification::Canceled | HelloVerification::Rejected => {
                Err(GuardError::VerificationRejected)
            }
        }
    }

    /// Records user interaction to reset the idle auto-lock timer.
    pub fn touch_activity(&mut self, now: DateTime<Utc>) {
        if let GuardState::Unlocked {
            last_activity_at, ..
        } = &mut self.state
        {
            *last_activity_at = now;
        }
    }

    /// Immediately locks the vault.
    pub fn lock(&mut self, reason: LockReason) -> GuardEvent {
        self.state = GuardState::Locked {
            last_reason: Some(reason),
        };
        self.face_scheduler.reset();
        GuardEvent::AutoLocked(reason)
    }

    /// Periodic tick called by the UI loop or background monitor.
    /// Processes `Win+L` session lock events, idle timeout, and the 2-hour silent webcam check.
    pub fn tick(&mut self, now: DateTime<Utc>) -> Vec<GuardEvent> {
        let mut emitted = Vec::new();

        // 1. Check OS session lock events (Win+L).
        let session_events = self.session_watcher.poll_events();
        for ev in session_events {
            if ev == SessionEvent::SessionLocked
                && self.policy.lock_on_session_lock
                && self.is_unlocked()
            {
                tracing::info!("OS session locked (Win+L) — auto-locking vault");
                emitted.push(self.lock(LockReason::SessionLocked));
                return emitted;
            }
        }

        // 2. Check inactivity timeout.
        if let (
            Some(idle_limit),
            GuardState::Unlocked {
                last_activity_at, ..
            },
        ) = (self.policy.idle_timeout, &self.state)
        {
            let idle_secs = now
                .signed_duration_since(*last_activity_at)
                .num_seconds()
                .max(0) as u64;
            if idle_secs >= idle_limit.as_secs() {
                tracing::info!("Idle timeout reached — auto-locking vault");
                emitted.push(self.lock(LockReason::IdleTimeout));
                return emitted;
            }
        }

        // 3. Check 2-hour silent webcam face presence re-check.
        if self.is_unlocked() && self.face_scheduler.is_due(now) {
            match self.face_checker.check_presence_silently() {
                FaceCheckOutcome::Verified => {
                    self.face_scheduler.record_verified(now);
                    emitted.push(GuardEvent::FaceCheckPassed);
                }
                FaceCheckOutcome::CameraUnavailable if !self.policy.strict_camera_policy => {
                    // Reschedule without hard-locking if camera is absent and strict mode is off.
                    self.face_scheduler.record_verified(now);
                    emitted.push(GuardEvent::FaceCheckPassed);
                }
                FaceCheckOutcome::NoFaceDetected
                | FaceCheckOutcome::Mismatch
                | FaceCheckOutcome::CameraUnavailable => {
                    tracing::warn!("Silent 2h webcam face check failed — auto-locking vault");
                    emitted.push(self.lock(LockReason::FaceCheckFailed));
                }
            }
        }

        emitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    #[test]
    fn windows_hello_unlock_and_win_l_autolock() {
        let mut guard = VaultGuard::new(
            GuardPolicy::default(),
            Box::new(DevHelloProvider::auto_approve()),
            Box::new(DevFaceChecker::new(FaceCheckOutcome::Verified)),
        )
        .unwrap();

        let t0 = Utc::now();
        assert!(!guard.is_unlocked());
        let ev = guard.unlock_with_hello("Unlock RichVault", t0).unwrap();
        assert_eq!(ev, GuardEvent::Unlocked(UnlockMethod::WindowsHello));
        assert!(guard.is_unlocked());

        // Simulate Win+L
        guard.session_trigger().simulate_os_lock();
        let events = guard.tick(t0 + ChronoDuration::seconds(5));
        assert_eq!(events, vec![GuardEvent::AutoLocked(LockReason::SessionLocked)]);
        assert!(!guard.is_unlocked());
    }

    #[test]
    fn two_hour_silent_webcam_check_passes_then_locks_on_absence() {
        let face_checker = DevFaceChecker::new(FaceCheckOutcome::Verified);
        let policy = GuardPolicy {
            face_recheck_interval: Duration::from_secs(2 * 3600),
            idle_timeout: None,
            ..Default::default()
        };
        let mut guard = VaultGuard::new(
            policy,
            Box::new(DevHelloProvider::auto_approve()),
            Box::new(face_checker.clone()),
        )
        .unwrap();

        let t0 = Utc::now();
        guard.mark_unlocked_with_passphrase(t0);

        // Before 2 hours: nothing emitted.
        assert!(guard.tick(t0 + ChronoDuration::minutes(119)).is_empty());

        // At 2 hours: silent check succeeds.
        let ev1 = guard.tick(t0 + ChronoDuration::hours(2));
        assert_eq!(ev1, vec![GuardEvent::FaceCheckPassed]);
        assert!(guard.is_unlocked());

        // Next 2-hour mark: user walked away -> auto-lock.
        face_checker.set_outcome(FaceCheckOutcome::NoFaceDetected);
        let ev2 = guard.tick(t0 + ChronoDuration::hours(4));
        assert_eq!(
            ev2,
            vec![GuardEvent::AutoLocked(LockReason::FaceCheckFailed)]
        );
        assert!(!guard.is_unlocked());
    }

    #[test]
    fn rejected_hello_keeps_vault_locked() {
        let mut guard = VaultGuard::new(
            GuardPolicy::default(),
            Box::new(DevHelloProvider::always_reject()),
            Box::new(DevFaceChecker::new(FaceCheckOutcome::Verified)),
        )
        .unwrap();

        let err = guard.unlock_with_hello("Unlock", Utc::now()).unwrap_err();
        assert!(matches!(err, GuardError::VerificationRejected));
        assert!(!guard.is_unlocked());
    }

    #[test]
    fn anti_bruteforce_exponential_lockout_persists_and_resets() {
        let tmp = std::env::temp_dir().join(format!(
            "richvault-bf-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        let t0 = Utc::now();

        {
            let mut bf = BruteForceGuard::load(&tmp);
            assert!(bf.record_failure(t0).is_none()); // 1
            assert!(bf.record_failure(t0).is_none()); // 2
            assert_eq!(bf.record_failure(t0), Some(15)); // 3 -> 15s
            assert_eq!(bf.record_failure(t0), Some(60)); // 4 -> 60s
        }

        // Reload from disk: lockout survives restart!
        let mut bf2 = BruteForceGuard::load(&tmp);
        assert_eq!(bf2.failed_attempts(), 4);
        assert!(bf2.remaining_lockout_secs(t0 + ChronoDuration::seconds(10)).is_some());
        assert!(bf2.remaining_lockout_secs(t0 + ChronoDuration::seconds(65)).is_none());

        bf2.record_success();
        assert_eq!(bf2.failed_attempts(), 0);
        let _ = std::fs::remove_file(&tmp);
    }
}
