use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

/// Default silent webcam re-verification cadence (2 hours).
pub const DEFAULT_FACE_RECHECK_SECS: u64 = 2 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaceCheckOutcome {
    /// Authorized user's face detected silently.
    Verified,
    /// No face detected in front of the workstation.
    NoFaceDetected,
    /// Face detected but does not match enrolled user.
    Mismatch,
    /// Camera is busy, disabled, or unavailable.
    CameraUnavailable,
}

/// Abstraction for silent periodic webcam face presence checks.
pub trait FacePresenceChecker: Send + Sync {
    fn check_presence_silently(&self) -> FaceCheckOutcome;
}

pub fn default_face_checker() -> Box<dyn FacePresenceChecker> {
    #[cfg(windows)]
    {
        Box::new(WindowsWebcamChecker)
    }
    #[cfg(not(windows))]
    {
        Box::new(DevFaceChecker::new(FaceCheckOutcome::Verified))
    }
}

/// Windows silent webcam presence checker hook.
///
/// In a production Windows build, this integrates with `Windows::Media::Capture::MediaCapture`
/// + `Windows::Media::FaceAnalysis::FaceDetector` (capturing a single in-memory frame without
/// persisting anything to disk). Currently returns `CameraUnavailable` when no enrolled
/// biometric template is configured.
#[cfg(windows)]
pub struct WindowsWebcamChecker;

#[cfg(windows)]
impl FacePresenceChecker for WindowsWebcamChecker {
    fn check_presence_silently(&self) -> FaceCheckOutcome {
        tracing::debug!("running silent Windows webcam face presence check");
        // Placeholder until MediaCapture + FaceDetector pipeline is enrolled by the user.
        FaceCheckOutcome::CameraUnavailable
    }
}

/// Configurable face checker for Linux development and automated tests.
#[derive(Clone)]
pub struct DevFaceChecker {
    mode: Arc<AtomicU8>,
}

impl DevFaceChecker {
    pub fn new(initial: FaceCheckOutcome) -> Self {
        Self {
            mode: Arc::new(AtomicU8::new(Self::encode(initial))),
        }
    }

    pub fn set_outcome(&self, outcome: FaceCheckOutcome) {
        self.mode.store(Self::encode(outcome), Ordering::SeqCst);
    }

    fn encode(outcome: FaceCheckOutcome) -> u8 {
        match outcome {
            FaceCheckOutcome::Verified => 0,
            FaceCheckOutcome::NoFaceDetected => 1,
            FaceCheckOutcome::Mismatch => 2,
            FaceCheckOutcome::CameraUnavailable => 3,
        }
    }

    fn decode(v: u8) -> FaceCheckOutcome {
        match v {
            0 => FaceCheckOutcome::Verified,
            1 => FaceCheckOutcome::NoFaceDetected,
            2 => FaceCheckOutcome::Mismatch,
            _ => FaceCheckOutcome::CameraUnavailable,
        }
    }
}

impl FacePresenceChecker for DevFaceChecker {
    fn check_presence_silently(&self) -> FaceCheckOutcome {
        Self::decode(self.mode.load(Ordering::SeqCst))
    }
}

/// Tracks the 2-hour silent webcam re-verification schedule.
#[derive(Debug, Clone)]
pub struct FaceCheckScheduler {
    interval: Duration,
    last_verified_at: Option<DateTime<Utc>>,
}

impl FaceCheckScheduler {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_verified_at: None,
        }
    }

    pub fn set_interval(&mut self, interval: Duration) {
        self.interval = interval;
    }

    pub fn record_verified(&mut self, now: DateTime<Utc>) {
        self.last_verified_at = Some(now);
    }

    pub fn reset(&mut self) {
        self.last_verified_at = None;
    }

    pub fn is_due(&self, now: DateTime<Utc>) -> bool {
        if self.interval.is_zero() {
            return false;
        }
        match self.last_verified_at {
            None => false,
            Some(last) => {
                let elapsed = now.signed_duration_since(last);
                elapsed.num_seconds() >= self.interval.as_secs() as i64
            }
        }
    }

    pub fn time_until_next(&self, now: DateTime<Utc>) -> Option<Duration> {
        if self.interval.is_zero() {
            return None;
        }
        let last = self.last_verified_at?;
        let elapsed_secs = now.signed_duration_since(last).num_seconds().max(0) as u64;
        let interval_secs = self.interval.as_secs();
        Some(Duration::from_secs(interval_secs.saturating_sub(elapsed_secs)))
    }
}
