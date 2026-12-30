use thiserror::Error;

#[derive(Debug, Error)]
pub enum GuardError {
    #[error("Windows Hello is not available on this device: {0}")]
    HelloUnavailable(String),

    #[error("biometric / Windows Hello verification was rejected or canceled")]
    VerificationRejected,

    #[error("webcam face presence check failed: {0}")]
    FaceCheckFailed(String),

    #[error("session lock watcher error: {0}")]
    SessionWatcher(String),
}
