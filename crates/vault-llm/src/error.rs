use thiserror::Error;

#[derive(Debug, Error)]
pub enum LlmError {
    #[error("model not configured: {0}")]
    ModelNotConfigured(String),

    #[error("failed to load local GGUF model: {0}")]
    LoadFailed(String),

    #[error("inference error: {0}")]
    Inference(String),

    #[error("tool execution error: {0}")]
    ToolError(String),
}
