use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("policy violation: {0}")]
    PolicyViolation(String),

    #[error("unavailable: {0}")]
    Unavailable(String),

    #[error("checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),

    #[error("internal error: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;

impl From<CoreError> for tonic::Status {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Unauthenticated(msg) => tonic::Status::unauthenticated(msg),
            CoreError::PermissionDenied(msg) => tonic::Status::permission_denied(msg),
            CoreError::NotFound(msg) => tonic::Status::not_found(msg),
            CoreError::InvalidArgument(msg) => tonic::Status::invalid_argument(msg),
            CoreError::PolicyViolation(msg) => tonic::Status::failed_precondition(msg),
            CoreError::Unavailable(msg) => tonic::Status::unavailable(msg),
            CoreError::ChecksumMismatch { expected, actual } => tonic::Status::data_loss(format!(
                "artifact sha256 mismatch: expected {expected}, actual {actual}"
            )),
            other => tonic::Status::internal(other.to_string()),
        }
    }
}
