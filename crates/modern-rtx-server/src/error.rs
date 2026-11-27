//! Bounded API error type mapped to the protocol error enumeration.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use modern_rtx_protocol::{ErrorCode, ErrorResponse};

/// Server error carrying a stable protocol code and an HTTP status.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    InvalidRequest(String),
    #[error("authentication required")]
    Unauthorized,
    #[error("origin not permitted")]
    ForbiddenOrigin,
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    CapacityExceeded(String),
    #[error("{0}")]
    UnsupportedProtocol(String),
    #[error("{0}")]
    PayloadTooLarge(String),
    #[error("{0}")]
    ProviderUnavailable(String),
    /// The legacy RTX server declined the supplied RTX credentials.
    #[error("{0}")]
    RtxLoginRejected(String),
    /// The legacy RTX server could not be reached or did not complete the
    /// login handshake.
    #[error("{0}")]
    RtxServerUnreachable(String),
    #[error("internal error")]
    Internal,
}

impl ApiError {
    /// Stable protocol error code.
    pub fn code(&self) -> ErrorCode {
        match self {
            ApiError::InvalidRequest(_) => ErrorCode::InvalidRequest,
            ApiError::Unauthorized => ErrorCode::Unauthorized,
            ApiError::ForbiddenOrigin => ErrorCode::ForbiddenOrigin,
            ApiError::NotFound(_) => ErrorCode::NotFound,
            ApiError::Conflict(_) => ErrorCode::Conflict,
            ApiError::CapacityExceeded(_) => ErrorCode::CapacityExceeded,
            ApiError::UnsupportedProtocol(_) => ErrorCode::UnsupportedProtocol,
            ApiError::PayloadTooLarge(_) => ErrorCode::PayloadTooLarge,
            ApiError::ProviderUnavailable(_) => ErrorCode::ProviderUnavailable,
            ApiError::RtxLoginRejected(_) => ErrorCode::Unauthorized,
            ApiError::RtxServerUnreachable(_) => ErrorCode::ProviderUnavailable,
            ApiError::Internal => ErrorCode::Internal,
        }
    }

    /// HTTP status for this error.
    pub fn status(&self) -> StatusCode {
        match self {
            ApiError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            ApiError::Unauthorized => StatusCode::UNAUTHORIZED,
            ApiError::ForbiddenOrigin => StatusCode::FORBIDDEN,
            ApiError::NotFound(_) => StatusCode::NOT_FOUND,
            ApiError::Conflict(_) => StatusCode::CONFLICT,
            ApiError::CapacityExceeded(_) => StatusCode::INSUFFICIENT_STORAGE,
            ApiError::UnsupportedProtocol(_) => StatusCode::BAD_REQUEST,
            ApiError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            ApiError::ProviderUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            ApiError::RtxLoginRejected(_) => StatusCode::UNAUTHORIZED,
            ApiError::RtxServerUnreachable(_) => StatusCode::SERVICE_UNAVAILABLE,
            ApiError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Error body that is safe to return to any client.
    pub fn body(&self) -> ErrorResponse {
        ErrorResponse {
            code: self.code(),
            message: self.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status(), Json(self.body())).into_response()
    }
}
