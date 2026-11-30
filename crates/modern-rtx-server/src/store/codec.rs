//! Backend-neutral codecs for stored enum and record fields.
//!
//! The route and the gateway outcome are stored as short strings. The
//! PostgreSQL backend writes and reads those strings, so the mapping lives
//! here instead of inside the backend's implementation module.
//!
//! The stored spellings are part of the data, not of an implementation
//! detail: they are kept verbatim so a stored row reads back identically.

use modern_rtx_protocol::{GatewayOutcome, Route};

use super::StoreError;

/// The stored spelling of a route.
pub(crate) fn encode_route(route: Route) -> &'static str {
    match route {
        Route::Native => "native",
        Route::LegacyGateway => "legacy_gateway",
        Route::LegacyInbound => "legacy_inbound",
    }
}

/// Decodes a stored route, rejecting anything this build did not write.
pub(crate) fn decode_route(value: &str) -> Result<Route, StoreError> {
    match value {
        "native" => Ok(Route::Native),
        "legacy_gateway" => Ok(Route::LegacyGateway),
        "legacy_inbound" => Ok(Route::LegacyInbound),
        other => Err(StoreError::Backend(format!(
            "messages.route holds an unknown value: {other}"
        ))),
    }
}

/// The stored spelling of a gateway outcome, or none when it does not apply.
pub(crate) fn encode_outcome(outcome: GatewayOutcome) -> Option<&'static str> {
    match outcome {
        GatewayOutcome::NotApplicable => None,
        GatewayOutcome::Simulated => Some("simulated"),
        GatewayOutcome::Unavailable => Some("unavailable"),
        GatewayOutcome::Unreachable => Some("unreachable"),
        GatewayOutcome::ConnectionLost => Some("connection_lost"),
        GatewayOutcome::NotEncodable => Some("not_encodable"),
        GatewayOutcome::Accepted => Some("accepted"),
        GatewayOutcome::Refused => Some("refused"),
        GatewayOutcome::UnrecognisedReply => Some("unrecognised_reply"),
        GatewayOutcome::ReplyTimeout => Some("reply_timeout"),
        GatewayOutcome::PreludeRefused => Some("prelude_refused"),
        GatewayOutcome::ImageUploadFailed => Some("image_upload_failed"),
        GatewayOutcome::FileUploadFailed => Some("file_upload_failed"),
        GatewayOutcome::Pending => Some("pending"),
        GatewayOutcome::DeliveryNotImplemented => Some("delivery_not_implemented"),
        GatewayOutcome::Received => Some("received"),
    }
}

/// Decodes a stored gateway outcome, rejecting anything this build did not
/// write.
pub(crate) fn decode_outcome(value: Option<&str>) -> Result<GatewayOutcome, StoreError> {
    match value {
        None => Ok(GatewayOutcome::NotApplicable),
        Some("not_applicable") => Ok(GatewayOutcome::NotApplicable),
        Some("simulated") => Ok(GatewayOutcome::Simulated),
        Some("unavailable") => Ok(GatewayOutcome::Unavailable),
        Some("unreachable") => Ok(GatewayOutcome::Unreachable),
        Some("connection_lost") => Ok(GatewayOutcome::ConnectionLost),
        Some("not_encodable") => Ok(GatewayOutcome::NotEncodable),
        Some("accepted") => Ok(GatewayOutcome::Accepted),
        Some("refused") => Ok(GatewayOutcome::Refused),
        Some("unrecognised_reply") => Ok(GatewayOutcome::UnrecognisedReply),
        Some("reply_timeout") => Ok(GatewayOutcome::ReplyTimeout),
        Some("prelude_refused") => Ok(GatewayOutcome::PreludeRefused),
        Some("image_upload_failed") => Ok(GatewayOutcome::ImageUploadFailed),
        Some("file_upload_failed") => Ok(GatewayOutcome::FileUploadFailed),
        Some("pending") => Ok(GatewayOutcome::Pending),
        Some("delivery_not_implemented") => Ok(GatewayOutcome::DeliveryNotImplemented),
        Some("received") => Ok(GatewayOutcome::Received),
        Some(other) => Err(StoreError::Backend(format!(
            "messages.legacy_outcome holds an unknown value: {other}"
        ))),
    }
}
