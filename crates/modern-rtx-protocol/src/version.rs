//! Protocol version constants.

/// The wire protocol version implemented by this build.
///
/// The server rejects session creation and WebSocket authentication that does
/// not match this value with an actionable `unsupported_protocol` error.
pub const PROTOCOL_VERSION: u32 = 1;

/// Human-readable protocol name used in docs and health output.
pub const PROTOCOL_NAME: &str = "modern-rtx-native";

/// Conversation namespace reserved for messages carried by the native protocol.
///
/// Legacy RTX conversations use a different namespace and are never merged with
/// this one.
pub const CONVERSATION_NAMESPACE: &str = "native";
