//! Versioned native contract for the modern-rtx central server and its clients.
//!
//! The types here are the single source of truth for both the HTTP JSON surface
//! and the authenticated WebSocket event frames. They derive `serde` (wire
//! format) and `utoipa::ToSchema` (OpenAPI generation); no hand-maintained
//! TypeScript copies are produced from them.

pub mod dto;
pub mod version;

pub use dto::*;
pub use version::{CONVERSATION_NAMESPACE, PROTOCOL_NAME, PROTOCOL_VERSION};
