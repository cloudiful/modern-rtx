use modern_rtx_protocol::Route;
use time::OffsetDateTime;

/// One conversation as the sidebar needs it.
///
/// `peer_id` is the other participant, already resolved by the backend from the
/// row's direction against the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationSummaryRecord {
    /// The other participant.
    pub peer_id: String,
    /// Instant of the newest message.
    pub last_message_at: OffsetDateTime,
    /// Bounded preview of the newest body.
    pub last_body: String,
    /// Route stored with the newest message.
    pub last_route: Route,
    /// Whether the peer is an activated native account.
    pub native: bool,
}

/// Maximum number of conversations one request may return.
pub const MAX_RECENT_CONVERSATIONS: usize = 100;

/// Maximum preview length in characters of a conversation's newest body.
pub const CONVERSATION_PREVIEW_CHARS: usize = 80;

/// Bounds a message body to a short, single-line preview.
pub(crate) fn preview_body(body: &str) -> String {
    body.chars().take(CONVERSATION_PREVIEW_CHARS).collect()
}

/// Storage-side key of a one-to-one conversation.
///
/// Order-independent, so both participants read the same rows without an `OR`
/// over `(sender_id, recipient_id)`. It is a storage key only: the wire
/// `conversation` field stays the protocol namespace.
pub fn conversation_key(user_id: &str, peer_id: &str) -> String {
    let (first, second) = if user_id <= peer_id {
        (user_id, peer_id)
    } else {
        (peer_id, user_id)
    };
    format!("{first}\u{1f}{second}")
}
