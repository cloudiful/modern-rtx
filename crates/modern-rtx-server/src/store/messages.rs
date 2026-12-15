use modern_rtx_protocol::{CONVERSATION_NAMESPACE, GatewayOutcome, Message, Route};
use time::OffsetDateTime;

#[cfg(doc)]
use super::conversation_key;

/// A canonical message that already passed validation and route selection.
///
/// The store owns the storage-side fields: the wire `conversation` stays
/// [`CONVERSATION_NAMESPACE`] for every message, while the table's
/// `conversation_key` is the pairwise key built by [`conversation_key`].
#[derive(Debug, Clone)]
pub struct NewMessage<'a> {
    /// Wire message id (a UUID string), used as the row id.
    pub message_id: &'a str,
    /// Sender account id, always derived from the session.
    pub sender_id: &'a str,
    /// Recipient account id.
    pub recipient_id: &'a str,
    /// Sender-generated idempotency key.
    pub client_message_id: &'a str,
    /// Message body, already bounded by the caller.
    pub body: &'a str,
    /// Route chosen once, before the row existed.
    pub route: Route,
    /// Gateway outcome recorded with the chosen route.
    pub gateway_outcome: GatewayOutcome,
    /// Creation instant.
    pub created_at: OffsetDateTime,
}

/// Builds the protocol message a backend returns for a stored row.
///
/// Shared by the backends so the wire shape of a stored message cannot drift
/// between the in-memory log and the SQLite table.
pub(crate) fn stored_message(message: &NewMessage<'_>) -> Message {
    Message {
        message_id: message.message_id.to_string(),
        client_message_id: message.client_message_id.to_string(),
        sender_id: message.sender_id.to_string(),
        recipient_id: message.recipient_id.to_string(),
        conversation: CONVERSATION_NAMESPACE.to_string(),
        body: message.body.to_string(),
        created_at: crate::state::format_time(message.created_at),
        route: message.route,
        gateway_outcome: message.gateway_outcome,
        image: None,
        file: None,
    }
}
