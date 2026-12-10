use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use modern_rtx_protocol::{GatewayOutcome, Route};
use time::OffsetDateTime;
use tokio::sync::broadcast;

use crate::gateway::{AttachmentAnnouncement, InboundMessage, InboundSink};
use crate::store::{NewMessage, Store};

use super::ServerEvent;

/// The relay that stores and announces inbound legacy messages.
///
/// The legacy gateway parses the pushed frames; this relay owns the durable
/// row and the event broadcast. The inbound identity is the frame's
/// `im_message_id` **together with the owning account**: the sixteen bytes
/// identify the message, not the delivery, so the same message pushed to two
/// bound accounts is two deliveries and must produce two rows.
pub struct InboundRelay {
    pub(super) store: Arc<dyn Store>,
    pub(super) events: broadcast::Sender<ServerEvent>,
    pub(super) capacity: usize,
    /// Rows whose live event was already sent.
    ///
    /// The store keeps a repeated delivery idempotent, but it returns the
    /// existing row with a different generated id. Without this set a delivery
    /// cancelled after the insert and before the broadcast would never be
    /// announced, because every retry would look like a duplicate. The set is
    /// bounded: if an id is evicted, a very old repeated delivery may announce
    /// again, which is preferable to losing the event.
    pub(super) announced: std::sync::Mutex<AnnouncedInbound>,
    /// Test-only pause points around the insert/broadcast boundary.
    #[cfg(test)]
    pub(super) delivery_gate: Option<Arc<DeliveryGate>>,
}

/// Bounded recent inbound rows whose event was published.
#[derive(Default)]
pub(super) struct AnnouncedInbound {
    pub(super) ids: HashSet<String>,
    pub(super) order: VecDeque<String>,
}

pub(super) const MAX_ANNOUNCED_INBOUND: usize = 4096;

impl AnnouncedInbound {
    /// Claims the row for announcement; `false` when it was already sent.
    pub(super) fn claim(&mut self, message_id: &str) -> bool {
        if !self.ids.insert(message_id.to_string()) {
            return false;
        }
        self.order.push_back(message_id.to_string());
        while self.order.len() > MAX_ANNOUNCED_INBOUND {
            if let Some(old) = self.order.pop_front() {
                self.ids.remove(&old);
            }
        }
        true
    }
}

#[cfg(test)]
pub(super) struct DeliveryGate {
    pub(super) before_insert: tokio::sync::watch::Sender<bool>,
    pub(super) after_insert: tokio::sync::watch::Sender<bool>,
    pub(super) before_reached: std::sync::atomic::AtomicUsize,
    pub(super) after_reached: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
async fn wait_gate(gate: &tokio::sync::watch::Sender<bool>) -> Result<(), ()> {
    let mut rx = gate.subscribe();
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return Err(());
        }
    }
    Ok(())
}

#[async_trait::async_trait]
impl InboundSink for InboundRelay {
    async fn deliver_inbound(&self, message: InboundMessage) -> Option<String> {
        // The idempotency key of an inbound message is the frame's message id
        // scoped to the account that received it: the store keys rows by
        // `(sender, client_message_id)`, and the sender here is the peer's RTX
        // account name. Without the owning account the same RTX message
        // delivered to two accounts would collide, and the second delivery
        // would be dropped as a conflict.
        //
        // The `im:` prefix keeps the inbound key space apart from the
        // outbound one, whose `client_message_id` is always a UUID.
        let client_message_id = format!(
            "im:{}:{}",
            message.account_id,
            message.message_id.key_text()
        );
        #[cfg(test)]
        if let Some(gate) = &self.delivery_gate {
            gate.before_reached
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if wait_gate(&gate.before_insert).await.is_err() {
                return None;
            }
        }
        let message_id = uuid::Uuid::new_v4().to_string();
        let stored = match self
            .store
            .insert_message(
                NewMessage {
                    message_id: &message_id,
                    sender_id: &message.peer,
                    recipient_id: &message.account_id,
                    client_message_id: &client_message_id,
                    body: &message.text,
                    route: Route::LegacyInbound,
                    gateway_outcome: GatewayOutcome::Received,
                    created_at: OffsetDateTime::now_utc(),
                },
                self.capacity,
            )
            .await
        {
            Ok(stored) => stored,
            Err(error) => {
                // The error carries no message text and no credential.
                tracing::warn!(error = %error, "inbound legacy message could not be stored");
                return None;
            }
        };
        #[cfg(test)]
        if let Some(gate) = &self.delivery_gate {
            gate.after_reached
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if wait_gate(&gate.after_insert).await.is_err() {
                return None;
            }
        }
        // The peer is recorded as soon as the row is stored, so the caller's
        // contact list and 通讯录 know a name that has written to it even if no
        // outbound message ever mentions that name. The alias is the RTX account
        // name the frame carried; no display name is invented.
        if let Err(error) = self
            .store
            .upsert_legacy_peer(
                &message.account_id,
                &message.peer,
                Some(&message.peer),
                OffsetDateTime::now_utc(),
            )
            .await
        {
            tracing::warn!(error = %error, "inbound legacy peer could not be recorded");
        }

        // A repeated delivery returns the row that is already stored, with its
        // original id. Announcement is claimed by that id, not by "did this
        // call insert": a delivery that persisted but was cancelled before the
        // broadcast is announced by the retry, while a retry after a real
        // broadcast does not emit a second event.
        let stored_id = stored.message_id.clone();
        let claimed = self
            .announced
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .claim(&stored_id);
        if claimed {
            let _ = self.events.send(ServerEvent::Message(Box::new(stored)));
        }
        Some(stored_id)
    }

    async fn attachment_ready(
        &self,
        _account_id: &str,
        message_id: &str,
    ) -> AttachmentAnnouncement {
        // Re-announce the refreshed row: the attachment arrived after the message
        // event, so a client must see the message again with `image` set.
        match self.store.message(message_id).await {
            Ok(Some(message)) => {
                // `send` fails only when there is no live subscriber. That is
                // "nobody to tell right now", not a failed publication, so it
                // must not make the pull retry or claim a delivery failure.
                let _ = self.events.send(ServerEvent::Message(Box::new(message)));
                AttachmentAnnouncement::Published
            }
            Ok(None) => AttachmentAnnouncement::Missing,
            Err(error) => {
                tracing::warn!(error = %error, "stored inbound attachment could not be re-announced");
                AttachmentAnnouncement::Failed
            }
        }
    }
}
