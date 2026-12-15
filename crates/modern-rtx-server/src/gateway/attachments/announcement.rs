use super::super::{AttachmentAnnouncement, InboundSink, LiveSession};
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

/// Bounded set of images whose `attachment_ready` announcement was delivered.
#[derive(Default)]
pub(in crate::gateway) struct AnnouncedAttachments {
    ids: HashSet<String>,
    order: VecDeque<String>,
}

/// How many announced image ids one session remembers before the oldest are
/// forgotten. Forgetting only causes a redundant (idempotent) re-announcement.
const MAX_ANNOUNCED_ATTACHMENTS: usize = 4096;

impl AnnouncedAttachments {
    fn contains(&self, message_id: &str) -> bool {
        self.ids.contains(message_id)
    }

    fn record(&mut self, message_id: &str) {
        if !self.ids.insert(message_id.to_string()) {
            return;
        }
        self.order.push_back(message_id.to_string());
        if self.order.len() > MAX_ANNOUNCED_ATTACHMENTS
            && let Some(oldest) = self.order.pop_front()
        {
            self.ids.remove(&oldest);
        }
    }
}

/// How many times a stored image's refresh announcement is retried in place.
///
/// The bytes are already stored, so a retry only re-reads the row and
/// re-publishes the event; it never downloads or stores the image again.
pub(in crate::gateway) const MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS: u32 = 3;

/// Backoff between those announcement retries.
const IMAGE_ANNOUNCE_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// Announces a stored image and reports whether it was delivered.
///
/// The store write happens before this call. If the batch is cancelled while
/// the announcement is in flight, the id is not recorded, so the next pull's
/// continuation (which skips the stored bytes) re-announces it. The id is
/// recorded **only** when the sink reports a real broadcast; a missing refreshed
/// row or a store error stays unannounced so recovery can retry it.
///
/// Returns `true` when the image is announced (now or earlier), `false` when the
/// caller must retry.
pub(super) async fn announce_attachment_ready(
    session: &LiveSession,
    sink: &Arc<dyn InboundSink>,
    account: &str,
    message_id: &str,
) -> bool {
    {
        let announced = session
            .announced_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if announced.contains(message_id) {
            return true;
        }
    }
    match sink.attachment_ready(account, message_id).await {
        AttachmentAnnouncement::Published => {
            session
                .announced_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .record(message_id);
            true
        }
        AttachmentAnnouncement::Missing | AttachmentAnnouncement::Failed => false,
    }
}

/// Announces a stored image with a bounded, cancellation-aware retry.
///
/// Only the refresh read/publish is retried; the image bytes were stored before
/// this call, so no attempt downloads or stores them again. The retry stops as
/// soon as the session is cancelled, so a stopped session never keeps
/// announcing.
pub(super) async fn announce_attachment_with_retry(
    session: &LiveSession,
    sink: &Arc<dyn InboundSink>,
    account: &str,
    message_id: &str,
) -> bool {
    let mut cancel = session.image_cancel.subscribe();
    for attempt in 0..MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS {
        if session.attachments_cancelled() {
            return false;
        }
        if announce_attachment_ready(session, sink, account, message_id).await {
            return true;
        }
        if attempt + 1 >= MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS {
            break;
        }
        tokio::select! {
            biased;
            _ = cancel.changed() => return false,
            _ = tokio::time::sleep(IMAGE_ANNOUNCE_RETRY_BACKOFF) => {}
        }
    }
    false
}
