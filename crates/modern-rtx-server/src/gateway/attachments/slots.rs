use super::super::{LiveSession, OFFLINE_QUEUE_POLL};
use super::{ImageCoordinator, MAX_ATTACHMENT_BYTES_PER_SESSION, MAX_ATTACHMENT_TASKS_PER_SESSION};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::watch;

/// A reserved transfer slot that is released when the body future is dropped.
///
/// An offline body may be cancelled at any await point; the guard makes an
/// aborted future unable to leak one of the session's two slots or its share of
/// the per-session byte budget.
pub(super) struct ImageSlotGuard {
    session: Arc<LiveSession>,
    coordinator: Arc<ImageCoordinator>,
    reserved_bytes: usize,
}

impl Drop for ImageSlotGuard {
    fn drop(&mut self) {
        self.session
            .attachment_active
            .fetch_sub(1, Ordering::AcqRel);
        {
            let mut queue = self
                .session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.reserved_bytes = queue.reserved_bytes.saturating_sub(self.reserved_bytes);
        }
        self.coordinator.start_ready(&self.session);
    }
}

impl ImageCoordinator {
    /// Waits for one of the session's transfer slots, cancellation-aware.
    ///
    /// The wait is bounded by the caller's body deadline and ends with the
    /// session or the batch, so an offline body never pins another transfer's
    /// slot or waits forever behind two stalled live transfers.
    pub(super) async fn acquire_attachment_slot(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        declared_bytes: usize,
        cancel: &mut watch::Receiver<bool>,
    ) -> Option<ImageSlotGuard> {
        loop {
            if *cancel.borrow() || session.attachments_cancelled() {
                return None;
            }
            {
                let mut queue = session
                    .attachment_queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                queue.expire(self.queue_timeout);
                let has_slot = session.attachment_active.load(Ordering::Acquire)
                    < MAX_ATTACHMENT_TASKS_PER_SESSION;
                let has_bytes = queue.reserved_bytes.saturating_add(declared_bytes)
                    <= MAX_ATTACHMENT_BYTES_PER_SESSION;
                if has_slot && has_bytes {
                    session.attachment_active.fetch_add(1, Ordering::AcqRel);
                    queue.reserved_bytes = queue.reserved_bytes.saturating_add(declared_bytes);
                    return Some(ImageSlotGuard {
                        session: Arc::clone(session),
                        coordinator: Arc::clone(self),
                        reserved_bytes: declared_bytes,
                    });
                }
            }
            tokio::select! {
                biased;
                _ = cancel.changed() => return None,
                _ = tokio::time::sleep(OFFLINE_QUEUE_POLL) => {}
            }
        }
    }
}
