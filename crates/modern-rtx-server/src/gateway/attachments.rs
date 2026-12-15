use super::{
    InboundSink, LiveSession, MAX_OFFLINE_QUEUE_ATTEMPTS, OFFLINE_QUEUE_POLL, OFFLINE_QUEUE_WAIT,
    OfflineBatch, OfflineBatchReport, OfflineExpectation, Store, auth_snapshot, offline_lifetime,
};
#[cfg(test)]
use modern_rtx_legacy_protocol::attachment_transfer::AttachmentTransferMetadata;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::oneshot;

mod announcement;
mod live;
mod offline_batch;
mod slots;
mod transfer;
mod upload;

pub(super) use announcement::AnnouncedAttachments;
#[cfg(test)]
pub(super) use announcement::MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS;
#[cfg(test)]
pub(super) use live::{
    DeferredLiveAttachment, LIVE_ATTACHMENT_DEFER_LIFETIME, LIVE_ATTACHMENT_RETRY_BACKOFF,
    MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES, MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS,
};
pub(super) use live::{LiveAttachmentBacklog, stop_live_attachment_pump};

/// Pops the next runnable entry, enforcing the slot limit under the queue lock.
///
/// The returned flag says whether the entry consumed a transfer slot. An
/// offline batch never does: it only prepares 8003 transfers, so it may run
/// while both slots are taken and must not take one from the bodies it
/// enqueues.
fn take_queued(session: &Arc<LiveSession>, timeout: Duration) -> Option<(QueuedAttachment, bool)> {
    let mut queue = session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if session.attachments_cancelled() {
        queue.clear();
        return None;
    }
    queue.expire(timeout);
    #[cfg(test)]
    let entry =
        if session.attachment_active.load(Ordering::Acquire) >= MAX_ATTACHMENT_TASKS_PER_SESSION {
            let index = queue.items.iter().position(|item| item.kind.is_offline())?;
            queue.items.remove(index)?
        } else {
            queue.items.pop_front()?
        };
    #[cfg(not(test))]
    let entry = queue.items.pop_front()?;
    let counted = !entry.kind.is_offline();
    // Count the handoff while the queue lock still covers the removal, so a
    // concurrent cancel+join cannot observe zero before the reservation is
    // released.
    if let Some(batch) = &entry.batch {
        batch.note_dequeued();
    }
    if counted {
        session.attachment_active.fetch_add(1, Ordering::AcqRel);
    }
    Some((entry, counted))
}

/// Drops expired entries even with no auth record and no further gateway
/// events.
///
/// The loop stops when the session is cancelled, when another watchdog owns the
/// flag, or when no entry is left to expire. An expired offline batch reports
/// `Failed` from the queue lock, so a waiting pull learns that its job is gone
/// instead of waiting for the report budget.
async fn expiry_loop(session: Arc<LiveSession>, timeout: Duration, epoch: u64) {
    let mut cancel = session.image_cancel.subscribe();
    loop {
        if session.attachments_cancelled() || session.image_expiry.load(Ordering::Acquire) != epoch
        {
            break;
        }
        let wait = {
            let mut queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.expire(timeout);
            queue.next_expiry(timeout)
        };
        let Some(wait) = wait else {
            // Decide under the lock: an enqueue after this check must see the
            // flag cleared and start a new watchdog.
            let mut queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.expire(timeout);
            if queue.next_expiry(timeout).is_none() {
                release_expiry(&session, epoch);
                break;
            }
            continue;
        };
        tokio::select! {
            _ = cancel.changed() => break,
            _ = tokio::time::sleep(wait) => {}
        }
    }
    finish_expiry(&session, epoch);
}

/// Releases the watchdog flag only while `epoch` still owns it.
///
/// The check and the store happen under the queue lock, so a watchdog that
/// already released and a newly armed one cannot interleave into a spurious
/// clear.
fn release_expiry(session: &LiveSession, epoch: u64) {
    let _ = session
        .image_expiry
        .compare_exchange(epoch, 0, Ordering::AcqRel, Ordering::Acquire);
}

/// Final cleanup for one watchdog; never clears a newer owner's flag.
pub(super) fn finish_expiry(session: &LiveSession, epoch: u64) {
    let mut queue = session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if session.attachments_cancelled() {
        queue.clear();
    }
    if queue.items.is_empty() {
        release_expiry(session, epoch);
    }
}

/// Owns the store/limits needed to run image transfers off the read loop.
///
/// The coordinator is shared by the session and every task, so a task that
/// finishes can start the next queued transfer without the caller's `Inner`.
pub(super) struct ImageCoordinator {
    pub(super) store: Arc<dyn Store>,
    pub(super) connect_timeout: Duration,
    /// Port contacted on the configured RTX host (8003 in production).
    pub(super) server_port: u16,
    /// Port of the offline-message service (8015 in production).
    pub(super) offline_port: u16,
    /// How long a queued transfer may wait before it is dropped.
    pub(super) queue_timeout: Duration,
    /// How long one batch attempt may wait for all of its bodies.
    ///
    /// Production uses [`super::OFFLINE_BODY_TIMEOUT`]; a test may shorten it to
    /// exercise the timeout/cancel path without waiting.
    pub(super) body_timeout: Duration,
}

/// How many image transfers one session may run at once.
pub const MAX_ATTACHMENT_TASKS_PER_SESSION: usize = 2;

/// How many image transfers one session may hold waiting for a slot or for
/// the auth record that authorises the 8003 handshake.
pub const MAX_ATTACHMENT_QUEUE_PER_SESSION: usize = 8;

/// Aggregate declared image bytes one session may hold in flight or queued.
pub const MAX_ATTACHMENT_BYTES_PER_SESSION: usize = 128 * 1024 * 1024;

/// How long a queued transfer may wait before it is dropped.
pub(super) const IMAGE_QUEUE_TIMEOUT: Duration = Duration::from_secs(60);

/// One inbound transfer waiting to run.
///
/// It holds the per-transfer `KEY`, so the type has no `Debug`: the lock is
/// short-lived and the entries are dropped on cancellation.
pub(super) struct QueuedAttachment {
    pub(super) account: String,
    #[cfg(test)]
    pub(super) message_id: String,
    pub(super) sink: Arc<dyn InboundSink>,
    pub(super) declared_bytes: usize,
    pub(super) queued_at: tokio::time::Instant,
    /// Where an offline batch reports to the pull that queued it.
    ///
    /// Only the batch entry carries one; a live descriptor has no reporter. A
    /// dropped entry drops the sender, so the pull sees a failure instead of a
    /// silent loss.
    pub(super) completion: Option<oneshot::Sender<OfflineBatchReport>>,
    /// The batch this entry belongs to, so cancellation can find it in the
    /// queue and join the task that is already running it.
    pub(super) batch: Option<Arc<OfflineBatch>>,
    /// How many times a queued offline batch already outlived its lifetime.
    ///
    /// Queue expiry retries a missing-auth batch a bounded number of times while
    /// the session stays connected, so a late auth record still starts it.
    pub(super) queue_attempts: u32,
    pub(super) kind: QueuedKind,
}

/// Why an entry is queued.
///
/// A live descriptor may be dropped once it waited too long: the server sends
/// the same message again on the next connect. Accepted offline work has a
/// **bounded** lifetime instead ([`super::offline::OFFLINE_QUEUE_LIFETIME_FACTOR`] live
/// timeouts, retried [`MAX_OFFLINE_QUEUE_ATTEMPTS`] times): it is either
/// processed, or removed with an explicit failure report. A late auth record can
/// start a retried entry, but never resurrect a removed one. The queue and byte
/// budgets still bound how many can wait.
/// What a queued entry must do.
pub(super) enum QueuedKind {
    /// A live chat descriptor.
    ///
    /// The production live path now uses the account's deferred image backlog;
    /// this variant remains for the queue's own transfer fixtures and for the
    /// queue-expiry contract the offline tests exercise.
    /// Live chat descriptors: fetch each over 8003.
    #[cfg(test)]
    Live(Vec<(Vec<u16>, AttachmentTransferMetadata)>),
    /// Work derived from an accepted offline pull.
    /// Offline placeholders: retrieve the 8015 index/file, then fetch the
    /// descriptors of the matching records.
    Offline {
        expectations: Vec<OfflineExpectation>,
    },
}

impl QueuedKind {
    fn is_offline(&self) -> bool {
        matches!(self, Self::Offline { .. })
    }

    fn lifetime(&self, live_timeout: Duration) -> Duration {
        match self {
            #[cfg(test)]
            Self::Live(_) => live_timeout,
            Self::Offline { .. } => offline_lifetime(live_timeout),
        }
    }
}

/// Bounded per-session image backlog.
pub(super) struct AttachmentQueue {
    pub(super) items: VecDeque<QueuedAttachment>,
    pub(super) reserved_bytes: usize,
}

impl AttachmentQueue {
    pub(super) fn new() -> Self {
        Self {
            items: VecDeque::new(),
            reserved_bytes: 0,
        }
    }

    pub(super) fn clear(&mut self) {
        self.items.clear();
        self.reserved_bytes = 0;
    }

    /// Retries or drops entries that outlived their bounded lifetime, releasing
    /// reservations of the dropped ones.
    ///
    /// A live entry expires after `live_timeout`: the server re-sends the same
    /// message on the next connect. An offline entry expires after
    /// [`super::offline::OFFLINE_QUEUE_LIFETIME_FACTOR`] times that; while the session stays
    /// connected it is retried up to [`MAX_OFFLINE_QUEUE_ATTEMPTS`] times with a
    /// fresh clock and the **same** reservation, so a late auth record still
    /// starts it. Once the attempts are spent (or the pull cancelled the batch)
    /// the entry is dropped and its reporter is told the batch failed, so a pull
    /// never treats a removed job as delivered.
    fn expire(&mut self, live_timeout: Duration) {
        if self.items.is_empty() {
            return;
        }
        let now = tokio::time::Instant::now();
        let mut kept = VecDeque::with_capacity(self.items.len());
        for mut item in self.items.drain(..) {
            let lifetime = item.kind.lifetime(live_timeout);
            if item.queued_at.elapsed() < lifetime {
                kept.push_back(item);
                continue;
            }
            if item.kind.is_offline()
                && item.queue_attempts + 1 < MAX_OFFLINE_QUEUE_ATTEMPTS
                && !item
                    .batch
                    .as_ref()
                    .is_some_and(|batch| batch.is_cancelled())
            {
                item.queue_attempts += 1;
                item.queued_at = now;
                tracing::debug!(
                    attempt = item.queue_attempts,
                    "legacy offline image work expired in the queue; it is retried"
                );
                kept.push_back(item);
                continue;
            }
            self.reserved_bytes = self.reserved_bytes.saturating_sub(item.declared_bytes);
            if item.kind.is_offline() {
                tracing::warn!(
                    "legacy offline image work expired in the queue before it could run"
                );
                if let Some(completion) = item.completion {
                    let _ = completion.send(OfflineBatchReport::Failed { stored: 0 });
                }
            } else {
                tracing::debug!("legacy image fetch dropped: it waited past the queue timeout");
            }
        }
        self.items = kept;
    }

    /// How long until the next entry expires, if one is queued.
    fn next_expiry(&self, live_timeout: Duration) -> Option<Duration> {
        self.items
            .iter()
            .map(|item| {
                item.kind
                    .lifetime(live_timeout)
                    .saturating_sub(item.queued_at.elapsed())
                    .max(Duration::from_millis(1))
            })
            .min()
    }
}

impl ImageCoordinator {
    /// Queues one inbound transfer.
    ///
    /// Returns the transfer back when the session budget is full, so a caller
    /// that must not lose it (the offline batch) can wait for room and retry.
    pub(super) fn enqueue(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        queued: QueuedAttachment,
    ) -> Result<(), Box<QueuedAttachment>> {
        {
            let mut queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.expire(self.queue_timeout);
            // Recheck under the lock: a cancellation between the caller's
            // decision and this point must not leave a key in the queue.
            if session.attachments_cancelled() {
                queue.clear();
                return Err(Box::new(queued));
            }
            if queue.items.len() >= MAX_ATTACHMENT_QUEUE_PER_SESSION
                || queue.reserved_bytes.saturating_add(queued.declared_bytes)
                    > MAX_ATTACHMENT_BYTES_PER_SESSION
            {
                tracing::debug!(
                    declared_bytes = queued.declared_bytes,
                    queued = queue.items.len(),
                    "legacy image fetch dropped: the per-session image budget is full"
                );
                return Err(Box::new(queued));
            }
            queue.reserved_bytes = queue.reserved_bytes.saturating_add(queued.declared_bytes);
            queue.items.push_back(queued);
        }
        self.arm_expiry(session);
        self.start_ready(session);
        Ok(())
    }

    /// Queues the bodies of offline image placeholders.
    ///
    /// The batch downloads the 8015 index and file once, joins records to index
    /// entries through [`OfflineExpectation::match_key`], fetches each matched
    /// body over 8003, and waits for it to persist. It waits for the session auth
    /// record exactly like a live transfer, and only that long: a queued batch
    /// has a bounded lifetime.
    ///
    /// Returns the batch's control handle, or `None` when the batch could not be
    /// queued at all (cancellation or a budget that never freed); the caller
    /// reports the pull as incomplete rather than counting a body it never
    /// retrieved. Admission is **not** success: the batch reports its own outcome
    /// on `completion`, which the pull awaits. The handle lets that same call
    /// cancel the batch and wait for it when the report budget expires.
    pub(super) async fn enqueue_offline(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        expectations: Vec<OfflineExpectation>,
        sink: Arc<dyn InboundSink>,
        completion: Option<oneshot::Sender<OfflineBatchReport>>,
    ) -> Option<Arc<OfflineBatch>> {
        let batch = Arc::new(OfflineBatch::new());
        if expectations.is_empty() {
            if let Some(completion) = completion {
                let _ = completion.send(OfflineBatchReport::Done {
                    refused: 0,
                    stored: 0,
                });
            }
            return Some(batch);
        }
        let declared = crate::offline_fetch::MAX_OFFLINE_FILE_BYTES;
        let admitted = self
            .enqueue_waiting(
                session,
                QueuedAttachment {
                    account: account.to_string(),
                    #[cfg(test)]
                    message_id: String::new(),
                    sink,
                    declared_bytes: declared,
                    queued_at: tokio::time::Instant::now(),
                    completion,
                    batch: Some(Arc::clone(&batch)),
                    queue_attempts: 0,
                    kind: QueuedKind::Offline { expectations },
                },
            )
            .await;
        if !admitted {
            tracing::warn!(
                "legacy offline batch was not admitted; its pull is reported incomplete"
            );
            return None;
        }
        Some(batch)
    }

    /// Stops one offline batch and waits until it has fully terminated.
    ///
    /// It first tells the batch to stop, then removes entries of that batch that
    /// are still queued and releases their reservations, then waits for the task
    /// already running it. A body future is owned by the batch runner, so
    /// joining the runner also drops every in-flight transfer (closing its
    /// socket) and releases its transfer slot. When this returns, no body of the
    /// batch can still store or announce an image.
    pub(super) async fn cancel_offline_batch(
        &self,
        session: &Arc<LiveSession>,
        batch: &Arc<OfflineBatch>,
    ) {
        batch.cancel();
        {
            let mut queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let items = std::mem::take(&mut queue.items);
            let mut kept = VecDeque::with_capacity(items.len());
            for item in items {
                if item
                    .batch
                    .as_ref()
                    .is_some_and(|queued| Arc::ptr_eq(queued, batch))
                {
                    queue.reserved_bytes = queue.reserved_bytes.saturating_sub(item.declared_bytes);
                } else {
                    kept.push_back(item);
                }
            }
            queue.items = kept;
        }
        batch.join().await;
    }

    /// Stops one offline batch without waiting for it.
    ///
    /// Used when the pull is dropped (session cancelled) and cannot await. The
    /// running task observes the same signal and performs its own cleanup.
    pub(super) fn cancel_offline_batch_now(
        &self,
        session: &LiveSession,
        batch: &Arc<OfflineBatch>,
    ) {
        batch.cancel();
        let mut queue = session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut kept = VecDeque::with_capacity(queue.items.len());
        let items = std::mem::take(&mut queue.items);
        for item in items {
            if item
                .batch
                .as_ref()
                .is_some_and(|queued| Arc::ptr_eq(queued, batch))
            {
                queue.reserved_bytes = queue.reserved_bytes.saturating_sub(item.declared_bytes);
            } else {
                kept.push_back(item);
            }
        }
        queue.items = kept;
    }

    /// Queues the offline batch entry, waiting for room while the session budget
    /// is full.
    ///
    /// A live descriptor that does not fit is dropped, because the server will
    /// send the same message again on the next connect. An offline batch is not
    /// re-pushed unprompted, so it applies backpressure instead of silently
    /// losing the pull. The wait is bounded and ends with the session; when it
    /// expires the caller reports the batch as incomplete and the next reconnect
    /// retries the whole pull.
    pub(super) async fn enqueue_waiting(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        mut queued: QueuedAttachment,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + OFFLINE_QUEUE_WAIT;
        loop {
            if session.attachments_cancelled() {
                return false;
            }
            match self.enqueue(session, queued) {
                Ok(()) => return true,
                Err(returned) => queued = *returned,
            }
            if tokio::time::Instant::now() >= deadline {
                tracing::warn!("legacy offline image body was not queued within the batch budget");
                return false;
            }
            tokio::time::sleep(OFFLINE_QUEUE_POLL).await;
        }
    }

    /// Starts the active-expiry watchdog if it is not already running.
    ///
    /// A queue with no auth record and no further events would otherwise keep
    /// its transfer keys until something happened to touch it.
    fn arm_expiry(self: &Arc<Self>, session: &Arc<LiveSession>) {
        let epoch = session
            .image_expiry_seq
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
            .max(1);
        {
            let queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if queue.items.is_empty() || session.attachments_cancelled() {
                return;
            }
            if session
                .image_expiry
                .compare_exchange(0, epoch, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
        }
        let session = Arc::clone(session);
        let timeout = self.queue_timeout;
        tokio::spawn(async move {
            expiry_loop(session, timeout, epoch).await;
        });
    }

    /// Starts queued transfers while the session has an auth record and a free
    /// slot. Called when a transfer arrives, when the auth record arrives, and
    /// when a running transfer finishes.
    pub(super) fn start_ready(self: &Arc<Self>, session: &Arc<LiveSession>) {
        if session.attachments_cancelled() {
            return;
        }
        let Some((token, token_kcs)) = auth_snapshot(session) else {
            return;
        };
        loop {
            let Some((queued, counted)) = take_queued(session, self.queue_timeout) else {
                return;
            };
            let batch = queued.batch.clone();
            if let Some(batch) = &batch
                && !batch.admit()
            {
                // The pull gave up while this entry was handed to us: it must
                // not start. Release what the dequeue took from the queue, then
                // finish the handoff so a concurrent join can return.
                if counted {
                    session.attachment_active.fetch_sub(1, Ordering::AcqRel);
                }
                {
                    let mut queue = session
                        .attachment_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    queue.reserved_bytes =
                        queue.reserved_bytes.saturating_sub(queued.declared_bytes);
                }
                batch.finish_run();
                continue;
            }
            let coordinator = Arc::clone(self);
            let session = Arc::clone(session);
            let host = session.host.clone();
            let token = token.clone();
            tokio::spawn(async move {
                coordinator
                    .run(session, queued, counted, host, token, token_kcs)
                    .await;
            });
        }
    }

    /// Runs one queued entry and then offers its slot to the next entry.
    ///
    /// `counted` says whether the entry consumed one of the session's transfer
    /// slots; an offline batch does not, so it never starves the transfers its
    /// own bodies need.
    async fn run(
        self: Arc<Self>,
        session: Arc<LiveSession>,
        queued: QueuedAttachment,
        counted: bool,
        host: String,
        token: Vec<u8>,
        token_kcs: [u8; 16],
    ) {
        let declared_bytes = queued.declared_bytes;
        let batch = queued.batch.clone();
        let QueuedAttachment {
            account,
            #[cfg(test)]
            message_id,
            sink,
            completion,
            kind,
            ..
        } = queued;
        let mut session_cancel = session.image_cancel.subscribe();
        // The batch's own cancellation is cooperative: `fetch_offline` watches
        // it and still sends its final report (`Failed { stored }`) so the pull
        // can distinguish progress-making continuations from no-progress ones.
        // Only a session teardown aborts the future outright.
        if !*session_cancel.borrow() {
            let execute = self.execute(
                session.clone(),
                account,
                #[cfg(test)]
                message_id,
                sink,
                completion,
                kind,
                batch.clone(),
                &host,
                token,
                token_kcs,
            );
            let _ = tokio::select! {
                biased;
                _ = session_cancel.changed() => None,
                _ = execute => Some(()),
            };
        }

        if counted {
            session.attachment_active.fetch_sub(1, Ordering::AcqRel);
        }
        {
            let mut queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.reserved_bytes = queue.reserved_bytes.saturating_sub(declared_bytes);
        }
        if let Some(batch) = batch {
            batch.finish_run();
        }
        self.start_ready(&session);
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute(
        self: &Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
        #[cfg(test)] message_id: String,
        sink: Arc<dyn InboundSink>,
        completion: Option<oneshot::Sender<OfflineBatchReport>>,
        kind: QueuedKind,
        batch: Option<Arc<OfflineBatch>>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
    ) {
        match kind {
            #[cfg(test)]
            QueuedKind::Live(transfers) => {
                self.fetch_live(
                    account, message_id, sink, transfers, host, token, token_kcs, None, &session,
                )
                .await;
            }
            QueuedKind::Offline { expectations } => {
                let Some(batch) = batch else {
                    tracing::warn!("legacy offline batch lost its cancellation handle");
                    return;
                };
                self.fetch_offline(
                    session,
                    account,
                    sink,
                    expectations,
                    host,
                    token,
                    token_kcs,
                    completion,
                    batch,
                )
                .await;
            }
        }
    }
}
