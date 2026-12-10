use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use modern_rtx_legacy_protocol::attachment::{AttachmentKind, validate_basename};
use modern_rtx_legacy_protocol::attachment_transfer::AttachmentTransferMetadata;
use modern_rtx_legacy_protocol::image_fragment::ImageFragmentLimits;
use modern_rtx_legacy_transport::TransportConfig;
use time::OffsetDateTime;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::attachment_fetch::{
    AttachmentFetchError, AttachmentFetchParams, fetch_attachment, fetch_image,
};
use crate::attachment_send::{
    AttachmentSendError, AttachmentSendParams, MAX_IPV4_ADDRESS_TEXT_UNITS, SentAttachment,
    max_upload_sent_bytes, max_upload_sent_frames, send_attachment,
};

use super::{
    AttachmentAnnouncement, BodyOutcome, InboundSink, Inner, LiveSession, MAX_FILE_BYTES,
    MAX_INLINE_IMAGE_BYTES, MAX_OFFLINE_BATCH_ATTEMPTS, MAX_OFFLINE_QUEUE_ATTEMPTS,
    NEXT_DEFERRED_QUEUE_ID, OFFLINE_BATCH_RETRY_BACKOFF, OFFLINE_BODY_RETRY_BACKOFF,
    OFFLINE_QUEUE_POLL, OFFLINE_QUEUE_WAIT, OfflineAttempt, OfflineBatch, OfflineBatchReport,
    OfflineBodyTask, OfflineExpectation, Store, auth_snapshot, join_offline_batch,
    offline_lifetime, prefix8, resolve_host,
};

#[derive(Clone)]
pub(super) struct DeferredLiveAttachment {
    /// Unique per queued descriptor, however often a message is redelivered.
    pub(super) queue_id: u64,
    pub(super) message_id: String,
    pub(super) transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
    pub(super) sink: Arc<dyn InboundSink>,
    pub(super) declared_bytes: usize,
    pub(super) queued_at: tokio::time::Instant,
    /// The binding generation and host that produced this descriptor.
    ///
    /// A descriptor is only fetched while the account still has that same
    /// generation and host, so a stale per-transfer key is never sent to a
    /// different binding.
    pub(super) generation: u64,
    pub(super) host: String,
    /// Distinct sessions this descriptor was attempted on.
    pub(super) sessions_tried: u32,
    /// Failures on the session currently being retried.
    pub(super) same_session_failures: u32,
    /// Identity of the session the last attempt ran on.
    pub(super) last_session: Option<u64>,
}

#[derive(Default)]
pub(super) struct LiveAttachmentBacklog {
    pub(super) items: VecDeque<DeferredLiveAttachment>,
    pub(super) bytes: usize,
    /// Cancels the pump that drains this backlog.
    pub(super) cancel: Option<watch::Sender<bool>>,
    /// The pump task, so an unbind can join it instead of detaching it.
    pub(super) join: Option<JoinHandle<()>>,
}

impl LiveAttachmentBacklog {
    fn pump_running(&self) -> bool {
        self.join.as_ref().is_some_and(|join| !join.is_finished())
    }
}

/// Fetched bytes plus what the store needs to record them.
///
/// Exactly one of `content_type` (an image) and `file_name` (a file) is set.
struct FetchedAttachmentStored {
    bytes: Vec<u8>,
    content_type: Option<String>,
    file_name: Option<String>,
}

/// Waits one retry backoff, returning `true` when the batch was cancelled.
///
/// A pull that gave up must not be delayed by a batch that is about to retry,
/// and the retry must not start after cancellation.
async fn backoff_or_cancel(cancel: &mut watch::Receiver<bool>, backoff: Duration) -> bool {
    if *cancel.borrow() {
        return true;
    }
    tokio::select! {
        biased;
        _ = cancel.changed() => true,
        _ = tokio::time::sleep(backoff) => false,
    }
}

/// Stops and joins one account's deferred-image pump.
pub(super) async fn stop_live_attachment_pump(backlog: LiveAttachmentBacklog) {
    if let Some(cancel) = backlog.cancel {
        let _ = cancel.send(true);
    }
    if let Some(mut join) = backlog.join
        && tokio::time::timeout(Duration::from_secs(2), &mut join)
            .await
            .is_err()
    {
        join.abort();
        let _ = join.await;
    }
}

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
async fn announce_attachment_ready(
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
async fn announce_attachment_with_retry(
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
    let full =
        session.attachment_active.load(Ordering::Acquire) >= MAX_ATTACHMENT_TASKS_PER_SESSION;
    if full {
        let index = queue
            .items
            .iter()
            .position(|item| matches!(item.kind, QueuedKind::Offline { .. }))?;
        let entry = queue.items.remove(index)?;
        // Count the handoff while the queue lock still covers the removal, so a
        // concurrent cancel+join cannot observe zero before the reservation is
        // released.
        if let Some(batch) = &entry.batch {
            batch.note_dequeued();
        }
        return Some((entry, false));
    }
    let entry = queue.items.pop_front()?;
    let counted = matches!(entry.kind, QueuedKind::Live(_));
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

impl Inner {
    /// Retains the inline images of one accepted live message.
    ///
    /// The descriptors are no longer tied to the session that carried them:
    /// the account backlog retries them on the account's current authenticated
    /// session, including a replacement after the original died. The backlog
    /// is bounded per account by count and declared bytes; when it is full the
    /// newest descriptor is dropped with a warning (explicit failure policy).
    pub(super) fn defer_live_attachments(
        self: &Arc<Self>,
        account: &str,
        generation: u64,
        host: &str,
        message_id: &str,
        transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
        sink: Arc<dyn InboundSink>,
    ) {
        if transfers.is_empty() {
            return;
        }
        let declared_bytes = transfers
            .iter()
            .map(|(_, transfer)| transfer.file_size as usize)
            .max()
            .unwrap_or(0)
            .min(MAX_INLINE_IMAGE_BYTES);
        let mut map = self
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.entry(account.to_string()).or_default();
        Self::expire_live_attachments(backlog, account);
        // A redelivery of the same message returns the existing stored row, so
        // the delivery actor queues the descriptor again. Keep one descriptor
        // per (message, binding generation): a newer generation replaces an
        // older one, and a same-or-older redelivery is ignored. Without this a
        // redelivered message would re-arm the retry loop for every copy.
        if let Some(position) = backlog
            .items
            .iter()
            .position(|item| item.message_id == message_id)
        {
            if backlog.items[position].generation >= generation {
                return;
            }
            let stale = backlog.items.remove(position).expect("position exists");
            backlog.bytes = backlog.bytes.saturating_sub(stale.declared_bytes);
        }
        if backlog.items.len() >= MAX_DEFERRED_LIVE_ATTACHMENTS
            || backlog.bytes.saturating_add(declared_bytes) > MAX_DEFERRED_LIVE_ATTACHMENT_BYTES
        {
            tracing::warn!(
                account = %account,
                queued = backlog.items.len(),
                "legacy live image descriptor dropped: the per-account backlog is full"
            );
            return;
        }
        backlog.items.push_back(DeferredLiveAttachment {
            queue_id: NEXT_DEFERRED_QUEUE_ID.fetch_add(1, Ordering::Relaxed),
            message_id: message_id.to_string(),
            transfers,
            sink,
            declared_bytes,
            queued_at: tokio::time::Instant::now(),
            generation,
            host: host.to_string(),
            sessions_tried: 0,
            same_session_failures: 0,
            last_session: None,
        });
        backlog.bytes = backlog.bytes.saturating_add(declared_bytes);
        if !backlog.pump_running() {
            let (cancel, cancel_rx) = watch::channel(false);
            backlog.cancel = Some(cancel);
            backlog.join = Some(self.spawn_live_attachment_pump(account.to_string(), cancel_rx));
        }
    }

    /// Records the outcome of one attempt and enforces both retry bounds.
    ///
    /// `queue_id` identifies the exact descriptor the attempt ran on. Looking it
    /// up by `message_id` would let a redelivered duplicate absorb the counters
    /// of the descriptor that was actually tried, leaving that descriptor's own
    /// retry budget untouched and retrying it forever.
    pub(super) fn record_deferred_outcome(
        &self,
        account: &str,
        queue_id: u64,
        session_id: u64,
        succeeded: bool,
    ) {
        let mut map = self
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(backlog) = map.get_mut(account) else {
            return;
        };
        let Some(position) = backlog
            .items
            .iter()
            .position(|item| item.queue_id == queue_id)
        else {
            return;
        };
        if succeeded {
            let done = backlog.items.remove(position).expect("position exists");
            backlog.bytes = backlog.bytes.saturating_sub(done.declared_bytes);
            return;
        }
        let (sessions_tried, same_session_failures) = {
            let item = &mut backlog.items[position];
            if item.last_session == Some(session_id) {
                item.same_session_failures = item.same_session_failures.saturating_add(1);
            } else {
                // A new connection: this consumes the replacement budget, and
                // the same-session counter starts over for that connection.
                item.last_session = Some(session_id);
                item.sessions_tried = item.sessions_tried.saturating_add(1);
                item.same_session_failures = 1;
            }
            (item.sessions_tried, item.same_session_failures)
        };
        // The same-session cap stops retrying *this* connection, but the
        // descriptor is retained so a replacement session can still fetch it.
        // Only the distinct-session budget (or the TTL) abandons it.
        if sessions_tried >= MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS {
            let failed = backlog.items.remove(position).expect("position exists");
            backlog.bytes = backlog.bytes.saturating_sub(failed.declared_bytes);
            tracing::warn!(
                account = %account,
                message_id = %failed.message_id,
                queue_id,
                sessions_tried,
                same_session_failures,
                "legacy live image descriptor abandoned: its session budget is spent"
            );
        }
    }

    /// Whether a descriptor has exhausted its retries on the given session.
    ///
    /// Such a descriptor is held (not dropped) and the pump waits for a
    /// replacement session or the TTL.
    pub(super) fn deferred_exhausted_for_session(
        item: &DeferredLiveAttachment,
        session_id: u64,
    ) -> bool {
        item.last_session == Some(session_id)
            && item.same_session_failures >= MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES
    }

    /// Waits one retry backoff, returning `true` when the pump was cancelled.
    async fn wait_live_attachment_backoff(cancel: &mut watch::Receiver<bool>) -> bool {
        if *cancel.borrow() {
            return true;
        }
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                let _ = changed;
                true
            }
            _ = tokio::time::sleep(LIVE_ATTACHMENT_RETRY_BACKOFF) => false,
        }
    }

    fn expire_live_attachments(backlog: &mut LiveAttachmentBacklog, account: &str) {
        let mut expired = 0_usize;
        backlog.items.retain(|item| {
            if item.queued_at.elapsed() < LIVE_ATTACHMENT_DEFER_LIFETIME {
                return true;
            }
            tracing::warn!(
                account = %account,
                message_id = %item.message_id,
                "legacy live image descriptor abandoned: it outlived its retry lifetime"
            );
            expired += 1;
            false
        });
        if expired > 0 {
            backlog.bytes = backlog
                .items
                .iter()
                .map(|item| item.declared_bytes)
                .fold(0_usize, usize::saturating_add);
        }
    }

    /// Selects the next descriptor that may run on the current session.
    ///
    /// Only descriptors *older* than the caller's generation snapshot are
    /// dropped: a snapshot taken before a rebind must never delete a
    /// newer-generation backlog that another pump now owns. Descriptors of the
    /// snapshot's own generation whose session budget is spent or whose host no
    /// longer matches are dropped too. Among the rest, the first one that has
    /// *not* exhausted this session's retries is chosen, so one exhausted
    /// descriptor does not block the ones behind it. When every remaining
    /// descriptor is exhausted for this session, `None` is returned and the
    /// pump waits for a replacement (or the TTL).
    pub(super) fn next_deferred(
        &self,
        account: &str,
        generation: u64,
        session: Option<&LiveSession>,
    ) -> Option<DeferredLiveAttachment> {
        let mut map = self
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.get_mut(account)?;
        Self::expire_live_attachments(backlog, account);
        let mut changed = false;
        backlog.items.retain(|item| {
            if item.generation < generation {
                tracing::warn!(
                    account = %account,
                    message_id = %item.message_id,
                    "legacy live image descriptor dropped: the binding generation changed"
                );
                changed = true;
                return false;
            }
            if item.generation == generation
                && item.sessions_tried >= MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS
            {
                tracing::warn!(
                    account = %account,
                    message_id = %item.message_id,
                    "legacy live image descriptor abandoned: its session budget is spent"
                );
                changed = true;
                return false;
            }
            true
        });
        if changed {
            backlog.bytes = backlog
                .items
                .iter()
                .map(|item| item.declared_bytes)
                .fold(0_usize, usize::saturating_add);
        }

        let Some(session) = session else {
            if backlog.items.is_empty() {
                map.remove(account);
            }
            return None;
        };
        let mut changed = false;
        backlog.items.retain(|item| {
            // A newer generation is not this pump's to validate or delete.
            if item.generation == generation && item.host != session.host {
                tracing::warn!(
                    account = %account,
                    message_id = %item.message_id,
                    "legacy live image descriptor dropped: the configured host changed"
                );
                changed = true;
                return false;
            }
            true
        });
        if changed {
            backlog.bytes = backlog
                .items
                .iter()
                .map(|item| item.declared_bytes)
                .fold(0_usize, usize::saturating_add);
        }
        let chosen = backlog
            .items
            .iter()
            .find(|item| {
                item.generation == generation
                    && !Self::deferred_exhausted_for_session(item, session.id)
            })
            .cloned();
        if backlog.items.is_empty() {
            map.remove(account);
        }
        chosen
    }

    pub(super) fn spawn_live_attachment_pump(
        self: &Arc<Self>,
        account: String,
        mut cancel: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let gateway = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                if *cancel.borrow() {
                    break;
                }
                let Some(gateway) = gateway.upgrade() else {
                    break;
                };
                let (current_generation, session) = {
                    let slot = gateway.slot(&account).await;
                    let state = slot.state.lock().await;
                    (state.generation, state.session.clone())
                };
                let session = session.filter(|session| session.is_alive());

                // Selecting drops stale generation/host/expired descriptors and
                // rotates past descriptors exhausted on this session, so one of
                // them never blocks the ones behind it.
                let Some(next) =
                    gateway.next_deferred(&account, current_generation, session.as_deref())
                else {
                    drop(gateway);
                    if Self::wait_live_attachment_backoff(&mut cancel).await {
                        break;
                    }
                    continue;
                };
                let Some(session) = session else {
                    // No live session: wait for a replacement or the TTL.
                    drop(gateway);
                    if Self::wait_live_attachment_backoff(&mut cancel).await {
                        break;
                    }
                    continue;
                };

                // Subscribe before the liveness check so a death that already
                // happened is observed instead of waiting for a change that
                // will never come.
                let mut death = session.death_watch();
                if *death.borrow() || !session.is_alive() {
                    drop(gateway);
                    if Self::wait_live_attachment_backoff(&mut cancel).await {
                        break;
                    }
                    continue;
                }
                let auth = session
                    .auth_record
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref()
                    .map(|record| (record.token.clone(), record.token_kcs));
                let Some((token, token_kcs)) = auth else {
                    // A replacement session has not received its auth record
                    // yet; the supervisor's auth fetch is the trigger.
                    drop(gateway);
                    if Self::wait_live_attachment_backoff(&mut cancel).await {
                        break;
                    }
                    continue;
                };
                let host = session.host.clone();
                let session_id = session.id;
                let mut session_cancel = session.image_cancel.subscribe();
                let outcome = tokio::select! {
                    biased;
                    changed = cancel.changed() => {
                        let _ = changed;
                        break;
                    }
                    changed = death.changed() => {
                        let _ = changed;
                        None
                    }
                    done = gateway.image_coord.fetch_live_deferred(
                        &session,
                        account.clone(),
                        next.message_id.clone(),
                        Arc::clone(&next.sink),
                        next.transfers.clone(),
                        &host,
                        token,
                        token_kcs,
                        &mut session_cancel,
                    ) => Some(done),
                };
                gateway.record_deferred_outcome(
                    &account,
                    next.queue_id,
                    session_id,
                    outcome == Some(true),
                );
                drop(gateway);
                if Self::wait_live_attachment_backoff(&mut cancel).await {
                    break;
                }
            }
        })
    }

    /// Uploads one inline attachment to the configured RTX server over port
    /// 8003.
    ///
    /// Both kinds use the same upload; `max_bytes` is the kind's local bound.
    /// The destination is always `session.host` on the fixed file-service port;
    /// nothing from the request or a chat descriptor is dialled. The receiver
    /// count is `1`, because this gateway only accepts a single recipient per
    /// message.
    pub(super) async fn upload_attachment(
        &self,
        session: &LiveSession,
        file_name_text: &str,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<SentAttachment, AttachmentSendError> {
        let Some((token, token_kcs)) = auth_snapshot(session) else {
            return Err(AttachmentSendError::NoAuthRecord);
        };
        if bytes.is_empty() || bytes.len() > max_bytes {
            return Err(AttachmentSendError::InvalidSize);
        }
        let file_name: Vec<u16> = file_name_text.encode_utf16().collect();
        if file_name.is_empty() || file_name.contains(&0) {
            return Err(AttachmentSendError::InvalidSize);
        }
        // The budget is the transfer's own size, computed from the framing that
        // the upload actually writes: every chunk repeats the whole FID, so a
        // payload-only bound would abort a large transfer mid-way. `None` means
        // the counters cannot represent this transfer, so it is refused here.
        let Some(max_sent_bytes) = max_upload_sent_bytes(
            token.len(),
            bytes.len(),
            file_name.len(),
            0,
            MAX_IPV4_ADDRESS_TEXT_UNITS,
        ) else {
            return Err(AttachmentSendError::InvalidSize);
        };
        let Some(max_sent_frames) = max_upload_sent_frames(bytes.len()) else {
            return Err(AttachmentSendError::InvalidSize);
        };
        let addresses = resolve_host(
            &session.host,
            self.limits.image_port,
            self.limits.connect_timeout,
        )
        .await
        .map_err(|_| AttachmentSendError::NoAddress)?;
        let params = AttachmentSendParams {
            addresses,
            token,
            token_kcs,
            challenge_x: session.opaque_dword,
            challenge_prefix: prefix8(),
            apply_prefix: prefix8(),
            finish_prefix: prefix8(),
            receiver_count: 1,
            file_name,
            owner_text: Vec::new(),
            bytes: bytes.to_vec(),
            transport: TransportConfig {
                max_frame_total: 8192,
                max_received_bytes: 1024 * 1024,
                max_sent_bytes,
                max_received_frames: 64,
                max_sent_frames,
                connect_timeout: Duration::from_secs(5),
                read_timeout: Duration::from_secs(30),
                write_timeout: Duration::from_secs(5),
                overall_timeout: Duration::from_secs(120),
            },
        };
        send_attachment(params).await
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

/// Deferred live images kept for one account across session replacement.
const MAX_DEFERRED_LIVE_ATTACHMENTS: usize = 8;
/// Total declared bytes of deferred live images kept for one account.
const MAX_DEFERRED_LIVE_ATTACHMENT_BYTES: usize = 64 * 1024 * 1024;
/// How many *distinct* sessions a deferred live image may be tried on before it
/// is abandoned with a warning.
///
/// A repeated failure on the same session is counted separately: it does not
/// consume the replacement budget, but it is still bounded so one session that
/// keeps failing cannot retry forever.
pub(super) const MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS: u32 = 3;
/// How many times a deferred live image may fail on the *same* session before
/// it stops retrying it and waits for a replacement.
pub(super) const MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES: u32 = 3;
/// How long a deferred live image may wait for a usable replacement session.
pub(super) const LIVE_ATTACHMENT_DEFER_LIFETIME: Duration = Duration::from_secs(10 * 60);
/// Backoff between attempts when no authenticated replacement session exists.
pub(super) const LIVE_ATTACHMENT_RETRY_BACKOFF: Duration = Duration::from_millis(200);

/// Largest per-fragment payload a 0x0005 body may carry.
const MAX_IMAGE_FRAGMENT_PAYLOAD: usize = 4096;

/// How many image transfers one session may run at once.
pub const MAX_ATTACHMENT_TASKS_PER_SESSION: usize = 2;

/// How many image transfers one session may hold waiting for a slot or for
/// the auth record that authorises the 8003 handshake.
pub const MAX_ATTACHMENT_QUEUE_PER_SESSION: usize = 8;

/// Aggregate declared image bytes one session may hold in flight or queued.
pub const MAX_ATTACHMENT_BYTES_PER_SESSION: usize = 128 * 1024 * 1024;

/// How long a queued transfer may wait before it is dropped.
pub(super) const IMAGE_QUEUE_TIMEOUT: Duration = Duration::from_secs(60);

/// Bounded set of images whose `attachment_ready` announcement was delivered.
#[derive(Default)]
pub(super) struct AnnouncedAttachments {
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

/// One inbound transfer waiting to run.
///
/// It holds the per-transfer `KEY`, so the type has no `Debug`: the lock is
/// short-lived and the entries are dropped on cancellation.
pub(super) struct QueuedAttachment {
    pub(super) account: String,
    pub(super) message_id: String,
    pub(super) sink: Arc<dyn InboundSink>,
    pub(super) declared_bytes: usize,
    pub(super) queued_at: tokio::time::Instant,
    pub(super) origin: QueueOrigin,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum QueueOrigin {
    /// A live chat descriptor.
    ///
    /// The production live path now uses the account's deferred image backlog;
    /// this variant remains for the queue's own transfer fixtures and for the
    /// queue-expiry contract the offline tests exercise.
    #[cfg_attr(not(test), allow(dead_code))]
    Live,
    /// Work derived from an accepted offline pull.
    Offline,
}

/// What a queued entry must do.
pub(super) enum QueuedKind {
    /// Live chat descriptors: fetch each over 8003.
    #[cfg_attr(not(test), allow(dead_code))]
    Live(Vec<(Vec<u16>, AttachmentTransferMetadata)>),
    /// Offline placeholders: retrieve the 8015 index/file, then fetch the
    /// descriptors of the matching records.
    Offline {
        expectations: Vec<OfflineExpectation>,
    },
}

/// How many times a stored image's refresh announcement is retried in place.
///
/// The bytes are already stored, so a retry only re-reads the row and
/// re-publishes the event; it never downloads or stores the image again.
pub(super) const MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS: u32 = 3;

/// Backoff between those announcement retries.
const IMAGE_ANNOUNCE_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// A reserved transfer slot that is released when the body future is dropped.
///
/// An offline body may be cancelled at any await point; the guard makes an
/// aborted future unable to leak one of the session's two slots or its share of
/// the per-session byte budget.
struct ImageSlotGuard {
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
        let offline_lifetime = offline_lifetime(live_timeout);
        let now = tokio::time::Instant::now();
        let mut kept = VecDeque::with_capacity(self.items.len());
        for mut item in self.items.drain(..) {
            let lifetime = match item.origin {
                QueueOrigin::Live => live_timeout,
                QueueOrigin::Offline => offline_lifetime,
            };
            if item.queued_at.elapsed() < lifetime {
                kept.push_back(item);
                continue;
            }
            if item.origin == QueueOrigin::Offline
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
            if matches!(item.origin, QueueOrigin::Offline) {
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
        let offline_lifetime = offline_lifetime(live_timeout);
        self.items
            .iter()
            .map(|item| {
                let lifetime = match item.origin {
                    QueueOrigin::Live => live_timeout,
                    QueueOrigin::Offline => offline_lifetime,
                };
                lifetime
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
                    message_id: String::new(),
                    sink,
                    declared_bytes: declared,
                    queued_at: tokio::time::Instant::now(),
                    origin: QueueOrigin::Offline,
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
        message_id: String,
        sink: Arc<dyn InboundSink>,
        completion: Option<oneshot::Sender<OfflineBatchReport>>,
        kind: QueuedKind,
        batch: Option<Arc<OfflineBatch>>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
    ) {
        match kind {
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

    /// Fetches one deferred live image under the session's shared image budget.
    ///
    /// The deferred path is a live transfer like any other: it waits for one of
    /// the session's [`MAX_ATTACHMENT_TASKS_PER_SESSION`] slots and reserves its
    /// declared bytes against [`MAX_ATTACHMENT_BYTES_PER_SESSION`] before it starts,
    /// so a deferred image cannot evict or overrun a queued transfer. The guard
    /// releases both when the attempt ends, however it ends.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_live_deferred(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: String,
        message_id: String,
        sink: Arc<dyn InboundSink>,
        transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
        cancel: &mut watch::Receiver<bool>,
    ) -> bool {
        let declared = transfers
            .iter()
            .map(|(_, transfer)| transfer.file_size as usize)
            .max()
            .unwrap_or(0)
            .min(MAX_INLINE_IMAGE_BYTES);
        let Some(_slot) = self
            .acquire_attachment_slot(session, declared, cancel)
            .await
        else {
            return false;
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return false;
        }
        tokio::select! {
            biased;
            _ = cancel.changed() => false,
            stored = self.fetch_live(
                account,
                message_id,
                sink,
                transfers,
                host,
                token,
                token_kcs,
                None,
                session,
            ) => stored,
        }
    }

    /// Resolves, fetches and stores one message's live attachment.
    ///
    /// Both kinds run on the same 8003 transfer; only the size bound and the
    /// store call differ. Returns `true` only when the bytes were fetched **and**
    /// the store accepted them; an offline batch uses that to decide whether its
    /// body is complete.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn fetch_live(
        &self,
        account: String,
        message_id: String,
        sink: Arc<dyn InboundSink>,
        transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
        stored: Option<&AtomicUsize>,
        session: &LiveSession,
    ) -> bool {
        // One attachment per message: the first transfer that completes wins.
        for (key, transfer) in transfers {
            let max_bytes = match transfer.kind {
                AttachmentKind::Image => MAX_INLINE_IMAGE_BYTES,
                AttachmentKind::File => MAX_FILE_BYTES,
            };
            if transfer.file_size as usize > max_bytes {
                tracing::debug!(
                    file_size = transfer.file_size,
                    "legacy attachment fetch skipped: declared size exceeds the local limit"
                );
                continue;
            }
            let addresses = match resolve_host(host, self.server_port, self.connect_timeout).await {
                Ok(addresses) => addresses,
                Err(error) => {
                    tracing::debug!(
                        error = %error,
                        "legacy attachment fetch could not resolve the configured server"
                    );
                    continue;
                }
            };
            let addresses_count = addresses.len();
            let key_units = key.len();
            let params = AttachmentFetchParams {
                addresses,
                token: token.clone(),
                token_kcs,
                fid: transfer.fid.clone(),
                file_key: key,
                expected_size: transfer.file_size,
                challenge_x: session.opaque_dword,
                challenge_prefix: prefix8(),
                request_prefix: prefix8(),
                transport: TransportConfig {
                    max_frame_total: 8192,
                    max_received_bytes: max_bytes.saturating_add(1024 * 1024),
                    max_sent_bytes: 1024 * 1024,
                    max_received_frames: 65536,
                    max_sent_frames: 8192,
                    connect_timeout: Duration::from_secs(5),
                    read_timeout: Duration::from_secs(30),
                    write_timeout: Duration::from_secs(5),
                    overall_timeout: Duration::from_secs(120),
                },
                fragment_limits: ImageFragmentLimits {
                    max_frame_total: 8192,
                    max_name_units: 1024,
                    max_payload_bytes: MAX_IMAGE_FRAGMENT_PAYLOAD,
                    max_fragments: 65536,
                    max_image_bytes: max_bytes,
                },
            };
            // An image's media type comes from its magic bytes, so a descriptor
            // cannot label arbitrary bytes `image/*`. A file keeps the sender's
            // display name, reduced to a safe basename.
            let stored_bytes = match transfer.kind {
                AttachmentKind::Image => match fetch_image(params).await {
                    Ok(image) => FetchedAttachmentStored {
                        bytes: image.bytes,
                        content_type: Some(image.content_type.to_string()),
                        file_name: None,
                    },
                    Err(error) => {
                        self.log_attachment_fetch_failure(
                            &account,
                            &message_id,
                            &transfer,
                            &error,
                            addresses_count,
                            key_units,
                            &token,
                            token_kcs,
                            session,
                        );
                        continue;
                    }
                },
                AttachmentKind::File => {
                    let name = match validate_basename(&transfer.file_name)
                        .ok()
                        .and_then(|name| String::from_utf16(name).ok())
                    {
                        Some(name) => name,
                        None => {
                            tracing::warn!(
                                message_id = %message_id,
                                file_name_units = transfer.file_name.len(),
                                "legacy inbound file has an unusable display name; bytes not stored"
                            );
                            continue;
                        }
                    };
                    match fetch_attachment(params).await {
                        Ok(file) => FetchedAttachmentStored {
                            bytes: file.bytes,
                            content_type: None,
                            file_name: Some(name),
                        },
                        Err(error) => {
                            self.log_attachment_fetch_failure(
                                &account,
                                &message_id,
                                &transfer,
                                &error,
                                addresses_count,
                                key_units,
                                &token,
                                token_kcs,
                                session,
                            );
                            continue;
                        }
                    }
                }
            };
            let byte_len = stored_bytes.bytes.len();
            let stored_result = match (&stored_bytes.content_type, &stored_bytes.file_name) {
                (Some(content_type), _) => {
                    self.store
                        .save_message_image(
                            &message_id,
                            content_type,
                            &stored_bytes.bytes,
                            OffsetDateTime::now_utc(),
                        )
                        .await
                }
                (None, Some(file_name)) => {
                    self.store
                        .save_message_file(
                            &message_id,
                            file_name,
                            &stored_bytes.bytes,
                            OffsetDateTime::now_utc(),
                        )
                        .await
                }
                (None, None) => Ok(()),
            };
            match stored_result {
                Ok(()) => {
                    // Count the store at the moment it happened, so a later
                    // cancellation of this future cannot hide the progress it
                    // already made from the pull.
                    if let Some(stored) = stored {
                        stored.fetch_add(1, Ordering::AcqRel);
                    }
                    tracing::debug!(
                        byte_len,
                        kind = transfer.kind.element(),
                        "legacy attachment stored for an inbound message"
                    );
                    let delivered =
                        announce_attachment_with_retry(session, &sink, &account, &message_id).await;
                    // A store whose announcement did not reach a client is not a
                    // completed body: the batch retries it, and the retry finds
                    // the stored row and re-announces it without fetching the
                    // bytes again.
                    return delivered;
                }
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        kind = transfer.kind.element(),
                        "legacy attachment bytes could not be stored"
                    );
                    return false;
                }
            }
        }
        false
    }

    /// Logs a failed 8003 fetch with shape-only fields.
    ///
    /// Nothing here carries the token, the transfer key, a nonce, a frame body
    /// or any received byte.
    #[allow(clippy::too_many_arguments)]
    fn log_attachment_fetch_failure(
        &self,
        account: &str,
        message_id: &str,
        transfer: &AttachmentTransferMetadata,
        error: &AttachmentFetchError,
        addresses_count: usize,
        key_units: usize,
        token: &[u8],
        token_kcs: [u8; 16],
        session: &LiveSession,
    ) {
        // Shape-only diagnostics, at the default level: the next live test must
        // be able to tell a handshake failure from a request or fragment failure
        // without a debug build.
        tracing::info!(
            account = %account,
            message_id = %message_id,
            kind = transfer.kind.element(),
            stage = error.stage(),
            error = %error,
            addresses = addresses_count,
            token_bytes = token.len(),
            token_kcs_bytes = token_kcs.len(),
            fid_units = transfer.fid.len(),
            key_units = key_units,
            expected_size = transfer.file_size,
            challenge_x_zero = session.opaque_dword == 0,
            "legacy attachment fetch did not complete"
        );
    }

    /// Retrieves the 8015 index and file, joins each record to its index entry
    /// by `(MsgID, CreateTime)` (never by `MsgID` alone), then fetches every
    /// matched image over 8003 and waits for each body to reach the store.
    ///
    /// The bodies run inside this task, never as detached tasks, so cancelling
    /// the batch (or this future being dropped) closes their sockets and
    /// releases their slots instead of leaving a late store behind.
    ///
    /// # Bounded retry policy
    ///
    /// One batch is attempted at most [`MAX_OFFLINE_BATCH_ATTEMPTS`] times.
    /// A download failure retries the whole download after
    /// [`OFFLINE_BATCH_RETRY_BACKOFF`]; a body that did not persist retries only
    /// **its own** expectation after [`OFFLINE_BODY_RETRY_BACKOFF`], so a
    /// success is never fetched twice and a timed-out body is dropped (and its
    /// socket closed) before the retry starts. An ambiguous or absent index entry
    /// is a permanent refusal: it is counted, never retried, and never guessed.
    /// Exhausting the attempts reports [`OfflineBatchReport::Failed`] and
    /// increments the session's failure counter, so a pull never mistakes
    /// admission for success.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_offline(
        self: &Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
        sink: Arc<dyn InboundSink>,
        expectations: Vec<OfflineExpectation>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
        completion: Option<oneshot::Sender<OfflineBatchReport>>,
        batch: Arc<OfflineBatch>,
    ) {
        let mut cancel = batch.receiver();
        let mut attempt = 0_u32;
        let mut pending = expectations;
        let mut refused = 0_usize;
        let report = loop {
            let stored = batch.stored.load(Ordering::Acquire);
            if *cancel.borrow() || session.attachments_cancelled() {
                break OfflineBatchReport::Failed { stored };
            }
            let mut once_cancel = cancel.clone();
            let outcome = tokio::select! {
                biased;
                _ = cancel.changed() => None,
                outcome = self.fetch_offline_once(
                    &session,
                    &account,
                    &sink,
                    &pending,
                    host,
                    &token,
                    token_kcs,
                    &mut once_cancel,
                    &batch.stored,
                ) => Some(outcome),
            };
            let Some(outcome) = outcome else {
                break OfflineBatchReport::Failed {
                    stored: batch.stored.load(Ordering::Acquire),
                };
            };
            match outcome {
                OfflineAttempt::Done {
                    refused: refused_now,
                    failed,
                } => {
                    refused += refused_now;
                    let stored = batch.stored.load(Ordering::Acquire);
                    if failed.is_empty() {
                        break OfflineBatchReport::Done { refused, stored };
                    }
                    if attempt + 1 >= MAX_OFFLINE_BATCH_ATTEMPTS {
                        session.offline_failures.fetch_add(1, Ordering::AcqRel);
                        tracing::warn!(
                            attempts = attempt + 1,
                            failed = failed.len(),
                            "legacy offline bodies were not persisted after the bounded retries"
                        );
                        break OfflineBatchReport::Failed { stored };
                    }
                    attempt += 1;
                    tracing::debug!(
                        attempt,
                        failed = failed.len(),
                        "legacy offline bodies did not persist; only those are retried"
                    );
                    if backoff_or_cancel(&mut cancel, OFFLINE_BODY_RETRY_BACKOFF).await {
                        break OfflineBatchReport::Failed {
                            stored: batch.stored.load(Ordering::Acquire),
                        };
                    }
                    pending = failed;
                }
                OfflineAttempt::Aborted => {
                    break OfflineBatchReport::Failed {
                        stored: batch.stored.load(Ordering::Acquire),
                    };
                }
                OfflineAttempt::Transient if attempt + 1 < MAX_OFFLINE_BATCH_ATTEMPTS => {
                    attempt += 1;
                    tracing::debug!(
                        attempt,
                        "legacy offline batch hit a transient failure; it is retried"
                    );
                    if backoff_or_cancel(&mut cancel, OFFLINE_BATCH_RETRY_BACKOFF).await {
                        break OfflineBatchReport::Failed {
                            stored: batch.stored.load(Ordering::Acquire),
                        };
                    }
                }
                OfflineAttempt::Transient => {
                    session.offline_failures.fetch_add(1, Ordering::AcqRel);
                    tracing::warn!(
                        attempts = attempt + 1,
                        "legacy offline batch failed after its bounded retries"
                    );
                    break OfflineBatchReport::Failed {
                        stored: batch.stored.load(Ordering::Acquire),
                    };
                }
            }
        };
        if let Some(completion) = completion {
            let _ = completion.send(report);
        }
    }

    /// Runs one matched body over 8003 inside the batch task.
    ///
    /// The transfer slot is released by [`ImageSlotGuard`] even when the future
    /// is dropped at a timeout, so a cancelled body cannot leak a slot. A body
    /// cancelled while fetching drops the transfer future, which closes its
    /// socket before any store or announcement can happen.
    #[allow(clippy::too_many_arguments)]
    async fn run_offline_body(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        task: &OfflineBodyTask,
        sink: &Arc<dyn InboundSink>,
        host: &str,
        token: &[u8],
        token_kcs: [u8; 16],
        mut cancel: watch::Receiver<bool>,
        stored: &AtomicUsize,
    ) -> BodyOutcome {
        let declared = task
            .transfers
            .iter()
            .map(|(_, transfer)| transfer.file_size as usize)
            .max()
            .unwrap_or(0)
            .min(MAX_INLINE_IMAGE_BYTES);
        let Some(_slot) = self
            .acquire_attachment_slot(session, declared, &mut cancel)
            .await
        else {
            return BodyOutcome::Failed;
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return BodyOutcome::Failed;
        }
        let fetch = self.fetch_live(
            account.to_string(),
            task.expectation.stored_message_id.clone(),
            Arc::clone(sink),
            task.transfers.clone(),
            host,
            token.to_vec(),
            token_kcs,
            Some(stored),
            session,
        );
        tokio::select! {
            biased;
            _ = cancel.changed() => BodyOutcome::Failed,
            stored = fetch => {
                if stored { BodyOutcome::Stored } else { BodyOutcome::Failed }
            }
        }
    }

    /// Waits for one of the session's transfer slots, cancellation-aware.
    ///
    /// The wait is bounded by the caller's body deadline and ends with the
    /// session or the batch, so an offline body never pins another transfer's
    /// slot or waits forever behind two stalled live transfers.
    async fn acquire_attachment_slot(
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

    /// One attempt of [`Self::fetch_offline`].
    ///
    /// A download failure is `Transient` and fetches nothing, so a retry is safe.
    /// Per-slice problems are permanent refusals. Images already in the store are
    /// skipped, so a partial earlier pull keeps its progress. Bodies run here, at
    /// most [`MAX_ATTACHMENT_TASKS_PER_SESSION`] at a time, each with its **own**
    /// [`ImageCoordinator::body_timeout`] budget, so a slow chunk cannot starve a
    /// later image. The ones that did not persist are returned for a bounded
    /// retry; a timed-out body is dropped in place (closing its socket and
    /// releasing its slot and bytes) **before** the retry, so one message never
    /// has two transfers in flight.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_offline_once(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        sink: &Arc<dyn InboundSink>,
        expectations: &[OfflineExpectation],
        host: &str,
        token: &[u8],
        token_kcs: [u8; 16],
        cancel: &mut watch::Receiver<bool>,
        stored: &AtomicUsize,
    ) -> OfflineAttempt {
        let addresses = match resolve_host(host, self.offline_port, self.connect_timeout).await {
            Ok(addresses) => addresses,
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    "legacy offline image fetch could not resolve the configured server"
                );
                return OfflineAttempt::Transient;
            }
        };
        let transport = TransportConfig {
            max_frame_total: 8192,
            max_received_bytes: crate::offline_fetch::MAX_OFFLINE_FILE_BYTES + 1024 * 1024,
            max_sent_bytes: 1024 * 1024,
            max_received_frames: usize::try_from(crate::offline_fetch::MAX_OFFLINE_BLOCKS)
                .unwrap_or(usize::MAX)
                .saturating_add(16),
            max_sent_frames: usize::try_from(crate::offline_fetch::MAX_OFFLINE_BLOCKS)
                .unwrap_or(usize::MAX)
                .saturating_add(16),
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(5),
            overall_timeout: Duration::from_secs(120),
        };
        let params = crate::offline_fetch::OfflineFetchParams {
            addresses,
            token: token.to_vec(),
            token_kcs,
            challenge_x: session.opaque_dword,
            challenge_prefix: prefix8(),
            request_prefix: prefix8(),
            transport,
            limits: crate::offline_fetch::OfflineFetchLimits::default(),
        };
        let index_name = format!(
            "{account}{}",
            modern_rtx_legacy_protocol::offline_service::OFFLINE_INDEX_SUFFIX
        );
        let index = match crate::offline_fetch::fetch_offline_file_bytes(
            &params,
            modern_rtx_legacy_protocol::offline_service::OFFLINE_CATEGORY_INDEX,
            &index_name,
            modern_rtx_legacy_protocol::offline_index::MAX_OFFLINE_INDEX_BYTES,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::debug!(error = %error, "legacy offline index fetch did not complete");
                return OfflineAttempt::Transient;
            }
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return OfflineAttempt::Aborted;
        }
        let entries = match modern_rtx_legacy_protocol::offline_index::parse_offline_index(&index) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::debug!(error = %error, "legacy offline index could not be parsed");
                return OfflineAttempt::Transient;
            }
        };

        // A body that is already stored is not fetched again: a previous pull
        // may have persisted it before its report budget ran out. Skipping it
        // preserves that progress across reconnects instead of restarting the
        // whole batch, and it is bounded by the pull's record budget.
        //
        // The store write precedes the announcement, so a batch cancelled while
        // announcing leaves a persisted image whose event never reached a
        // client. Re-announcing a stored image the session has not announced yet
        // recovers that case without transferring the bytes again.
        let mut active: Vec<OfflineExpectation> = Vec::with_capacity(expectations.len());
        let mut skipped = 0_usize;
        for expectation in expectations {
            match self
                .store
                .message_image(&expectation.stored_message_id)
                .await
            {
                Ok(Some(_)) => {
                    skipped += 1;
                    if !announce_attachment_ready(
                        session,
                        sink,
                        account,
                        &expectation.stored_message_id,
                    )
                    .await
                    {
                        tracing::debug!(
                            "a stored offline image could not be re-announced; the batch retries"
                        );
                        return OfflineAttempt::Transient;
                    }
                }
                _ => active.push(expectation.clone()),
            }
        }
        if skipped > 0 {
            tracing::debug!(
                skipped,
                "legacy offline images already stored; they are skipped"
            );
        }
        if active.is_empty() {
            return OfflineAttempt::Done {
                refused: 0,
                failed: Vec::new(),
            };
        }

        // Join each port-8000 record to one index entry. The join key is the
        // thread id plus the record's own `CreateTime`; the title and the
        // receiver fields only narrow a set that is still ambiguous. A record
        // that stays ambiguous is refused: choosing would be a guess.
        let (matched, mut refused) = join_offline_batch(&entries, &active);
        if refused > 0 {
            tracing::debug!(
                refused,
                "legacy offline records could not be matched unambiguously; they are refused"
            );
        }
        if matched.is_empty() {
            tracing::debug!(
                records = entries.len(),
                "legacy offline index has no matching message id"
            );
            return OfflineAttempt::Done {
                refused,
                failed: Vec::new(),
            };
        }

        let file_name = format!(
            "{account}{}",
            modern_rtx_legacy_protocol::offline_service::OFFLINE_FILE_SUFFIX
        );
        let file = match crate::offline_fetch::fetch_offline_file_bytes(
            &params,
            modern_rtx_legacy_protocol::offline_service::OFFLINE_CATEGORY_FILE,
            &file_name,
            crate::offline_fetch::MAX_OFFLINE_FILE_BYTES,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::debug!(error = %error, "legacy offline file fetch did not complete");
                return OfflineAttempt::Transient;
            }
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return OfflineAttempt::Aborted;
        }

        let mut tasks: Vec<OfflineBodyTask> = Vec::new();
        for (expectation, entry) in matched {
            let Some(end) = entry.end().ok().and_then(|end| usize::try_from(end).ok()) else {
                tracing::debug!("legacy offline index range overflows this host");
                refused += 1;
                continue;
            };
            let start = match usize::try_from(entry.addr) {
                Ok(start) => start,
                Err(_) => {
                    refused += 1;
                    continue;
                }
            };
            let Some(slice) = file.get(start..end) else {
                tracing::debug!("legacy offline index range is outside the file");
                refused += 1;
                continue;
            };
            let inflated = match crate::offline_fetch::inflate_offline_slice(
                slice,
                crate::offline_fetch::MAX_OFFLINE_INFLATED_BYTES,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    tracing::debug!(error = %error, "legacy offline slice did not inflate");
                    refused += 1;
                    continue;
                }
            };
            let attachments = match crate::offline_fetch::offline_attachments(&inflated) {
                Ok(attachments) => attachments,
                Err(error) => {
                    tracing::debug!(error = %error, "legacy offline slice has no image element");
                    refused += 1;
                    continue;
                }
            };
            let mut transfers = Vec::new();
            for attachment in &attachments {
                if attachment.key.is_empty() {
                    continue;
                }
                match AttachmentTransferMetadata::try_from(attachment) {
                    Ok(transfer) => transfers.push((attachment.key.clone(), transfer)),
                    Err(error) => {
                        tracing::debug!(error = %error, "legacy offline image descriptor is unusable");
                    }
                }
            }
            if transfers.is_empty() {
                refused += 1;
                continue;
            }
            tasks.push(OfflineBodyTask {
                expectation: expectation.clone(),
                transfers,
            });
        }

        // Fetch the bodies at most `MAX_ATTACHMENT_TASKS_PER_SESSION` at a time.
        // Each body gets its **own** `body_timeout` budget, measured when its
        // chunk starts: a slow transfer in one chunk can never consume the budget
        // of a later image, so a batch larger than the concurrency limit still
        // makes progress. Dropping a timed-out future closes its socket and
        // releases its slot before the next chunk (or the retry) starts.
        let mut failed = Vec::new();
        let mut cursor = 0_usize;
        while cursor < tasks.len() {
            if *cancel.borrow() || session.attachments_cancelled() {
                return OfflineAttempt::Aborted;
            }
            let end = (cursor + MAX_ATTACHMENT_TASKS_PER_SESSION).min(tasks.len());
            let chunk = &tasks[cursor..end];
            let mut outcomes = Vec::with_capacity(chunk.len());
            if chunk.len() == 1 {
                let outcome = tokio::time::timeout(
                    self.body_timeout,
                    self.run_offline_body(
                        session,
                        account,
                        &chunk[0],
                        sink,
                        host,
                        token,
                        token_kcs,
                        cancel.clone(),
                        stored,
                    ),
                )
                .await
                .unwrap_or(BodyOutcome::Failed);
                outcomes.push(outcome);
            } else {
                let first = tokio::time::timeout(
                    self.body_timeout,
                    self.run_offline_body(
                        session,
                        account,
                        &chunk[0],
                        sink,
                        host,
                        token,
                        token_kcs,
                        cancel.clone(),
                        stored,
                    ),
                );
                let second = tokio::time::timeout(
                    self.body_timeout,
                    self.run_offline_body(
                        session,
                        account,
                        &chunk[1],
                        sink,
                        host,
                        token,
                        token_kcs,
                        cancel.clone(),
                        stored,
                    ),
                );
                let (first, second) = tokio::join!(first, second);
                outcomes.push(first.unwrap_or(BodyOutcome::Failed));
                outcomes.push(second.unwrap_or(BodyOutcome::Failed));
            }
            for (task, outcome) in chunk.iter().zip(outcomes) {
                if outcome != BodyOutcome::Stored {
                    failed.push(task.expectation.clone());
                }
            }
            cursor = end;
        }
        OfflineAttempt::Done { refused, failed }
    }
}
