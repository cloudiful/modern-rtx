use super::super::{
    InboundSink, Inner, LiveSession, MAX_INLINE_IMAGE_BYTES, NEXT_DEFERRED_QUEUE_ID,
};
use super::ImageCoordinator;
use modern_rtx_legacy_protocol::attachment_transfer::AttachmentTransferMetadata;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[derive(Clone)]
pub(in crate::gateway) struct DeferredLiveAttachment {
    /// Unique per queued descriptor, however often a message is redelivered.
    pub(in crate::gateway) queue_id: u64,
    pub(in crate::gateway) message_id: String,
    pub(in crate::gateway) transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
    pub(in crate::gateway) sink: Arc<dyn InboundSink>,
    pub(in crate::gateway) declared_bytes: usize,
    pub(in crate::gateway) queued_at: tokio::time::Instant,
    /// The binding generation and host that produced this descriptor.
    ///
    /// A descriptor is only fetched while the account still has that same
    /// generation and host, so a stale per-transfer key is never sent to a
    /// different binding.
    pub(in crate::gateway) generation: u64,
    pub(in crate::gateway) host: String,
    /// Distinct sessions this descriptor was attempted on.
    pub(in crate::gateway) sessions_tried: u32,
    /// Failures on the session currently being retried.
    pub(in crate::gateway) same_session_failures: u32,
    /// Identity of the session the last attempt ran on.
    pub(in crate::gateway) last_session: Option<u64>,
}

#[derive(Default)]
pub(in crate::gateway) struct LiveAttachmentBacklog {
    pub(in crate::gateway) items: VecDeque<DeferredLiveAttachment>,
    pub(in crate::gateway) bytes: usize,
    /// Cancels the pump that drains this backlog.
    pub(in crate::gateway) cancel: Option<watch::Sender<bool>>,
    /// The pump task, so an unbind can join it instead of detaching it.
    pub(in crate::gateway) join: Option<JoinHandle<()>>,
}

impl LiveAttachmentBacklog {
    fn pump_running(&self) -> bool {
        self.join.as_ref().is_some_and(|join| !join.is_finished())
    }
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
pub(in crate::gateway) const MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS: u32 = 3;
/// How many times a deferred live image may fail on the *same* session before
/// it stops retrying it and waits for a replacement.
pub(in crate::gateway) const MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES: u32 = 3;
/// How long a deferred live image may wait for a usable replacement session.
pub(in crate::gateway) const LIVE_ATTACHMENT_DEFER_LIFETIME: Duration =
    Duration::from_secs(10 * 60);
/// Backoff between attempts when no authenticated replacement session exists.
pub(in crate::gateway) const LIVE_ATTACHMENT_RETRY_BACKOFF: Duration = Duration::from_millis(200);

/// Stops and joins one account's deferred-image pump.
pub(in crate::gateway) async fn stop_live_attachment_pump(backlog: LiveAttachmentBacklog) {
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

impl Inner {
    /// Retains the inline images of one accepted live message.
    ///
    /// The descriptors are no longer tied to the session that carried them:
    /// the account backlog retries them on the account's current authenticated
    /// session, including a replacement after the original died. The backlog
    /// is bounded per account by count and declared bytes; when it is full the
    /// newest descriptor is dropped with a warning (explicit failure policy).
    pub(in crate::gateway) fn defer_live_attachments(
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
    pub(in crate::gateway) fn record_deferred_outcome(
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
    pub(in crate::gateway) fn deferred_exhausted_for_session(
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
    pub(in crate::gateway) fn next_deferred(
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

    pub(in crate::gateway) fn spawn_live_attachment_pump(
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
}

impl ImageCoordinator {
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
}
