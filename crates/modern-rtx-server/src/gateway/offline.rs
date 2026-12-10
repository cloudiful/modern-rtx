use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use modern_rtx_legacy_protocol::attachment_transfer::AttachmentTransferMetadata;
use modern_rtx_legacy_protocol::message_c00::MessageC00Header;
use modern_rtx_legacy_protocol::offline_record::{
    MAX_OFFLINE_FIELD_BYTES, MAX_OFFLINE_RECORD_BYTES, OFFMSG_COUNT_COMMAND, OFFMSG_INDEX_COMMAND,
    OFFMSG_MODULE_CLASS, OfflineRecordLimits, parse_offline_record, scan_offline_count,
};
use modern_rtx_legacy_server::module_rpc::{
    ModuleRequestFields, build_module_request_body, build_module_request_frame,
};
use time::OffsetDateTime;
use tokio::sync::{oneshot, watch};
use tracing::warn;

use super::{
    ImageCoordinator, InboundMessage, InboundMessageId, Inner, LiveSession, OUTBOUND_BYTE0,
    OUTBOUND_BYTE3, OUTBOUND_BYTE4, RunnerHandle, entropy_for, write_frame,
};

/// The default window of one offline-message pull.
pub const DEFAULT_OFFLINE_PULL_TIMEOUT: Duration = Duration::from_secs(4);

/// The module's server-side GUID, the receiver token every offline query uses.
///
/// It was observed on the wire; nothing derives it.
pub const OFFMSG_MODULE_GUID: &str = "{4708038A-6184-4446-BCE9-BB1AD83D9329}";

/// How many fetched records one pull accepts, however large the count is.
const MAX_OFFLINE_PULL_RECORDS: usize = 256;

/// How many replayed records one pull may read on top of its distinct budget.
///
/// The server's count can include a record it then hands out twice; such a
/// replay must not consume the distinct-record budget, but it must not let the
/// read run unbounded either.
const MAX_OFFLINE_PULL_DUPLICATES: usize = 64;

/// How long a pull waits for the batch it admitted to report.
///
/// Covers the batch's queue wait plus its bounded download and body attempts; a
/// session that ends earlier cancels the batch and the wait ends with it. A
/// batch that outlives this bound is **cancelled and joined** — its running
/// bodies are dropped (sockets closed), its queue entry and reservations are
/// released — before the pull reports the batch incomplete. No body can store or
/// announce an image after that join.
const OFFLINE_BATCH_REPORT_TIMEOUT: Duration = Duration::from_secs(600);

/// How many frames one pull buffers before the receive loop drops them.
const OFFLINE_PULL_CHANNEL_CAPACITY: usize = 256;

/// How long an offline batch may wait for a free queue slot.
///
/// Backpressure, not loss: the batch waits for room instead of dropping an
/// accepted pull. A session that is torn down ends the wait immediately. The
/// budget only stops a pathological session from pinning a dispatch loop
/// forever; when it expires the batch is reported incomplete and the next
/// reconnect retries it.
pub(super) const OFFLINE_QUEUE_WAIT: Duration = Duration::from_secs(300);

/// How often a waiting offline batch rechecks the queue.
pub(super) const OFFLINE_QUEUE_POLL: Duration = Duration::from_millis(25);

/// What one attempt of an offline batch produced.
///
/// A download failure is `Transient`: nothing was fetched, so a retry is safe. A
/// per-slice problem is a permanent `refused` record. A body that was fetched but
/// did not reach the store is returned in `failed`, so only those expectations
/// are retried.
#[derive(Debug)]
pub(super) enum OfflineAttempt {
    /// The index and file were read. `refused` records could not be matched or
    /// had no usable image descriptor; `failed` bodies did not persist. The
    /// batch's `stored` counter records the bodies this attempt did persist.
    Done {
        refused: usize,
        failed: Vec<OfflineExpectation>,
    },
    /// The index or file could not be obtained; nothing was queued.
    Transient,
    /// The session ended or the queue never made room.
    Aborted,
}

/// How often one offline batch is attempted before it reports failure.
pub(super) const MAX_OFFLINE_BATCH_ATTEMPTS: u32 = 3;

/// How long to wait between two attempts of one offline batch.
pub(super) const OFFLINE_BATCH_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// How long to wait between two attempts to retrieve one body.
pub(super) const OFFLINE_BODY_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// How long one batch waits for all of its bodies to persist.
///
/// A body is one 8003 transfer with bounded transport timeouts (120 s); a body
/// that outlives this bound is dropped (closing its socket) and its expectation
/// is retried. This only bounds a pathological session.
pub(super) const OFFLINE_BODY_TIMEOUT: Duration = Duration::from_secs(600);

/// How many times a live queue timeout an accepted offline entry may wait.
///
/// An offline entry that never leaves the queue (no auth record, or both
/// transfer slots stalled) is retried after this factor, up to
/// [`MAX_OFFLINE_QUEUE_ATTEMPTS`] times, so a late auth record still starts it.
/// Once the attempts are spent its reservation is released and its batch
/// reports `Failed`; a later auth record therefore cannot resurrect it.
const OFFLINE_QUEUE_LIFETIME_FACTOR: u32 = 4;

/// How often a missing-auth offline batch may be retried after its queue
/// lifetime expired.
///
/// The retry keeps the same reservation and completion channel: only the clock
/// restarts. It is bounded so a session that is connected but never receives an
/// auth record cannot hold a queue slot forever.
pub(super) const MAX_OFFLINE_QUEUE_ATTEMPTS: u32 = 3;

/// Whether one queued body stored its image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyOutcome {
    /// The image was fetched and written to the store.
    Stored,
    /// The fetch or the store failed.
    Failed,
}

/// What one detached offline batch reports to the pull that queued it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OfflineBatchReport {
    /// Every matched body was fetched **and** persisted.
    ///
    /// `refused` counts records the index could not match unambiguously (or at
    /// all): choosing one would be a guess, and retrying cannot change a
    /// permanent refusal.
    Done { refused: usize, stored: usize },
    /// A body or a download survived the bounded retries, the batch lifetime
    /// expired, or the session ended. `stored` is how many bodies this batch did
    /// persist before it stopped. The pull must not claim success.
    Failed { stored: usize },
}

/// Cancellation and termination of one offline batch.
///
/// The pull holds one of these, so a batch that outlives its report budget is
/// not merely abandoned: the pull cancels it and waits until the task that runs
/// it has released its slot and its reservation. A batch never spawns detached
/// body tasks, so cancelling the one runner also cancels every body it is
/// fetching and closes their sockets.
pub(super) struct OfflineBatch {
    cancel: watch::Sender<bool>,
    state: std::sync::Mutex<BatchState>,
    /// Bodies this batch newly persisted, including ones stored by a future the
    /// batch dropped when it was cancelled.
    ///
    /// The counter lives on the batch, not in a transfer future, so a cancelled
    /// body cannot hide the progress it already made: the pull reads this to
    /// distinguish a progress-making continuation from a no-progress retry.
    pub(super) stored: AtomicUsize,
    /// Wakes a joiner when a running task finishes.
    finished: tokio::sync::Notify,
}

#[derive(Default)]
struct BatchState {
    cancelled: bool,
    /// Runs that own a dequeued entry and have not finished.
    ///
    /// It is incremented **under the queue lock** as soon as an entry of this
    /// batch leaves the queue, so a concurrent `cancel` + `join` cannot observe
    /// zero while a dequeued entry still holds a reservation. The runner (or the
    /// rejected-admission path) decrements it only after the reservation and the
    /// slot are released.
    scheduled: usize,
}

impl OfflineBatch {
    pub(super) fn new() -> Self {
        Self {
            cancel: watch::channel(false).0,
            state: std::sync::Mutex::new(BatchState::default()),
            stored: AtomicUsize::new(0),
            finished: tokio::sync::Notify::new(),
        }
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cancelled
    }

    /// A receiver body transfers watch so they stop when the batch is cancelled.
    pub(super) fn receiver(&self) -> watch::Receiver<bool> {
        self.cancel.subscribe()
    }

    /// Declares that one entry of this batch was taken out of the queue.
    ///
    /// The caller must call [`Self::finish_run`] once after it has released the
    /// entry's reservation and slot, whether it started a runner or dropped the
    /// entry because the batch was cancelled.
    pub(super) fn note_dequeued(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.scheduled += 1;
    }

    /// Whether the batch may still start a dequeued entry.
    pub(super) fn admit(&self) -> bool {
        !self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cancelled
    }

    /// Marks one dequeued entry fully released and wakes the joiner.
    pub(super) fn finish_run(&self) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.scheduled = state.scheduled.saturating_sub(1);
        }
        self.finished.notify_one();
    }

    /// Tells the batch and every body it runs to stop.
    ///
    /// `send_replace` retains the value even when no task has subscribed yet, so
    /// a cancellation that lands between the dequeue and the runner's first poll
    /// is not lost: the runner sees it when it subscribes.
    pub(super) fn cancel(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.cancelled = true;
        drop(state);
        self.cancel.send_replace(true);
    }

    /// Waits until every dequeued entry of this batch has released its work.
    ///
    /// Together with [`Self::cancel`] this is the join that keeps a timed-out
    /// pull honest: when it returns, every runner has released its transfer slot
    /// and its queue reservation, and no body can still reach the store.
    pub(super) async fn join(&self) {
        loop {
            let notified = self.finished.notified();
            if self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .scheduled
                == 0
            {
                return;
            }
            notified.await;
        }
    }
}

/// Cancels the batch it owns when the pull is dropped.
///
/// A pull future can be dropped when its session is cancelled, so it cannot
/// always await the join. The lease still signals cancellation synchronously so
/// the running batch stops and cleans up instead of storing an image after the
/// pull is gone. The normal path disarms it and joins explicitly.
struct BatchLease {
    coordinator: Arc<ImageCoordinator>,
    session: Arc<LiveSession>,
    batch: Arc<OfflineBatch>,
    armed: bool,
}

impl BatchLease {
    fn new(
        coordinator: &Arc<ImageCoordinator>,
        session: &Arc<LiveSession>,
        batch: &Arc<OfflineBatch>,
    ) -> Self {
        Self {
            coordinator: Arc::clone(coordinator),
            session: Arc::clone(session),
            batch: Arc::clone(batch),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for BatchLease {
    fn drop(&mut self) {
        if self.armed {
            self.coordinator
                .cancel_offline_batch_now(&self.session, &self.batch);
        }
    }
}

/// One pull's record phase result.
struct OfflineRecordBatch {
    count: u32,
    delivered: usize,
    duplicates: usize,
    expectations: Vec<OfflineExpectation>,
}

/// One offline record that needs its body retrieved.
///
/// The 8015 index is matched on the fields both channels carry: `MsgID` (the
/// shared thread id), the trailing `CreateTime`, and — only to narrow a still
/// ambiguous set — the title, the sender and the receiver list. A record whose
/// index entries stay ambiguous is skipped rather than guessed.
#[derive(Debug, Clone)]
pub(super) struct OfflineExpectation {
    /// The port-8000 record's `MsgID`.
    pub(super) offline_msg_id: String,
    /// The port-8000 record's trailing `CreateTime`, when it carried one.
    pub(super) create_time: Option<u32>,
    /// The record's title.
    pub(super) title: String,
    /// The peer's RTX account name.
    pub(super) sender: String,
    /// The record's whole receiver list.
    pub(super) receivers: String,
    /// The row the record was stored as, so the fetched image attaches to it.
    pub(super) stored_message_id: String,
}

impl OfflineExpectation {
    /// Borrows the fields the index matcher joins on.
    fn match_key(&self) -> modern_rtx_legacy_protocol::offline_correlation::OfflineMatchKey<'_> {
        modern_rtx_legacy_protocol::offline_correlation::OfflineMatchKey {
            msg_id: &self.offline_msg_id,
            create_time: self.create_time,
            title: &self.title,
            sender: &self.sender,
            receivers: &self.receivers,
        }
    }
}

/// One matched record whose image still has to be fetched over 8003.
pub(super) struct OfflineBodyTask {
    pub(super) expectation: OfflineExpectation,
    pub(super) transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
}

/// Tracks the record identities one pull has already accepted.
///
/// The server's count may include a record it then hands out twice; a replay is
/// the same message, so it neither consumes the distinct-record budget nor
/// produces a second body expectation.
#[derive(Debug, Default)]
pub(super) struct OfflinePullIdentities {
    seen: std::collections::BTreeSet<(String, Option<u32>, String)>,
    pub(super) duplicates: usize,
}

impl OfflinePullIdentities {
    /// Whether this pull already stored the record.
    pub(super) fn contains(&self, msg_id: &str, create_time: Option<u32>, title: &str) -> bool {
        self.seen
            .contains(&(msg_id.to_string(), create_time, title.to_string()))
    }

    /// Marks a record this pull stored.
    ///
    /// It is called **after** the store accepted the row, so a record whose
    /// first store failed is still eligible when the server replays it later in
    /// the same pull.
    pub(super) fn record(&mut self, msg_id: &str, create_time: Option<u32>, title: &str) {
        self.seen
            .insert((msg_id.to_string(), create_time, title.to_string()));
    }

    /// Counts one replayed record that was not stored again.
    pub(super) fn duplicate(&mut self) {
        self.duplicates += 1;
    }
}

/// The bounded queue lifetime of accepted offline work.
pub(super) fn offline_lifetime(live_timeout: Duration) -> Duration {
    live_timeout.saturating_mul(OFFLINE_QUEUE_LIFETIME_FACTOR)
}

/// Timings for one offline pull and the continuations it may run in place.
///
/// The pull's report budget, its wait for the shared record collector and the
/// continuation policy are injectable so a test can exercise a real report
/// timeout, real collector contention and a real continuation without waiting
/// for production windows.
#[derive(Debug, Clone, Copy)]
pub(super) struct OfflinePullTuning {
    /// How long one pull waits for its image batch to report.
    pub(super) report_timeout: Duration,
    /// How long the whole record phase may run while holding the collector.
    ///
    /// This covers the count/index queries **and** every sink/store delivery, so
    /// a stuck sink or storage backend cannot pin the collector (and block the
    /// FIFO queue) forever. On expiry the guard is dropped and the next queued
    /// account proceeds.
    pub(super) record_timeout: Duration,
    /// Consecutive record-phase timeouts a pull retries on the same session.
    ///
    /// The phase is idempotent (records are re-delivered and deduplicated), so a
    /// transiently stuck sink/store is retried in place. If the timeout dropped
    /// a frame write, the transport is poisoned and the session is not reused;
    /// the retry then waits for the supervisor's reconnect.
    pub(super) record_retry_limit: usize,
    /// How many pulls may queue for the one global record collector.
    ///
    /// Admission is FIFO and time does not evict a waiter; this is the bound.
    /// A pull arriving when the queue is full reports [`OfflinePullError::Busy`]
    /// and retries, so a burst cannot grow the queue without limit.
    pub(super) collector_queue_limit: usize,
    /// Poll interval for the rare direct holder that bypassed the fair queue.
    pub(super) collector_poll: Duration,
    /// Consecutive `Busy` results a pull may report before it stops.
    ///
    /// Contention is **not** a failing body: it has its own budget so a busy
    /// collector cannot consume the no-progress retries meant for images that
    /// can never be stored.
    pub(super) collector_retry_limit: usize,
    /// Cumulative newly persisted bodies a pull may keep continuing for.
    ///
    /// A progress-making continuation (one that stored at least one body) is
    /// allowed while the running total stays under this cap. It is a **work**
    /// budget, not an attempt count, so a large batch finishes over several
    /// continuations, but the total work one session may spend is bounded.
    pub(super) continuation_work_limit: usize,
    /// Consecutive continuations that stored **nothing** before a pull stops.
    ///
    /// This separates a permanently failing body from a slow one: a failing
    /// batch is retried only this many times, then the pull stops until the next
    /// reconnect instead of spinning forever.
    pub(super) continuation_no_progress_limit: usize,
    /// Backoff before a continuation, cancellable with the session.
    pub(super) continuation_backoff: Duration,
}

impl Default for OfflinePullTuning {
    fn default() -> Self {
        Self {
            report_timeout: OFFLINE_BATCH_REPORT_TIMEOUT,
            record_timeout: Duration::from_secs(60),
            record_retry_limit: 3,
            collector_queue_limit: 16,
            collector_poll: Duration::from_millis(25),
            collector_retry_limit: 8,
            continuation_work_limit: MAX_OFFLINE_PULL_RECORDS,
            continuation_no_progress_limit: 3,
            continuation_backoff: Duration::from_secs(1),
        }
    }
}

/// The collector of one running offline-message pull.
///
/// The receive loop tees a copy of every inbound frame of the pull's account
/// into the channel; the frame itself continues through the normal path, so a
/// live chat message that arrives during the pull is still stored and
/// announced.
pub(super) struct OfflineCollector {
    /// The account the pull runs for.
    pub(super) account: String,
    /// The tee the receive loop writes into.
    frames: tokio::sync::mpsc::Sender<Vec<u8>>,
}

/// Releases the offline-pull slot when the pull ends, however it ends.
///
/// The slot is cleared on drop, so a completed pull, a timeout and a cancelled
/// task all leave the next session able to pull.
pub(super) struct OfflineSlotGuard {
    inner: Arc<Inner>,
    /// The admission queue this holder must wake on release.
    ///
    /// The custom `drop` clears the collector slot first, so the next waiter
    /// always finds it free.
    admission: Option<Arc<OfflineAdmission>>,
}

impl Drop for OfflineSlotGuard {
    fn drop(&mut self) {
        let mut slot = self
            .inner
            .offline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = None;
        if let Some(admission) = &self.admission {
            admission.notify_one();
        }
    }
}

/// FIFO admission to the one global offline collector.
///
/// A waiter registers a ticket once and keeps it while it waits, so later
/// arrivals cannot overtake it; the collector slot is handed from ticket to
/// ticket in order. The number of queued tickets is bounded, which is the
/// admission bound: a burst beyond it is told to retry (`Busy`) instead of
/// waiting. Time does not evict a healthy waiter, because the holder's record
/// phase is itself bounded by the session's protocol windows and a cancelled
/// holder still releases its ticket.
pub(super) struct OfflineAdmission {
    pub(super) state: std::sync::Mutex<AdmissionState>,
    notify: tokio::sync::Notify,
}

pub(super) struct AdmissionState {
    pub(super) queue: VecDeque<u64>,
    next: u64,
}

impl OfflineAdmission {
    pub(super) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(AdmissionState {
                queue: VecDeque::new(),
                next: 0,
            }),
            notify: tokio::sync::Notify::new(),
        }
    }

    /// Registers a ticket, or `None` when the queue is already full.
    fn register(self: &Arc<Self>, limit: usize) -> Option<AdmissionTicket> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.queue.len() >= limit {
            return None;
        }
        let id = state.next;
        state.next += 1;
        state.queue.push_back(id);
        Some(AdmissionTicket {
            admission: Arc::clone(self),
            id,
            armed: true,
        })
    }

    fn is_front(&self, id: u64) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .queue
            .front()
            .is_some_and(|front| *front == id)
    }

    /// Drops one ticket; when it was the front, wakes the next waiter.
    fn remove(&self, id: u64) {
        let was_front = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let was_front = state.queue.front().is_some_and(|front| *front == id);
            state.queue.retain(|ticket| *ticket != id);
            was_front
        };
        if was_front {
            self.notify.notify_one();
        }
    }

    /// Grants the front ticket and wakes the next waiter.
    fn grant(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.queue.pop_front();
        drop(state);
        self.notify.notify_one();
    }

    fn notify_one(&self) {
        self.notify.notify_one();
    }
}

/// One waiter's place in the collector admission queue.
struct AdmissionTicket {
    admission: Arc<OfflineAdmission>,
    id: u64,
    /// Whether dropping the ticket must release its queue place.
    armed: bool,
}

impl AdmissionTicket {
    fn is_front(&self) -> bool {
        self.admission.is_front(self.id)
    }

    /// Transfers ownership of the front place to the collector guard.
    fn grant(&mut self) {
        self.armed = false;
        self.admission.grant();
    }
}

impl Drop for AdmissionTicket {
    fn drop(&mut self) {
        if self.armed {
            self.admission.remove(self.id);
        }
    }
}

/// Why one offline-message pull could not complete.
///
/// No variant carries a key, a message id, an account name or message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflinePullError {
    /// The session ended before or during the pull.
    NoSession,
    /// The record phase (count, index or a sink/store delivery) outlived its
    /// whole-phase budget.
    ///
    /// The collector guard is dropped before this is returned, so the next
    /// queued account proceeds. The phase is idempotent, so the pull loop
    /// retries it on the same session within its record budget — unless the
    /// timeout dropped a frame write, in which case the transport is poisoned
    /// and the session is not reused (the supervisor reconnects).
    RecordTimeout,
    /// A query could not be encoded.
    NotEncodable,
    /// Writing a query failed.
    Write,
    /// The count query was not answered inside its window.
    CountTimeout,
    /// The fetch produced no record inside its window.
    FetchTimeout,
    /// The fetch read records but could not finish them: a row was not stored,
    /// or an offline body never got a queue slot before the batch budget ended.
    ///
    /// `stored` is how many image bodies this attempt newly persisted, so a
    /// caller can tell a progress-making continuation from a no-progress retry.
    /// The caller must not present a partial pull as complete.
    Incomplete { stored: usize },
    /// Another account's pull holds the one global record collector for longer
    /// than the bounded wait.
    ///
    /// This is retryable: the caller has not pulled anything yet and must not
    /// treat the attempt as a completed pull.
    Busy,
}

impl core::fmt::Display for OfflinePullError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSession => f.write_str("the session ended during the offline pull"),
            Self::RecordTimeout => f.write_str("the offline record phase outlived its budget"),
            Self::NotEncodable => f.write_str("the offline query could not be encoded"),
            Self::Write => f.write_str("the offline query could not be written"),
            Self::CountTimeout => f.write_str("the offline count query was not answered"),
            Self::FetchTimeout => f.write_str("the offline fetch produced no record"),
            Self::Incomplete { .. } => f.write_str("the offline pull did not finish every record"),
            Self::Busy => f.write_str("another account's pull holds the offline record collector"),
        }
    }
}

impl std::error::Error for OfflinePullError {}

/// Joins one batch of expectations to one parsed index without guessing.
///
/// Returns the unique matches and the number of records refused permanently:
/// an ambiguous or absent index entry is not retried, because the same index
/// would refuse it again. Only a failed download is transient.
pub(super) fn join_offline_batch<'a>(
    entries: &'a [modern_rtx_legacy_protocol::offline_index::OfflineIndexEntry],
    expectations: &'a [OfflineExpectation],
) -> (
    Vec<(
        &'a OfflineExpectation,
        &'a modern_rtx_legacy_protocol::offline_index::OfflineIndexEntry,
    )>,
    usize,
) {
    use modern_rtx_legacy_protocol::offline_correlation::{OfflineIndexMatcher, OfflineMatch};

    let mut matcher = OfflineIndexMatcher::new(entries);
    let mut matched = Vec::new();
    let mut refused = 0_usize;
    for expectation in expectations {
        match matcher.match_record(&expectation.match_key()) {
            OfflineMatch::Unique(entry) => matched.push((expectation, entry)),
            OfflineMatch::Ambiguous | OfflineMatch::NotFound => refused += 1,
        }
    }
    (matched, refused)
}

impl Inner {
    /// Takes the one global offline collector for a pull.
    ///
    /// Returns `None` when another account's pull still owns it. The guard is
    /// dropped as soon as the records are collected, so the slow image phase of
    /// one pull never blocks another account's record phase.
    pub(super) fn take_offline_collector(
        self: &Arc<Self>,
        account: &str,
        frames: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Option<OfflineSlotGuard> {
        let mut slot = self
            .offline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.is_some() {
            return None;
        }
        *slot = Some(OfflineCollector {
            account: account.to_string(),
            frames,
        });
        Some(OfflineSlotGuard {
            inner: Arc::clone(self),
            admission: Some(Arc::clone(&self.offline_admission)),
        })
    }

    /// Waits for the one global offline collector in fair, bounded admission.
    ///
    /// A waiter registers one FIFO ticket and keeps it for the whole wait, so a
    /// later arrival queues behind it and never overtakes it. Time does not drop
    /// a healthy ticket: the holder's record phase is bounded by the session's
    /// protocol windows and releases the slot (and wakes the next waiter) even
    /// when cancelled. The **bound** is the queue length: a burst beyond
    /// [`OfflinePullTuning::collector_queue_limit`] gets `None`, which the caller
    /// reports as retryable [`OfflinePullError::Busy`]. Dropping this future
    /// (cancellation or session death) removes the ticket and wakes the next.
    pub(super) async fn await_offline_collector(
        self: &Arc<Self>,
        session: &LiveSession,
        account: &str,
        frames: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Option<OfflineSlotGuard> {
        let mut ticket = self
            .offline_admission
            .register(self.offline_pull.collector_queue_limit)?;
        let poll = self
            .offline_pull
            .collector_poll
            .max(Duration::from_millis(1));
        loop {
            if !session.is_alive() {
                return None;
            }
            if ticket.is_front()
                && let Some(mut guard) = self.take_offline_collector(account, frames.clone())
            {
                ticket.grant();
                guard.admission = Some(Arc::clone(&self.offline_admission));
                return Some(guard);
            }
            tokio::select! {
                biased;
                _ = self.offline_admission.notify.notified() => {}
                // Only a direct (non-queued) holder needs this safety poll.
                _ = tokio::time::sleep(poll) => {}
            }
        }
    }

    /// Starts one offline-message pull for a freshly ready session.
    ///
    /// The pull task is stopped with the session, exactly like the heartbeat:
    /// it is spawned when a session becomes readable — the same point the
    /// heartbeat starts — and again for the session a reconnect establishes.
    pub(super) fn spawn_offline_pull(
        self: &Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
    ) -> RunnerHandle {
        let (cancel, cancel_rx) = watch::channel(false);
        let inner = Arc::clone(self);
        let handle = tokio::spawn(async move {
            inner.offline_pull_loop(session, account, cancel_rx).await;
        });
        RunnerHandle { cancel, handle }
    }

    /// Runs one pull, then continues an incomplete one on the same session.
    ///
    /// A batch that outlives its report budget is cancelled and joined by
    /// [`Self::pull_offline`], which returns [`OfflinePullError::Incomplete`]
    /// carrying how many bodies that attempt persisted. Instead of waiting for
    /// the next reconnect, the loop re-pulls on the same connected session:
    /// records are re-delivered idempotently and images a previous attempt
    /// already stored are skipped, so each continuation makes progress.
    ///
    /// Two separate budgets bound the loop, because a slow batch and a
    /// permanently failing one need different answers:
    ///
    /// - a continuation that stored at least one body is **progress**, allowed
    ///   while the cumulative newly stored work stays under
    ///   [`OfflinePullTuning::continuation_work_limit`];
    /// - a continuation that stored nothing is a **no-progress** retry, allowed
    ///   only [`OfflinePullTuning::continuation_no_progress_limit`] times in a
    ///   row, so a body that can never be stored stops instead of spinning.
    ///
    /// [`OfflinePullError::Busy`] is retryable collector contention. It has its
    /// own bounded budget, separate from the image no-progress budget: normal
    /// contention must not consume the retries meant for a body that can never
    /// be stored. Every wait is cancellable with the session.
    ///
    /// Any other failure is contained here: it logs one warning with the error
    /// kind only — no key, message id, account name or message text — and the
    /// session keeps serving.
    async fn offline_pull_loop(
        self: Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
        mut cancel: watch::Receiver<bool>,
    ) {
        if !self.limits.offline_pull {
            return;
        }
        let mut work_done = 0_usize;
        let mut no_progress = 0_usize;
        let mut busy_retries = 0_usize;
        let mut record_retries = 0_usize;
        loop {
            let pull = self.pull_offline(&session, &account);
            tokio::pin!(pull);
            let result = tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return;
                    }
                    pull.await
                }
                result = &mut pull => result,
            };
            let stored = match result {
                Ok(()) => return,
                Err(OfflinePullError::Incomplete { stored }) if session.is_alive() => {
                    busy_retries = 0;
                    record_retries = 0;
                    if stored > 0 {
                        work_done = work_done.saturating_add(stored);
                        no_progress = 0;
                        if work_done >= self.offline_pull.continuation_work_limit {
                            tracing::debug!(
                                stored = work_done,
                                "legacy offline-message pull reached its continuation work budget"
                            );
                            return;
                        }
                    } else {
                        no_progress += 1;
                        if no_progress >= self.offline_pull.continuation_no_progress_limit {
                            warn!(
                                attempts = no_progress,
                                "legacy offline-message pull stored nothing across its retries; it stops until the next reconnect"
                            );
                            return;
                        }
                    }
                    stored
                }
                Err(OfflinePullError::RecordTimeout) if session.is_alive() => {
                    record_retries += 1;
                    if record_retries >= self.offline_pull.record_retry_limit {
                        warn!(
                            attempts = record_retries,
                            "legacy offline-message record phase kept timing out; it stops until the next reconnect"
                        );
                        return;
                    }
                    0
                }
                Err(OfflinePullError::Busy) if session.is_alive() => {
                    busy_retries += 1;
                    if busy_retries >= self.offline_pull.collector_retry_limit {
                        warn!(
                            attempts = busy_retries,
                            "legacy offline-message pull could not take the record collector; it stops until the next reconnect"
                        );
                        return;
                    }
                    0
                }
                Err(error) => {
                    warn!(
                        account = %account,
                        error = %error,
                        "legacy offline-message pull failed"
                    );
                    return;
                }
            };
            tracing::debug!(
                stored,
                work_done,
                no_progress,
                "legacy offline-message pull was incomplete; it continues on the same session"
            );
            let wait = self.offline_pull.continuation_backoff;
            tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// Asks how many messages are queued, fetches them and hands each to the
    /// inbound sink.
    ///
    /// # Offline images
    ///
    /// `GET_OFFMSG_INDEX_3` records carry a title only; an image record's title
    /// is the server-generated `<图片: …>` placeholder, with no `FID`, `KEY`,
    /// `FileSize` or server address. The body — which carries the `<Img>`
    /// descriptor — is downloaded from port 8015 (`cmd 3`/`cmd 4`) and inflated,
    /// then each matched index slice is handed to the ordinary 8003 fetch.
    ///
    /// # Identity
    ///
    /// The record's `MsgID` is an offline-session (thread) id, not a message id:
    /// every message queued in one session shares it, and `CreateTime` has
    /// one-second resolution. The stored key therefore includes the record's
    /// own `CreateTime` **and** its title, so two messages of one thread become
    /// two rows while a repeated pull of the same record stays idempotent. A
    /// record with the same id, second and title remains indistinguishable from
    /// the wire fields and is deduplicated; that residual ambiguity is a
    /// documented limitation, not a correlation guess.
    ///
    /// # Completion
    ///
    /// A record's identity is marked only after the sink stored it (or returned
    /// the row of an identical earlier delivery), so a record whose first store
    /// failed is retried when the server replays it inside the same pull. A
    /// replayed record that was stored neither consumes the distinct-record
    /// budget nor produces a second body. Admission of the body batch is **not**
    /// success: the batch fetches every body over 8003, waits for the store to
    /// accept each one, retries only the bodies that did not persist (bounded),
    /// treats an ambiguous or absent index entry as a permanent refusal, and the
    /// pull returns [`OfflinePullError::Incomplete { stored }`] whenever a body
    /// is missing; `stored` says how many bodies this attempt persisted. The pull
    /// loop then continues on the same connected session (bounded by
    /// [`OfflinePullTuning::continuation_work_limit`] while progress is made and
    /// [`OfflinePullTuning::continuation_no_progress_limit`] otherwise); the next
    /// attempt skips images this one already stored, so a batch larger than one
    /// report window still makes progress without waiting for a reconnect.
    ///
    /// The global 8000 collector is released as soon as the records are read, so
    /// the slow image phase of one account never blocks another account's pull.
    /// A pull that cannot take the collector waits its turn in a bounded,
    /// cancellation-aware FIFO queue; if it is still held it returns
    /// [`OfflinePullError::Busy`] (retryable) rather than pretending to have
    /// pulled.
    ///
    /// The query and the fetch are ordinary module requests on the live
    /// session; the replies arrive as `0x0c01` frames the receive loop tees to
    /// this pull. Nothing is deleted: the server keeps its copy, so a pull can
    /// be repeated after every reconnect without consuming anything.
    async fn pull_offline(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
    ) -> Result<(), OfflinePullError> {
        if !session.is_alive() {
            return Err(OfflinePullError::NoSession);
        }
        let (frames_tx, frames_rx) =
            tokio::sync::mpsc::channel::<Vec<u8>>(OFFLINE_PULL_CHANNEL_CAPACITY);
        let Some(guard) = self
            .await_offline_collector(session, account, frames_tx)
            .await
        else {
            if !session.is_alive() {
                return Err(OfflinePullError::NoSession);
            }
            return Err(OfflinePullError::Busy);
        };

        let records = match tokio::time::timeout(
            self.offline_pull.record_timeout,
            self.collect_offline_records(session, account, guard, frames_rx),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => return Err(OfflinePullError::RecordTimeout),
        };
        let count = records.count;
        let delivered = records.delivered;
        let duplicates = records.duplicates;
        let expectations = records.expectations;
        if count == 0 {
            return Ok(());
        }

        if delivered == 0 {
            return Err(OfflinePullError::FetchTimeout);
        }

        // Admission is not success: wait for the batch's own outcome so a
        // transient download failure is reported as an incomplete pull instead
        // of a completed one. A batch that outlives this budget is cancelled and
        // joined, so it cannot still store or announce an image afterwards.
        let mut refused = 0_usize;
        if !expectations.is_empty()
            && let Some(sink) = self.sink.get()
        {
            let (completion, report) = oneshot::channel();
            let Some(batch) = self
                .image_coord
                .enqueue_offline(
                    session,
                    account,
                    expectations,
                    Arc::clone(sink),
                    Some(completion),
                )
                .await
            else {
                return Err(OfflinePullError::Incomplete { stored: 0 });
            };
            let mut lease = BatchLease::new(&self.image_coord, session, &batch);
            let report = report;
            tokio::pin!(report);
            match tokio::time::timeout(self.offline_pull.report_timeout, report.as_mut()).await {
                Ok(Ok(OfflineBatchReport::Done { refused: count, .. })) => {
                    lease.disarm();
                    refused = count;
                }
                Ok(Ok(OfflineBatchReport::Failed {
                    stored: body_stored,
                })) => {
                    lease.disarm();
                    self.image_coord.cancel_offline_batch(session, &batch).await;
                    return Err(OfflinePullError::Incomplete {
                        stored: body_stored,
                    });
                }
                Ok(Err(_)) => {
                    lease.disarm();
                    self.image_coord.cancel_offline_batch(session, &batch).await;
                    return Err(OfflinePullError::Incomplete { stored: 0 });
                }
                Err(_) => {
                    // The report budget expired while bodies were still running.
                    // Cancel and join, then read the final report the batch still
                    // sends: it carries how many bodies this attempt persisted,
                    // which is what tells the continuation whether it made
                    // progress or is retrying a permanently failing body.
                    lease.disarm();
                    self.image_coord.cancel_offline_batch(session, &batch).await;
                    let stored = match report.await {
                        Ok(OfflineBatchReport::Done { stored, .. }) => stored,
                        Ok(OfflineBatchReport::Failed { stored }) => stored,
                        Err(_) => 0,
                    };
                    return Err(OfflinePullError::Incomplete { stored });
                }
            }
        }

        // The server can report more queued records than it hands out; keep the
        // observed numbers visible without another probe. No content is logged.
        tracing::debug!(
            count = count,
            delivered = delivered,
            duplicates = duplicates,
            refused = refused,
            "legacy offline-message pull finished"
        );
        Ok(())
    }

    /// One pull's record phase: the count and every matched record, read while
    /// holding the global collector.
    ///
    /// The caller bounds this phase with [`OfflinePullTuning::record_timeout`].
    /// Returning or being dropped releases the collector (the guard is owned
    /// here), so a stuck sink or store cannot keep the next queued account
    /// waiting.
    async fn collect_offline_records(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        guard: OfflineSlotGuard,
        mut frames_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> Result<OfflineRecordBatch, OfflinePullError> {
        let _guard = guard;
        let window = self
            .limits
            .offline_pull_timeout
            .max(Duration::from_millis(50));
        self.send_offline_command(session, account, OFFMSG_COUNT_COMMAND)
            .await?;

        let count_deadline = tokio::time::Instant::now() + window;
        let count = self
            .await_offline_count(session, &mut frames_rx, count_deadline)
            .await?;
        if count == 0 {
            return Ok(OfflineRecordBatch {
                count,
                delivered: 0,
                duplicates: 0,
                expectations: Vec::new(),
            });
        }
        let expected = usize::try_from(count)
            .unwrap_or(usize::MAX)
            .min(MAX_OFFLINE_PULL_RECORDS);

        self.send_offline_command(session, account, OFFMSG_INDEX_COMMAND)
            .await?;

        let limits = OfflineRecordLimits {
            max_body_bytes: MAX_OFFLINE_RECORD_BYTES,
            max_field_bytes: MAX_OFFLINE_FIELD_BYTES,
        };
        let deadline = tokio::time::Instant::now() + window;
        let mut delivered = 0_usize;
        let mut identities = OfflinePullIdentities::default();
        let mut expectations = Vec::new();
        // Duplicates must not consume the distinct-record budget (the server's
        // count may include a replayed record), but they must not extend the
        // read forever either.
        let frame_budget = expected.saturating_add(MAX_OFFLINE_PULL_DUPLICATES);
        let mut frames_read = 0_usize;
        while delivered < expected && frames_read < frame_budget {
            frames_read += 1;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let bytes = match tokio::time::timeout(remaining, frames_rx.recv()).await {
                Ok(Some(bytes)) => bytes,
                _ => break,
            };
            let Some(plaintext) = self.decrypt_c01_plaintext(session, &bytes) else {
                continue;
            };
            let Ok(record) = parse_offline_record(&plaintext, account, &limits) else {
                // A count document and any non-record reply land here; they
                // are not records and are simply skipped.
                continue;
            };
            if record.sender == account {
                // A record whose receiver list names only the owner has no
                // peer to attribute the message to.
                continue;
            }
            // One identity is one message: a record replayed inside the same
            // pull is not a second message, does not consume the budget and
            // must not produce a second body expectation. The identity is only
            // marked after a successful store below, so a record whose store
            // failed is retried when the server replays it.
            if identities.contains(&record.msg_id, record.create_time, &record.title) {
                identities.duplicate();
                continue;
            }
            let needs_offline_body =
                record.title.starts_with("<图片:") || record.title.starts_with("<文件:");
            if needs_offline_body {
                // `GET_OFFMSG_INDEX_3` carries only this placeholder, never the
                // `<Img>` descriptor. The body is retrieved from port 8015 and
                // joined to its index entry by the record's `MsgID` plus its
                // own `CreateTime`; the placeholder title only narrows.
                tracing::debug!(
                    "legacy offline record is an image/file placeholder; its body is queued"
                );
            }
            let Some(sink) = self.sink.get() else {
                warn!("legacy offline-message pull has no sink; the record is dropped");
                break;
            };
            let offline_msg_id = record.msg_id;
            let create_time = record.create_time;
            let title = record.title;
            let sender = record.sender;
            let receivers = record.receivers;
            // The stored identity is per message, not per thread: the same
            // `MsgID` names every message of one offline session, and
            // `CreateTime` has one-second resolution, so the key also carries
            // the record's title. Two messages of one thread therefore produce
            // two rows while a repeated delivery still deduplicates. Only a
            // record with the same id, second and title is indistinguishable.
            let stored = sink
                .deliver_inbound(InboundMessage {
                    account_id: account.to_string(),
                    peer: sender.clone(),
                    text: title.clone(),
                    message_id: InboundMessageId::Offline {
                        msg_id: offline_msg_id.clone(),
                        create_time,
                        title: title.clone(),
                    },
                    prefix: None,
                })
                .await;
            let Some(stored_message_id) = stored else {
                // A row that could not be written is not a delivered record:
                // counting it would stop the pull early and hide the loss. Its
                // identity stays unmarked, so a replay in this pull retries it.
                tracing::warn!("legacy offline record could not be stored");
                continue;
            };
            identities.record(&offline_msg_id, create_time, &title);
            if needs_offline_body {
                expectations.push(OfflineExpectation {
                    offline_msg_id,
                    create_time,
                    title,
                    sender,
                    receivers,
                    stored_message_id,
                });
            }
            delivered += 1;
        }

        Ok(OfflineRecordBatch {
            count,
            delivered,
            duplicates: identities.duplicates,
            expectations,
        })
    }

    /// Waits for the count query's reply and reads its `Count` item.
    async fn await_offline_count(
        &self,
        session: &LiveSession,
        frames: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
        deadline: tokio::time::Instant,
    ) -> Result<u32, OfflinePullError> {
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(OfflinePullError::CountTimeout);
            }
            let bytes = match tokio::time::timeout(remaining, frames.recv()).await {
                Ok(Some(bytes)) => bytes,
                _ => return Err(OfflinePullError::CountTimeout),
            };
            let Some(plaintext) = self.decrypt_c01_plaintext(session, &bytes) else {
                continue;
            };
            if let Some(count) = scan_offline_count(&plaintext) {
                return Ok(count);
            }
        }
    }

    /// Writes one `Tencent.RTX.OffMsgModule` command on the session.
    async fn send_offline_command(
        &self,
        session: &LiveSession,
        account: &str,
        command: &str,
    ) -> Result<(), OfflinePullError> {
        let fields = ModuleRequestFields {
            module: OFFMSG_MODULE_CLASS,
            account,
            receivers: OFFMSG_MODULE_GUID,
            command,
            unix_seconds: u32::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0),
            opaque_recipient_byte: 0,
            extra_items: &[],
        };
        let (plaintext, _property) =
            build_module_request_body(&fields).map_err(|_| OfflinePullError::NotEncodable)?;
        let entropy = entropy_for(plaintext.len()).map_err(|_| OfflinePullError::NotEncodable)?;

        let mut writer = session.writer.lock().await;
        if !session.is_alive() {
            return Err(OfflinePullError::NoSession);
        }
        let sequence = session.next_sequence.fetch_add(1, Ordering::SeqCst);
        let header = MessageC00Header {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            sequence,
            client_dword_5ebc: session.opaque_dword,
        };
        let built = build_module_request_frame(&fields, &header, &session.message_key, &entropy)
            .map_err(|_| OfflinePullError::NotEncodable)?;
        write_frame(session, &mut writer, &built.frame, None)
            .await
            .map_err(|_| OfflinePullError::Write)
    }

    /// Copies one inbound frame into the running offline pull, if there is one.
    ///
    /// Like the probe tee it is best effort and never blocks the receive loop,
    /// and the frame still takes the normal path: a chat frame that arrives
    /// during the pull window is delivered as a message.
    pub(super) fn tee_to_offline(&self, account: &str, bytes: &[u8]) {
        let slot = self
            .offline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(collector) = slot.as_ref() else {
            return;
        };
        if collector.account != account {
            return;
        }
        let _ = collector.frames.try_send(bytes.to_vec());
    }
}
