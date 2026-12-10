use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use modern_rtx_protocol::{DirectoryEntry, DirectoryResponse, DirectoryStatus};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::ApiError;
use crate::gateway::{DirectoryDownload, DirectorySyncError};
use crate::store::{
    DirectoryFailureCode, DirectoryStatusRecord, DirectorySyncState, MAX_DIRECTORY_ENTRY_PAGE,
};

use super::binding::{AccountBinding, BindingCoordinator};
use super::{AppState, ServerEvent};

/// In-memory coordination of one account's directory syncs.
///
/// `syncing` is never persisted: a restart cannot leave a status stuck on
/// `syncing`, and an aborted task releases its entry, so a later authenticated
/// request starts a fresh attempt.
///
/// Every attempt is keyed by a [`DirectoryLifecycle`], never by a bare epoch.
/// One wire transfer runs at a time, but it belongs to exactly one lifecycle: a
/// newer lifecycle that arrives while an older transfer is still in flight is
/// queued and handed over when that transfer ends, so a sign-out followed by a
/// new sign-in cannot leave the new session without a sync. An attempt that is
/// older than the active one is refused instead of queued — handing the wire to
/// a task that exits at once would only blink the `syncing` overlay. The
/// cooldown is scoped to the lifecycle that started, and a stale task only ever
/// releases its own claim.
#[derive(Default)]
pub(super) struct DirectorySyncCoordinator {
    accounts: std::sync::Mutex<HashMap<String, DirectoryAccountSync>>,
}

/// Never-reused identity of the lifecycle an attempt was started for.
///
/// The numeric receive epoch alone is not an identity: a reclaimed coordinator
/// entry is recreated with a fresh [`AccountBinding`] whose epoch starts over, so
/// the same number can describe two different sessions. Pairing the instance
/// identity with the epoch gives a total order that matches creation order:
/// a newer binding always compares greater, and within one binding a later
/// activation always compares greater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct DirectoryLifecycle {
    /// Identity of the binding instance that owns the epoch.
    pub(super) binding: u64,
    /// Activation epoch inside that binding.
    pub(super) epoch: u64,
}

/// One account's in-memory directory-sync state.
#[derive(Default)]
struct DirectoryAccountSync {
    /// The lifecycle whose attempt is using the wire, if any.
    active: Option<DirectoryLifecycle>,
    /// The newest lifecycle waiting for the wire, with its binding.
    queued: Option<QueuedDirectorySync>,
    /// The lifecycle that last started, with its start time.
    last_started: Option<(DirectoryLifecycle, std::time::Instant)>,
}

/// One attempt waiting behind the active one.
pub(super) struct QueuedDirectorySync {
    pub(super) lifecycle: DirectoryLifecycle,
    binding: Arc<AccountBinding>,
}

/// What a start request may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectoryBegin {
    /// The caller holds the wire and must run the attempt.
    Claimed,
    /// This lifecycle already runs or is cooling down, or it is older than the
    /// one on the wire; nothing to start.
    Coalesced,
    /// A newer lifecycle waits behind the active transfer and is started on its
    /// release.
    Queued,
}

/// What ended attempt left behind.
pub(super) enum DirectoryRelease {
    /// The attempt owned the wire; a lifecycle may now follow it.
    Released(Option<QueuedDirectorySync>),
    /// The attempt was no longer the active one and owned nothing.
    Stale,
}

/// The shortest interval between two directory sync starts for one account.
const DIRECTORY_REFRESH_COOLDOWN: Duration = Duration::from_secs(15);
/// Above this many tracked accounts, fully idle entries are pruned.
const DIRECTORY_COORDINATOR_ACCOUNTS: usize = 4096;

impl DirectorySyncCoordinator {
    /// Asks to start one attempt for a lifecycle.
    pub(super) fn begin(
        &self,
        account: &str,
        lifecycle: DirectoryLifecycle,
        binding: Arc<AccountBinding>,
    ) -> DirectoryBegin {
        let mut accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if accounts.len() >= DIRECTORY_COORDINATOR_ACCOUNTS {
            accounts.retain(|_, state| {
                state.active.is_some()
                    || state.queued.is_some()
                    || state
                        .last_started
                        .is_some_and(|(_, at)| at.elapsed() < DIRECTORY_REFRESH_COOLDOWN)
            });
        }
        let state = accounts.entry(account.to_string()).or_default();
        if state.active == Some(lifecycle) {
            return DirectoryBegin::Coalesced;
        }
        // `last_started` is a monotonic watermark, not just a cooldown stamp: a
        // candidate older than the newest lifecycle that ever started is refused
        // even when the wire is idle, so a delayed old request can neither take
        // the wire, blink the `syncing` overlay, nor rewind the watermark and let
        // the current lifecycle bypass its cooldown.
        if state
            .last_started
            .is_some_and(|(started, _)| lifecycle < started)
        {
            return DirectoryBegin::Coalesced;
        }
        if let Some(active) = state.active {
            if lifecycle <= active {
                // Older than (or equal to) the attempt on the wire: queueing it
                // would hand the wire to a task that must exit at once, so it is
                // refused here and cannot touch the overlay or the announcement.
                return DirectoryBegin::Coalesced;
            }
            // The wire belongs to an older lifecycle: queue the newest one,
            // never replacing a newer waiter with an older attempt.
            if state
                .queued
                .as_ref()
                .is_none_or(|queued| queued.lifecycle < lifecycle)
            {
                state.queued = Some(QueuedDirectorySync { lifecycle, binding });
            }
            return DirectoryBegin::Queued;
        }
        if state.last_started.is_some_and(|(started, at)| {
            started == lifecycle && at.elapsed() < DIRECTORY_REFRESH_COOLDOWN
        }) {
            return DirectoryBegin::Coalesced;
        }
        state.active = Some(lifecycle);
        // Equal-or-newer only: the watermark never moves backwards.
        state.last_started = Some((lifecycle, std::time::Instant::now()));
        DirectoryBegin::Claimed
    }

    /// Releases this attempt's claim and reports what happened.
    ///
    /// A stale attempt (its lifecycle is no longer the active one) releases
    /// nothing, so it cannot clear a newer lifecycle's claim or hand its wire
    /// over.
    pub(super) fn finish(&self, account: &str, lifecycle: DirectoryLifecycle) -> DirectoryRelease {
        let mut accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(state) = accounts.get_mut(account) else {
            return DirectoryRelease::Stale;
        };
        if state.active != Some(lifecycle) {
            return DirectoryRelease::Stale;
        }
        state.active = None;
        DirectoryRelease::Released(state.queued.take())
    }

    /// Whether an attempt is running or waiting for this account.
    pub(super) fn is_syncing(&self, account: &str) -> bool {
        self.accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(account)
            .is_some_and(|state| state.active.is_some() || state.queued.is_some())
    }
}

impl AppState {
    /// The directory status of one account, with the `syncing` overlay.
    ///
    /// The overlay is in-memory only, so a restart never reports `syncing` for
    /// an attempt that no longer exists.
    pub async fn directory_status(&self, user_id: &str) -> Result<DirectoryStatus, ApiError> {
        let record = self.store.directory_status(user_id).await?;
        Ok(self.directory_status_view(user_id, record))
    }

    /// Builds the DTO from a stored record plus the live coordination state.
    fn directory_status_view(
        &self,
        user_id: &str,
        record: Option<DirectoryStatusRecord>,
    ) -> DirectoryStatus {
        let syncing = self.binding.directory.is_syncing(user_id);
        match record {
            Some(record) => DirectoryStatus {
                state: if syncing {
                    "syncing".to_string()
                } else {
                    record.state.as_str().to_string()
                },
                failure_code: match record.state {
                    DirectorySyncState::Failed => {
                        record.failure.map(|code| code.as_str().to_string())
                    }
                    _ => None,
                },
                member_count: record.member_count,
                department_count: record.department_count,
                synced_at: record.synced_at.map(format_time),
                last_attempt_at: Some(format_time(record.last_attempt_at)),
            },
            None => DirectoryStatus {
                state: if syncing { "syncing" } else { "never" }.to_string(),
                failure_code: None,
                member_count: 0,
                department_count: 0,
                synced_at: None,
                last_attempt_at: None,
            },
        }
    }

    /// One bounded page of the account's directory.
    ///
    /// An empty or whitespace-only `q` reads the whole book, so one endpoint
    /// covers browsing and search. `limit` is clamped to
    /// [`MAX_DIRECTORY_ENTRY_PAGE`]; the status counts always describe the whole
    /// stored snapshot, never this page.
    pub async fn directory_page(
        &self,
        user_id: &str,
        offset: usize,
        limit: usize,
        query: Option<&str>,
    ) -> Result<DirectoryResponse, ApiError> {
        let limit = limit.clamp(1, MAX_DIRECTORY_ENTRY_PAGE);
        let entries = match query.map(str::trim).filter(|query| !query.is_empty()) {
            Some(query) => {
                self.store
                    .search_directory(user_id, query, offset, limit)
                    .await?
            }
            None => self.store.directory_entries(user_id, offset, limit).await?,
        };
        let status = self.directory_status(user_id).await?;
        Ok(DirectoryResponse {
            status,
            entries: entries
                .into_iter()
                .map(|entry| DirectoryEntry {
                    account: entry.account,
                    display_name: entry.display_name,
                })
                .collect(),
            offset,
            limit,
        })
    }

    /// Starts an explicit directory refresh and returns the current status.
    ///
    /// One sync per account runs at a time and a start inside the cooldown is
    /// coalesced into the running/recent attempt, so a client cannot create a
    /// retry storm. The response is the status, not the download.
    pub async fn refresh_directory(&self, user_id: &str) -> Result<DirectoryStatus, ApiError> {
        self.binding.start_directory_sync(user_id).await?;
        self.directory_status(user_id).await
    }
}

/// Render a timestamp as RFC 3339 UTC.
pub fn format_time(value: OffsetDateTime) -> String {
    value
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Maps a directory download failure to the bounded stored code.
fn directory_failure_code(error: DirectorySyncError) -> DirectoryFailureCode {
    match error {
        DirectorySyncError::NoSession | DirectorySyncError::Transport => {
            DirectoryFailureCode::Transport
        }
        DirectorySyncError::Protocol => DirectoryFailureCode::Protocol,
        DirectorySyncError::Timeout => DirectoryFailureCode::Timeout,
        DirectorySyncError::Container => DirectoryFailureCode::Container,
        DirectorySyncError::Document => DirectoryFailureCode::Document,
    }
}

impl BindingCoordinator {
    /// Starts one directory sync for the account, coalescing with a running
    /// attempt or the cooldown.
    ///
    /// The account's lifecycle epoch and its in-memory suppression flag are
    /// captured under the account lock; a signed-out account starts nothing.
    pub(super) async fn start_directory_sync(
        self: &Arc<Self>,
        account: &str,
    ) -> Result<(), ApiError> {
        let binding = self.account(account)?;
        let (epoch, suppressed) = {
            let state = binding.state.lock().await;
            (
                state
                    .receive_epoch
                    .load(std::sync::atomic::Ordering::Acquire),
                state.suppressed,
            )
        };
        if suppressed {
            return Ok(());
        }
        self.spawn_directory_sync(account, binding, epoch);
        Ok(())
    }

    /// Spawns one detached sync bound to the account's current lifecycle.
    ///
    /// The binding and its activation epoch are the revalidation token: a sync
    /// that finishes after a logout, a quiesce or a re-bind never writes. The
    /// coordinator keys the attempt by a never-reused lifecycle identity, so a
    /// numeric epoch that starts over on a recreated binding is still a new
    /// lifecycle. One wire transfer runs per account, so a newer lifecycle that
    /// arrives while an older transfer is in flight is queued and started when
    /// that transfer releases it; an older candidate is refused, never queued.
    pub(super) fn spawn_directory_sync(
        self: &Arc<Self>,
        account: &str,
        binding: Arc<AccountBinding>,
        epoch: u64,
    ) {
        let Some(lifecycle) = binding
            .lifecycle
            .map(|id| DirectoryLifecycle { binding: id, epoch })
        else {
            // The identity counter is exhausted: refuse the sync rather than let
            // a reused number stand in for a lifecycle.
            tracing::warn!(
                account,
                "directory sync lifecycle identity exhausted; refusing to start"
            );
            return;
        };
        match self
            .directory
            .begin(account, lifecycle, Arc::clone(&binding))
        {
            DirectoryBegin::Claimed => {}
            // The running attempt hands the queued lifecycle over when it ends,
            // so a sign-out followed by a sign-in still syncs.
            DirectoryBegin::Queued | DirectoryBegin::Coalesced => return,
        }
        let this = Arc::clone(self);
        let account_owned = account.to_string();
        tokio::spawn(async move {
            this.run_directory_sync(account_owned, binding, lifecycle)
                .await;
        });
    }

    /// How long one automatic sync waits for the account's live connection.
    ///
    /// The first use of a signed-in session starts the sync before the receive
    /// path is necessarily connected, so the sync waits a bounded time for it
    /// instead of silently doing nothing.
    const DIRECTORY_CONNECT_WAIT: Duration = Duration::from_secs(30);
    /// Poll interval while waiting for the live connection.
    const DIRECTORY_CONNECT_POLL: Duration = Duration::from_millis(50);

    /// Runs one directory sync and commits it only under the account lifecycle.
    ///
    /// The download needs the account's live session, which the first-use
    /// trigger may not have installed yet, so the wait is bounded and
    /// lifecycle-revalidated. A commit that finds the account signed out, re-bound
    /// or replaced writes nothing and announces nothing; one that records a
    /// success or a failure announces the change only after the `syncing`
    /// overlay is cleared, so a client never observes a finished attempt as
    /// still running. Releasing the wire starts an attempt that was waiting for
    /// this one, so a newer lifecycle is never left without its sync.
    async fn run_directory_sync(
        self: Arc<Self>,
        account: String,
        binding: Arc<AccountBinding>,
        lifecycle: DirectoryLifecycle,
    ) {
        let epoch = lifecycle.epoch;
        let deadline = tokio::time::Instant::now() + Self::DIRECTORY_CONNECT_WAIT;
        let download = loop {
            if !self.directory_lifecycle_current(&binding, epoch).await {
                self.release_directory_sync(&account, lifecycle).await;
                return;
            }
            if self.gateway.is_connected(&account).await {
                break Some(self.gateway.directory_download(&account).await);
            }
            if tokio::time::Instant::now() >= deadline {
                break None;
            }
            tokio::time::sleep(Self::DIRECTORY_CONNECT_POLL).await;
        };

        let wrote = self
            .commit_directory_sync(&account, &binding, epoch, download)
            .await;
        // The overlay is cleared before any announcement, so the client that
        // refetches the status sees the final state, not `syncing`.
        self.release_directory_sync(&account, lifecycle).await;
        if wrote {
            let _ = self
                .events
                .send(ServerEvent::DirectoryChanged(account.clone()));
        }
    }

    /// Ends this attempt and starts the lifecycle that waited for the wire.
    async fn release_directory_sync(
        self: &Arc<Self>,
        account: &str,
        lifecycle: DirectoryLifecycle,
    ) {
        let DirectoryRelease::Released(Some(queued)) = self.directory.finish(account, lifecycle)
        else {
            return;
        };
        self.spawn_directory_sync(account, queued.binding, queued.lifecycle.epoch);
    }

    /// Whether the account is still the one this sync was started for.
    ///
    /// This is the cheap in-memory half of the revalidation: the durable checks
    /// run once, under the commit's lifecycle gates.
    async fn directory_lifecycle_current(&self, binding: &Arc<AccountBinding>, epoch: u64) -> bool {
        let state = binding.state.lock().await;
        state
            .receive_epoch
            .load(std::sync::atomic::Ordering::Acquire)
            == epoch
            && !state.suppressed
    }

    /// Whether the account still holds a durable legacy binding.
    async fn account_is_bound(&self, account: &str) -> bool {
        matches!(
            self.store.legacy_binding_and_config(account).await,
            Ok(Some(_))
        ) && !self
            .store
            .is_session_suppressed(account)
            .await
            .unwrap_or(true)
    }

    /// Whether this account may commit a directory snapshot.
    ///
    /// A production account needs a durable legacy binding and must not be
    /// signed out. The dev mock has no binding, so a synthetic account joins the
    /// same commit gate only when this process is really the mock and the
    /// account is not durably suppressed. Every lifecycle/epoch check still runs
    /// before this call, and no mock path is compiled into a production build.
    async fn directory_source_available(&self, account: &str) -> bool {
        #[cfg(feature = "dev-mock")]
        if self
            .dev_mock_directory
            .load(std::sync::atomic::Ordering::Acquire)
            && crate::dev_mock::is_dev_account(account)
        {
            return !self
                .store
                .is_session_suppressed(account)
                .await
                .unwrap_or(true);
        }
        self.account_is_bound(account).await
    }

    /// Stores one download result and reports whether anything was written.
    ///
    /// The revalidation and every write run under the same account lifecycle
    /// serialization: the read half of the account's authorization gate (which
    /// a credential sign-in and an account-wide logout take for writing) and the
    /// account lock, in the canonical gate order. A logout therefore cannot
    /// commit between the validation and the writes, and a late task never
    /// writes a snapshot or a status for an account it no longer represents.
    /// Nothing is written when the attempt is unavailable: the caller records an
    /// explicit failure instead.
    async fn commit_directory_sync(
        &self,
        account: &str,
        binding: &Arc<AccountBinding>,
        epoch: u64,
        download: Option<Result<DirectoryDownload, DirectorySyncError>>,
    ) -> bool {
        let _auth = Arc::clone(&binding.auth).read_owned().await;
        let state = Arc::clone(&binding.state).lock_owned().await;
        let lifecycle_current = state
            .receive_epoch
            .load(std::sync::atomic::Ordering::Acquire)
            == epoch
            && !state.suppressed;
        if !lifecycle_current || !self.directory_source_available(account).await {
            return false;
        }
        #[cfg(test)]
        self.pause_before_directory_write().await;

        let now = OffsetDateTime::now_utc();
        match download {
            Some(Ok(DirectoryDownload {
                snapshot,
                metadata: _,
            })) => match self.store.replace_directory(account, &snapshot, now).await {
                Ok(()) => true,
                Err(error) => {
                    tracing::warn!(%error, "directory snapshot could not be stored");
                    self.store
                        .record_directory_failure(account, DirectoryFailureCode::Storage, now)
                        .await
                        .is_ok()
                }
            },
            Some(Err(error)) => self
                .store
                .record_directory_failure(account, directory_failure_code(error), now)
                .await
                .is_ok(),
            // The bounded wait expired without a live connection: that is an
            // explicit failure, never a silent no-op that would hide itself
            // behind the `syncing` overlay.
            None => self
                .store
                .record_directory_failure(account, DirectoryFailureCode::Transport, now)
                .await
                .is_ok(),
        }
    }
}
