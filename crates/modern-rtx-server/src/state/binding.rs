use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use modern_rtx_legacy_protocol::credential::CredentialDigests;
#[cfg(test)]
use modern_rtx_legacy_protocol::credential::NarrowedPassword;
use modern_rtx_protocol::Realm;
use time::OffsetDateTime;
use tokio::sync::broadcast;

use crate::error::ApiError;
use crate::gateway::{LegacyGateway, ReceiveGate, SessionGate};
use crate::store::{AccountLogout, LegacyBinding, LegacyConfig, Store, StoreError, TokenDigest};

use super::directory::DirectorySyncCoordinator;
#[cfg(test)]
use super::session::HandoffPause;
#[cfg(test)]
use super::session::derive_password_digests;
use super::session::{
    SignInDecision, SignInReady, TeardownCompletion, allocate_opaque_dword, login_failure,
};
use super::{AppState, LegacyBindingView, ServerEvent};

/// The binding state a failed or cancelled sign-in must restore.
type PreviousBinding = (Option<LegacyConfig>, Option<LegacyBinding>);
/// A stored legacy binding snapshot (`None` = no configuration).
type StoredBinding = Option<(LegacyConfig, Option<LegacyBinding>)>;

/// Per-account coordination state, always accessed under the account lock.
#[derive(Default)]
pub(super) struct BindingState {
    /// The snapshot the live gateway was last reconciled to.
    last: StoredBinding,
    /// Whether `last` is meaningful (a gateway reconcile has completed).
    pub(super) reconciled: bool,
    /// The restore point of a sign-in that holds a temporary binding. Cleared
    /// when the attempt succeeds or is rolled back; if the request disappears,
    /// the rollback watchdog restores it.
    pub(super) pending_rollback: Option<PreviousBinding>,
    /// Reconciliation exhausted its bounded retries. The next mutation, or a
    /// state query, surfaces this instead of pretending the gateway is current.
    pub(super) reconcile_deferred: bool,
    /// A sign-in transaction currently owns the account; the watchdog uses this
    /// to reconcile if the request disappears after clearing the restore point.
    transaction_active: bool,
    /// A bounded background recovery owner is already trying to resolve the
    /// deferred state for this account. Prevents one task per failed attempt.
    recovery_active: bool,
    /// Number of detached gateway teardowns currently retiring a generation for
    /// this account. Replacement reconciliation waits for this to reach zero so
    /// a teardown task that has not yet taken its snapshot cannot retire a newer
    /// generation installed by recovery.
    teardown_pending: Arc<std::sync::atomic::AtomicUsize>,
    /// Wakes a waiter when a teardown count reaches zero.
    teardown_done: Arc<tokio::sync::Notify>,
    /// Invalidation epoch for in-flight receive-start requests. A quiesce or
    /// unbind bumps it so a receive-start spawned earlier cannot install a
    /// session after the account stopped receiving.
    pub(super) receive_epoch: Arc<std::sync::atomic::AtomicU64>,
    /// Receive-start tasks that have not reported completion yet. Reclaim and
    /// eviction leave such an entry alone.
    receive_starts_pending: Arc<std::sync::atomic::AtomicUsize>,
    /// The durable account-wide logout suppression, as last read from the
    /// store.
    pub(super) suppressed: bool,
    /// Whether [`Self::suppressed`] reflects the store for this entry.
    suppression_loaded: bool,
    /// A sign-in lifted the suppression in memory before its final reconcile;
    /// a rollback must put the in-memory state back. The durable flag is only
    /// cleared when the provisional session is first used, so a rollback never
    /// has to write it back and a restart stays signed out.
    suppression_restore_pending: bool,
}

/// How long a request waits for its detached mutation to complete.
pub(super) const MUTATION_WAIT: Duration = Duration::from_secs(5);
/// Bounded reconciliation attempts before the failure is surfaced.
pub(super) const RECONCILE_MAX_ATTEMPTS: u32 = 10;
/// First reconciliation backoff.
const RECONCILE_BACKOFF: Duration = Duration::from_millis(20);
/// Cap on the reconciliation backoff.
const RECONCILE_MAX_BACKOFF: Duration = Duration::from_millis(200);
/// Attempts after which a slow reconciliation is logged at warning level.
pub(super) const RECONCILE_FAST_ATTEMPTS: u32 = 5;
/// Upper bound on per-account coordinator entries kept in memory.
pub(super) const MAX_BINDING_ACCOUNTS: usize = 4096;
/// Upper bound on simultaneously running binding owner tasks.
pub(super) const MAX_INFLIGHT_MUTATIONS: usize = 32;
/// How many rounds a background recovery owner attempts before leaving the
/// account gated for the next mutation.
const RECOVERY_MAX_ROUNDS: u32 = 3;
/// Pause between recovery rounds.
const RECOVERY_ROUND_BACKOFF: Duration = Duration::from_millis(250);
/// Upper bound on simultaneous recovery owner tasks.
pub(super) const MAX_RECOVERY_TASKS: usize = 8;
/// How long a deferred transition may spend tearing down the stale gateway.
const QUIESCE_TIMEOUT: Duration = Duration::from_secs(2);
/// How long recovery/mutations wait for an in-flight teardown before leaving
/// the account gated instead of starting a replacement.
const TEARDOWN_WAIT: Duration = Duration::from_secs(10);

/// Exponential backoff capped at [`RECONCILE_MAX_BACKOFF`].
fn reconcile_backoff(attempt: u32) -> Duration {
    let exponent = attempt.min(6);
    RECONCILE_BACKOFF
        .saturating_mul(1u32 << exponent)
        .min(RECONCILE_MAX_BACKOFF)
}

/// Address of the next binding-instance identity.
///
/// One process-wide counter: a binding instance is never given the same identity
/// twice, even after its coordinator entry was reclaimed and a fresh instance was
/// created for the same account.
static NEXT_BINDING_LIFECYCLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Allocates one binding-instance identity.
///
/// `None` when the counter is exhausted: the caller must then fail closed
/// instead of treating a wrapped identity as a new lifecycle.
fn next_binding_lifecycle() -> Option<u64> {
    NEXT_BINDING_LIFECYCLE
        .try_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |current| current.checked_add(1),
        )
        .ok()
}

/// Per-account coordination: one async lock serializes the whole write and
/// gateway reconciliation of a mutation, or an entire sign-in transaction.
pub(super) struct AccountBinding {
    /// Never-reused identity of this binding instance.
    ///
    /// The numeric receive epoch alone is not a lifecycle identity: an entry that
    /// was reclaimed and recreated starts its epoch over, so the same number can
    /// describe two different sessions. `None` means the identity counter was
    /// exhausted, which fails the directory sync closed.
    pub(super) lifecycle: Option<u64>,
    pub(super) state: Arc<tokio::sync::Mutex<BindingState>>,
    /// Invalidation epoch for authorized sends. A quiesce, unbind or effective
    /// binding replacement advances it so a send authorized earlier cannot
    /// install or use a session after the change. It is a `watch` so an
    /// in-flight frame write can be cancelled race-safely.
    send_epoch: Arc<tokio::sync::watch::Sender<u64>>,
    /// Lifecycle authorization gate for this account.
    ///
    /// A send holds it for reading across the authenticated-token validation
    /// **and** the whole accepted operation (idempotency lookup, durable row,
    /// native insert or gateway dispatch). A credential sign-in and an
    /// account-wide logout take it for writing, so neither can complete between
    /// a send's validation and its dispatch. Every path takes this gate before
    /// [`Self::state`], so the lock order is consistent and cannot deadlock.
    pub(super) auth: Arc<tokio::sync::RwLock<()>>,
    /// Whether a first use's durable activation committed but its in-memory
    /// application (suppression lift plus receive-path reconcile) has not.
    ///
    /// A request can be cancelled, or its reconcile can fail, between the store
    /// transaction and the work that must follow it. The session is no longer
    /// provisional at that point, so the next authentication cannot rely on the
    /// flag alone. The marker is account-level and carries no token: the work
    /// left over is "apply the account's durable sign-in state", which any later
    /// authorized request of that account can drive. It is re-validated against
    /// the durable suppression under the lifecycle write gate, so a logout that
    /// committed in between keeps the account signed out instead of being
    /// undone by a stale first use.
    reconcile_required: std::sync::atomic::AtomicBool,
}

impl Default for AccountBinding {
    fn default() -> Self {
        Self {
            lifecycle: next_binding_lifecycle(),
            state: Arc::new(tokio::sync::Mutex::new(BindingState::default())),
            send_epoch: Arc::new(tokio::sync::watch::channel(0).0),
            auth: Arc::new(tokio::sync::RwLock::new(())),
            reconcile_required: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

/// Runs one account's binding mutations and reconciles the gateway as part of
/// the same locked operation.
///
/// A bind or unbind is executed by a detached task ([`run_bind`],
/// [`run_unbind`]) that the request merely awaits: the task owns the write and
/// the reconciliation from before the commit begins, so dropping the request
/// cannot leave a half-applied mutation. No revision is announced before the
/// store changes, so an unchanged/no-op or failed write never triggers a
/// retirement. Sign-in keeps its own request-owned lock and uses
/// [`spawn_rollback_watchdog`] as the cancellation-independent completion owner
/// of its temporary binding.
///
/// The tasks capture only the account id and the already-derived binding
/// material; no cleartext password enters them, and each touches only its own
/// account.
pub(super) struct BindingCoordinator {
    pub(super) store: Arc<dyn Store>,
    pub(super) gateway: Arc<dyn LegacyGateway>,
    /// Event broadcast used to tell revoked WebSocket clients that their
    /// account was signed out.
    pub(super) events: broadcast::Sender<ServerEvent>,
    pub(super) accounts: std::sync::Mutex<HashMap<String, Arc<AccountBinding>>>,
    /// Bounds simultaneously running owner tasks (bind/unbind/sign-in/watchdog).
    pub(super) inflight: Arc<tokio::sync::Semaphore>,
    /// Bounds the background recovery tasks that retry a deferred reconcile
    /// without waiting for an unrelated mutation.
    pub(super) recovery: Arc<tokio::sync::Semaphore>,
    /// In-memory directory sync coordination: one active sync per account, the
    /// coalescing cooldown and the `syncing` status overlay.
    pub(super) directory: DirectorySyncCoordinator,
    /// Whether this coordinator belongs to the development-only mock, which has
    /// no durable legacy binding for its synthetic directory source.
    #[cfg(feature = "dev-mock")]
    pub(super) dev_mock_directory: std::sync::atomic::AtomicBool,
    /// Test-only pause after a sign-in's durable suppression clear committed,
    /// before the owner hands the commit to the caller.
    #[cfg(test)]
    pub(super) commit_handoff_pause: std::sync::Mutex<Option<Arc<HandoffPause>>>,
    /// Test-only pause after a session's durable activation, while the account's
    /// lifecycle write gate is held.
    #[cfg(test)]
    pub(super) activation_pause: std::sync::Mutex<Option<Arc<HandoffPause>>>,
    /// Test-only pause after authentication and before a send takes the
    /// lifecycle authorization gate.
    #[cfg(test)]
    pub(super) send_authorization_pause: std::sync::Mutex<Option<Arc<HandoffPause>>>,
    /// Test-only pause inside a send's authorization, after the token check.
    #[cfg(test)]
    pub(super) send_gate_pause: std::sync::Mutex<Option<Arc<HandoffPause>>>,
    /// Test-only pause inside a directory commit, after revalidation and while
    /// the account's lifecycle gates are held.
    #[cfg(test)]
    pub(super) directory_commit_pause: std::sync::Mutex<Option<Arc<HandoffPause>>>,
}

impl BindingCoordinator {
    /// Reserves a slot for one owner task, or reports explicit overload.
    ///
    /// Called **before** spawning, so a burst cannot create unbounded tasks.
    pub(super) fn try_reserve(&self) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
        Arc::clone(&self.inflight).try_acquire_owned().map_err(|_| {
            ApiError::CapacityExceeded(
                "legacy binding coordination is busy; retry shortly".to_string(),
            )
        })
    }

    /// Test-only: install a pause after a sign-in's reconcile, before the
    /// commit handoff.
    #[cfg(test)]
    pub(super) fn set_commit_handoff_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .commit_handoff_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: pause after the binding reconcile, before the commit handoff.
    ///
    /// One-shot: the installed pause is consumed by the first commit it sees, so
    /// a later sign-in in the same test does not block on a signal the test will
    /// never send.
    #[cfg(test)]
    async fn pause_before_commit_handoff(&self) {
        let pause = self
            .commit_handoff_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// Test-only: install a pause after a session's durable activation.
    #[cfg(test)]
    pub(super) fn set_activation_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .activation_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: pause after the durable activation, still holding the
    /// account's lifecycle write gate and before the receive path is
    /// reconciled.
    ///
    /// One-shot, so one installed pause covers exactly one activation.
    #[cfg(test)]
    async fn pause_after_activation(&self) {
        let pause = self
            .activation_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// Test-only: install a pause after authentication, before a send takes the
    /// lifecycle authorization gate.
    #[cfg(test)]
    pub(super) fn set_send_authorization_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .send_authorization_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: pause after authentication, before the send gate.
    ///
    /// One-shot, so one installed pause covers exactly one send.
    #[cfg(test)]
    pub(super) async fn pause_before_send_gate(&self) {
        let pause = self
            .send_authorization_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// Test-only: install a pause inside a send, after its token check.
    #[cfg(test)]
    pub(super) fn set_send_gate_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .send_gate_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: install a pause inside a directory commit, after revalidation.
    #[cfg(test)]
    pub(super) fn set_directory_commit_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .directory_commit_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: pause inside a directory commit, after revalidation and while
    /// the account's lifecycle gates are held.
    ///
    /// One-shot, so one installed pause covers exactly one commit.
    #[cfg(test)]
    pub(super) async fn pause_before_directory_write(&self) {
        let pause = self
            .directory_commit_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// Test-only: pause inside the send authorization, after the token check and
    /// before the idempotency lookup and dispatch.
    ///
    /// One-shot, so one installed pause covers exactly one send.
    #[cfg(test)]
    pub(super) async fn pause_after_send_check(&self) {
        let pause = self
            .send_gate_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// Looks up or creates one account's coordination entry.
    ///
    /// At the hard cap it evicts only an entry that no other holder references
    /// (`Arc::strong_count == 1` under the map lock, so no request or task can
    /// be using it) and that has no unresolved state. If no such entry exists it
    /// reports explicit overload instead of growing the map or splitting a lock.
    pub(super) fn account(&self, account: &str) -> Result<Arc<AccountBinding>, ApiError> {
        let mut accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = accounts.get(account) {
            return Ok(Arc::clone(existing));
        }
        if accounts.len() >= MAX_BINDING_ACCOUNTS {
            let evict = accounts.iter().find_map(|(key, value)| {
                if Arc::strong_count(value) != 1 || Self::reconcile_required_entry(value) {
                    return None;
                }
                let guard = value.state.try_lock().ok()?;
                if guard.pending_rollback.is_none()
                    && !guard.reconcile_deferred
                    && !guard.transaction_active
                    && !guard.recovery_active
                    && guard
                        .teardown_pending
                        .load(std::sync::atomic::Ordering::Acquire)
                        == 0
                    && guard
                        .receive_starts_pending
                        .load(std::sync::atomic::Ordering::Acquire)
                        == 0
                {
                    Some(key.clone())
                } else {
                    None
                }
            });
            match evict {
                Some(key) => {
                    accounts.remove(&key);
                }
                None => {
                    return Err(ApiError::CapacityExceeded(
                        "legacy binding coordinator is at capacity; retry shortly".to_string(),
                    ));
                }
            }
        }
        Ok(Arc::clone(accounts.entry(account.to_string()).or_default()))
    }

    /// Drops an idle account entry once no other holder references it, so the
    /// map does not grow with every account ever touched.
    pub(super) fn reclaim(&self, account: &str, binding: &Arc<AccountBinding>) {
        let mut accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let removable = {
            let Some(entry) = accounts.get(account) else {
                return;
            };
            // `binding` plus the map entry: any request clone raises the count.
            if !Arc::ptr_eq(entry, binding) || Arc::strong_count(binding) != 2 {
                false
            } else if Self::reconcile_required_entry(entry) {
                // An unresolved first use: dropping the entry would lose the
                // only record that its receive path still has to be reconciled.
                false
            } else {
                match entry.state.try_lock() {
                    Ok(guard) => {
                        guard.pending_rollback.is_none()
                            && !guard.reconcile_deferred
                            && !guard.transaction_active
                            && !guard.recovery_active
                            && guard
                                .teardown_pending
                                .load(std::sync::atomic::Ordering::Acquire)
                                == 0
                            && guard
                                .receive_starts_pending
                                .load(std::sync::atomic::Ordering::Acquire)
                                == 0
                    }
                    Err(_) => false,
                }
            }
        };
        if removable {
            accounts.remove(account);
        }
    }

    /// Whether the account's gateway is known to be un-reconciled, without
    /// creating a coordinator entry.
    pub(super) async fn reconcile_deferred(&self, account: &str) -> bool {
        let binding = {
            let accounts = self
                .accounts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            accounts.get(account).cloned()
        };
        match binding {
            Some(binding) => {
                Arc::clone(&binding.state)
                    .lock_owned()
                    .await
                    .reconcile_deferred
            }
            None => false,
        }
    }

    pub(super) async fn lock(
        &self,
        account: &str,
    ) -> Result<
        (
            Arc<AccountBinding>,
            tokio::sync::OwnedMutexGuard<BindingState>,
        ),
        ApiError,
    > {
        let binding = self.account(account)?;
        let guard = self.lock_held(account, &binding).await?;
        Ok((binding, guard))
    }

    /// [`Self::lock`] for a caller that already holds the account's entry, so
    /// the authorization guard it took and the state lock name the same entry.
    async fn lock_held(
        &self,
        account: &str,
        binding: &Arc<AccountBinding>,
    ) -> Result<tokio::sync::OwnedMutexGuard<BindingState>, ApiError> {
        let mut guard = Arc::clone(&binding.state).lock_owned().await;
        if !guard.suppression_loaded {
            // A first access after restart has no cached suppression, and the
            // durable flag is what decides whether a reconnect is allowed.
            if let Err(error) = self.refresh_suppression(account, &mut guard).await {
                drop(guard);
                self.reclaim(account, binding);
                return Err(error.into());
            }
        }
        Ok(guard)
    }

    /// Takes the account's lifecycle authorization gate for reading.
    ///
    /// The returned entry clone keeps the gate (and its identity) alive while
    /// the guard is held, so a reclaim or eviction cannot replace it with a
    /// fresh gate a concurrent writer would not see.
    pub(super) async fn auth_read(
        &self,
        account: &str,
    ) -> Result<(Arc<AccountBinding>, tokio::sync::OwnedRwLockReadGuard<()>), ApiError> {
        let binding = self.account(account)?;
        let guard = Arc::clone(&binding.auth).read_owned().await;
        Ok((binding, guard))
    }

    /// Takes the account's lifecycle authorization gate for writing.
    ///
    /// A sign-in and a logout hold this for their whole transaction, so no send
    /// can validate its token before the change and dispatch after it.
    async fn auth_write(
        &self,
        account: &str,
    ) -> Result<(Arc<AccountBinding>, tokio::sync::OwnedRwLockWriteGuard<()>), ApiError> {
        let binding = self.account(account)?;
        let guard = Arc::clone(&binding.auth).write_owned().await;
        Ok((binding, guard))
    }

    /// Activates a provisional sign-in session on its first use.
    ///
    /// The durable activation (which also clears `session_suppressed`), the
    /// in-memory suppression lift and the receive-path reconcile run as one
    /// serialized step under the account's lifecycle authorization gate taken
    /// for writing and then the account lock — the same gates, in the same
    /// order, that a credential sign-in and an account-wide logout take. A
    /// logout therefore cannot commit between the activation and the receive
    /// start it must perform, and an activation that started before a later
    /// logout cannot clear the suppression that logout wrote.
    ///
    /// Nothing takes this path while already holding the gate: authentication
    /// happens in the extractor, before any handler, so a send's read gate and
    /// this write gate never nest.
    pub(super) async fn activate_session(
        self: &Arc<Self>,
        account: &str,
        digest: &TokenDigest,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let (auth_binding, auth) = self.auth_write(account).await?;
        // Set before the durable write: a cancellation after the commit then
        // leaves a marker the next authorized request can act on. The store
        // call is idempotent for a live session, so re-running it is safe.
        auth_binding
            .reconcile_required
            .store(true, std::sync::atomic::Ordering::Release);
        let outcome = match self.store.consume_provisional_session(digest, now).await {
            Ok(true) => {
                // Test seam: durably activated, the caller has not been told.
                #[cfg(test)]
                self.pause_after_activation().await;
                self.apply_activated_state(account, &auth_binding).await
            }
            // Unknown, expired or revoked: nothing is usable here. The marker is
            // deliberately left as it was, so an earlier unresolved first use is
            // not forgotten because this attempt failed.
            Ok(false) => Err(ApiError::Unauthorized),
            Err(error) => Err(error.into()),
        };
        drop(auth);
        self.reclaim(account, &auth_binding);
        outcome
    }

    /// Whether this account has an unresolved first use.
    ///
    /// A read-only map lookup: normal requests take this path on every
    /// authenticated call, so it must neither create an entry nor reconcile.
    pub(super) fn reconcile_required(&self, account: &str) -> bool {
        let accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        accounts
            .get(account)
            .is_some_and(|binding| Self::reconcile_required_entry(binding))
    }

    /// [`Self::reconcile_required`] for an entry the caller already holds.
    fn reconcile_required_entry(binding: &AccountBinding) -> bool {
        binding
            .reconcile_required
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Applies the account's durable sign-in state to memory and the gateway.
    ///
    /// Runs under the lifecycle write gate. The durable suppression is read
    /// again instead of being assumed: a logout that committed after a
    /// cancelled first use keeps the account signed out, while a commit that was
    /// never applied still has to clear the suppression and start the receive
    /// path a stale logout quiesced. A failed reconcile keeps the marker so the
    /// next authorized request retries.
    async fn apply_activated_state(
        self: &Arc<Self>,
        account: &str,
        binding: &Arc<AccountBinding>,
    ) -> Result<(), ApiError> {
        let mut state = Arc::clone(&binding.state).lock_owned().await;
        let previously_suppressed = state.suppressed;
        let result = async {
            self.refresh_suppression(account, &mut state)
                .await
                .map_err(ApiError::from)?;
            if state.suppressed {
                // The account is durably signed out: nothing may start
                // receiving. A logout of ours already tore the gateway down;
                // only an in-memory lift that was never reconciled is closed
                // here.
                if !previously_suppressed {
                    self.quiesce(account, &mut state).await;
                }
                Ok(())
            } else {
                state.suppression_restore_pending = false;
                self.reconcile_locked(account, &mut state).await
            }
        }
        .await;
        let (epoch, suppressed) = (
            state
                .receive_epoch
                .load(std::sync::atomic::Ordering::Acquire),
            state.suppressed,
        );
        drop(state);
        if result.is_ok() {
            binding
                .reconcile_required
                .store(false, std::sync::atomic::Ordering::Release);
        }
        if result.is_ok() && !suppressed {
            // The account's first use after a real credential login is the one
            // trigger: the token is consumed and the receive path is running, so
            // the directory sync may use the live session. The epoch keeps a
            // late task from writing after a logout or re-bind.
            self.spawn_directory_sync(account, Arc::clone(binding), epoch);
        }
        result
    }

    /// Re-reads the durable suppression into `state`, replacing the cached one.
    pub(super) async fn refresh_suppression(
        &self,
        account: &str,
        state: &mut BindingState,
    ) -> Result<(), StoreError> {
        state.suppressed = self.store.is_session_suppressed(account).await?;
        state.suppression_loaded = true;
        Ok(())
    }

    /// Restores a rollback a dropped sign-in left behind without announcing a
    /// separate revision; the caller reconciles afterwards. Returns whether a
    /// write happened.
    async fn resolve_rollback_locked(
        &self,
        account: &str,
        state: &mut BindingState,
    ) -> Result<bool, StoreError> {
        let Some(previous) = state.pending_rollback.clone() else {
            return Ok(false);
        };
        let now = OffsetDateTime::now_utc();
        // Restoring a different binding makes it visible in the store; retire
        // sends authorized under the temporary binding first.
        self.bump_send_epoch(account);
        let result = match previous {
            (Some(config), Some(binding)) => {
                self.store.bind_legacy(account, binding, config, now).await
            }
            (Some(config), None) => match self.store.clear_legacy_binding(account).await {
                Ok(_) => self.store.set_legacy_config(account, config, now).await,
                Err(error) => Err(error),
            },
            (None, _) => self.store.unbind_legacy(account).await.map(|_| ()),
        };
        result?;
        state.pending_rollback = None;
        Ok(true)
    }

    /// Brings the gateway to the stored binding.
    ///
    /// Skips every gateway call when the store still matches what was last
    /// reconciled, so a no-op or uncommitted write cannot retire a generation.
    /// Retries a transient store read a bounded number of times, then records
    /// `reconcile_deferred`, quiesces the gateway (so no stale inbound keeps
    /// running against a binding we cannot confirm) and schedules a bounded
    /// recovery owner.
    pub(super) async fn reconcile_locked(
        self: &Arc<Self>,
        account: &str,
        state: &mut BindingState,
    ) -> Result<(), ApiError> {
        // Never install/restart a replacement while a detached teardown for
        // this account is still running: the teardown could not yet have taken
        // its generation snapshot and would retire the replacement. If the
        // teardown does not finish in the bound, remain gated instead.
        if !self.await_teardown(state).await {
            state.reconcile_deferred = true;
            tracing::error!(
                account = %account,
                "a gateway teardown is still pending; reconciliation stays deferred"
            );
            self.schedule_recovery_locked(account, state);
            return Err(ApiError::Internal);
        }
        let result = self.reconcile_attempts(account, state).await;
        if result.is_err() {
            self.schedule_recovery_locked(account, state);
        }
        result
    }

    /// Spawns an epoch-gated receive-start under the account lock.
    ///
    /// The gate binds the start to the epoch read here, so any later quiesce or
    /// unbind invalidates it. It is used both by reconciliation and by the
    /// identical-bind fast path, so neither can install a session after the
    /// account was told to stop receiving.
    fn start_receiving_locked(&self, account: &str, state: &BindingState) {
        // An account-wide logout blocks every reconnect, including one that a
        // recovery or a failed sign-in rollback would otherwise start. Only a
        // successful credential sign-in clears the durable suppression and
        // starts receiving again.
        if state.suppressed {
            return;
        }
        let epoch = Arc::clone(&state.receive_epoch);
        let expected = epoch.load(std::sync::atomic::Ordering::Acquire);
        let pending = Arc::clone(&state.receive_starts_pending);
        pending.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let gate =
            ReceiveGate::new(move || epoch.load(std::sync::atomic::Ordering::Acquire) == expected)
                .with_completion(move || {
                    pending.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                });
        self.gateway.start_receiving_gated(account, gate);
    }

    /// Builds the send authorization gate for `account`.
    ///
    /// The gate is tied to the epoch read while the account lock is held, so a
    /// later quiesce or unbind invalidates it. Building it before the deferred
    /// read means a quiesce that runs between the two still fails the send.
    pub(super) async fn session_gate(&self, account: &str) -> Result<SessionGate, ApiError> {
        let binding = self.account(account)?;
        let epoch_rx = binding.send_epoch.subscribe();
        let expected = *epoch_rx.borrow();
        let epoch = Arc::clone(&binding.send_epoch);
        // Holding the entry keeps reclaim/eviction from removing it (and its
        // epoch) while a send may still be paused before use. The watch lets an
        // in-flight frame write be cancelled race-safely.
        Ok(SessionGate::watched(
            move || {
                let _held = &binding;
                *epoch.borrow() == expected
            },
            epoch_rx,
            expected,
        ))
    }

    /// Advances the send epoch so any authorization issued before this point
    /// fails closed, and wakes any in-flight write that is waiting on it.
    fn bump_send_epoch(&self, account: &str) {
        if let Ok(binding) = self.account(account) {
            binding
                .send_epoch
                .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        }
    }

    /// The bounded read/apply loop behind [`BindingCoordinator::reconcile_locked`].
    async fn reconcile_attempts(
        &self,
        account: &str,
        state: &mut BindingState,
    ) -> Result<(), ApiError> {
        for attempt in 0..RECONCILE_MAX_ATTEMPTS {
            let snapshot = match self.store.legacy_binding_and_config(account).await {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    tracing::warn!(
                        %error,
                        attempt,
                        "legacy binding reconciliation could not read the stored binding; retrying"
                    );
                    if attempt == RECONCILE_FAST_ATTEMPTS {
                        tracing::warn!(
                            account = %account,
                            "legacy binding reconciliation is still pending after repeated transient failures"
                        );
                    }
                    tokio::time::sleep(reconcile_backoff(attempt)).await;
                    continue;
                }
            };
            if state.reconciled && state.last == snapshot {
                state.reconcile_deferred = false;
                return Ok(());
            }
            match &snapshot {
                Some((_config, _binding)) => {
                    // The send epoch is advanced by the mutation that made this
                    // binding visible, before its store write. Reconciling the
                    // same snapshot again (recovery) must not invalidate anew.
                    if state.suppressed {
                        // A signed-out account keeps its stored binding but must
                        // not hold or re-establish a legacy session.
                        self.gateway.disconnect(account).await;
                    } else {
                        self.gateway.disconnect_stale(account).await;
                        self.start_receiving_locked(account, state);
                    }
                }
                None => {
                    state
                        .receive_epoch
                        .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    // The unbind that removed the binding advanced the send
                    // epoch before its store write.
                    self.gateway.disconnect(account).await;
                }
            }
            state.last = snapshot;
            state.reconciled = true;
            state.reconcile_deferred = false;
            return Ok(());
        }
        state.reconcile_deferred = true;
        tracing::error!(
            account = %account,
            "legacy binding reconciliation deferred after bounded retries; a bounded recovery owner retries it"
        );
        self.quiesce(account, state).await;
        Err(ApiError::Internal)
    }

    /// Stops inbound delivery and tears down the live gateway session for an
    /// account whose binding could not be confirmed.
    ///
    /// The teardown runs in its own task: a slow runner/actor/image pump must
    /// finish retiring **this** generation even if the awaiting transition
    /// times out or its caller is cancelled. Dropping the `JoinHandle` detaches
    /// the task, it does not abort the teardown.
    pub(super) async fn quiesce(&self, account: &str, state: &mut BindingState) {
        // The gateway is about to stop receiving. Mark the reconcile as not
        // applied, so a recovery that reads the *same* stored snapshot still
        // restarts the receive path instead of clearing the gate over a
        // quiesced gateway.
        state.reconciled = false;
        // Invalidate any receive-start spawned before this teardown, so a start
        // that only runs later cannot install a session after we stopped.
        state
            .receive_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        // Also invalidate sends authorized before this teardown, so none can
        // install or use a session after the account stopped.
        self.bump_send_epoch(account);
        state
            .teardown_pending
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let completion = TeardownCompletion {
            pending: Arc::clone(&state.teardown_pending),
            done: Arc::clone(&state.teardown_done),
        };
        let gateway = Arc::clone(&self.gateway);
        let account_owned = account.to_string();
        let teardown = tokio::spawn(async move {
            let _completion = completion;
            gateway.disconnect(&account_owned).await;
        });
        if tokio::time::timeout(QUIESCE_TIMEOUT, teardown)
            .await
            .is_err()
        {
            tracing::warn!(
                account = %account,
                "gateway teardown is still running; it continues detached so the retiring generation finishes"
            );
        }
    }

    /// Waits (bounded) until every detached teardown for this account finished.
    ///
    /// Replacement reconciliation and clearing the deferred gate both require
    /// this barrier: a teardown task that has not yet taken its generation
    /// snapshot could otherwise retire a replacement installed by recovery.
    async fn await_teardown(&self, state: &BindingState) -> bool {
        let wait = async {
            loop {
                let notified = state.teardown_done.notified();
                if state
                    .teardown_pending
                    .load(std::sync::atomic::Ordering::Acquire)
                    == 0
                {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(TEARDOWN_WAIT, wait).await.is_ok()
    }

    /// Deletes the session of a sign-in the client never consumed and restores
    /// prior enrollment.
    ///
    /// Called with the account lock held, either by the drop guard of a request
    /// cancelled before the handoff or by the owner when the caller leaves
    /// before consuming the commit. The row is provisional, so a failed delete
    /// leaves a token that authenticates nothing and does not count as a live
    /// session; it disappears with the next expiry purge. After deleting this
    /// attempt's token it checks for any remaining live session: a later sign-in
    /// inserts its session before activating, so a remaining session means the
    /// enrollment belongs to that newer attempt and is left alone.
    async fn delete_unconsumed_session(
        &self,
        account: &str,
        digest: TokenDigest,
        prior_enrolled: bool,
    ) {
        if let Err(error) = self.store.delete_session(&digest).await {
            tracing::error!(%error, "could not delete a sign-in session the client never consumed");
        }
        if !prior_enrolled
            && let Ok(false) = self
                .store
                .session_exists_for_user(account, OffsetDateTime::now_utc())
                .await
            && let Err(error) = self
                .store
                .clear_enrolled(account, OffsetDateTime::now_utc())
                .await
        {
            tracing::error!(%error, "could not restore enrollment after an uncommitted sign-in");
        }
    }

    /// Compensation for a sign-in cancelled before its handoff: takes the
    /// account lock and deletes the token.
    pub(super) async fn compensate_session(
        self: &Arc<Self>,
        binding: &Arc<AccountBinding>,
        account: &str,
        digest: TokenDigest,
        prior_enrolled: bool,
    ) {
        // Lock the exact entry this attempt used, which the guard keeps alive.
        let state = Arc::clone(&binding.state).lock_owned().await;
        self.delete_unconsumed_session(account, digest, prior_enrolled)
            .await;
        drop(state);
        self.reclaim(account, binding);
    }

    /// Starts one bounded recovery owner for this deferral episode.
    ///
    /// The account lock is already held, so the spawned task waits for the
    /// caller to finish without interleaving. A missing slot is not an error:
    /// the account stays explicitly gated and the next mutation retries.
    fn schedule_recovery_locked(self: &Arc<Self>, account: &str, state: &mut BindingState) {
        if state.recovery_active {
            return;
        }
        let Ok(permit) = Arc::clone(&self.recovery).try_acquire_owned() else {
            tracing::warn!(
                account = %account,
                "no recovery owner slot is free; leaving reconciliation gated for the next mutation"
            );
            return;
        };
        state.recovery_active = true;
        let coordinator = Arc::clone(self);
        let account = account.to_string();
        tokio::spawn(async move {
            let _permit = permit;
            coordinator.recover_deferred(account).await;
        });
    }

    /// Retries a deferred reconcile in bounded rounds, independent of any
    /// unrelated mutation, then leaves the gate on if it still cannot recover.
    async fn recover_deferred(self: Arc<Self>, account: String) {
        for round in 0..RECOVERY_MAX_ROUNDS {
            if round > 0 {
                tokio::time::sleep(RECOVERY_ROUND_BACKOFF).await;
            }
            let Ok((binding, mut state)) = self.lock(&account).await else {
                return;
            };
            if !state.reconcile_deferred {
                state.recovery_active = false;
                drop(state);
                self.reclaim(&account, &binding);
                return;
            }
            if !self.await_teardown(&state).await {
                tracing::warn!(
                    account = %account,
                    "recovery is waiting for a pending gateway teardown; retrying"
                );
                state.reconcile_deferred = true;
                drop(state);
                continue;
            }
            if state.pending_rollback.is_some()
                && let Err(error) = self.resolve_rollback_locked(&account, &mut state).await
            {
                tracing::warn!(%error, "recovery could not restore the prior binding; retrying");
                state.reconcile_deferred = true;
                drop(state);
                continue;
            }
            let _ = self.reconcile_attempts(&account, &mut state).await;
            if !state.reconcile_deferred {
                state.recovery_active = false;
                drop(state);
                self.reclaim(&account, &binding);
                return;
            }
            drop(state);
        }
        if let Ok((binding, mut state)) = self.lock(&account).await {
            // Exhausted this episode. The state stays deferred and gated; a
            // later mutation may schedule a fresh bounded episode.
            state.recovery_active = false;
            drop(state);
            self.reclaim(&account, &binding);
        }
    }

    /// Writes a bind if it changes the stored binding; returns whether it did.
    ///
    /// It performs no gateway call: the caller reconciles only when this returns
    /// `true`, so a no-op write never retires a generation.
    pub(super) async fn bind_locked(
        &self,
        account: &str,
        host: &str,
        port: u16,
        rtx_account: &str,
        digests: &CredentialDigests,
    ) -> Result<bool, ApiError> {
        let (existing_config, existing_binding) =
            match self.store.legacy_binding_and_config(account).await? {
                Some((config, binding)) => (Some(config), binding),
                None => (None, None),
            };
        let binding = match existing_config.as_ref() {
            Some(config) if config.rtx_account == rtx_account => LegacyBinding::new(
                *digests.primary(),
                Some(*digests.secondary()),
                existing_binding.and_then(|bound| bound.opaque_dword()),
            ),
            _ => LegacyBinding::new(
                *digests.primary(),
                Some(*digests.secondary()),
                Some(allocate_opaque_dword(digests)),
            ),
        };
        if let Some(owner) = self.store.legacy_config_owner(rtx_account).await?
            && owner != account
        {
            return Err(ApiError::Conflict(
                "this RTX account is already bound to another web account".to_string(),
            ));
        }
        let config = LegacyConfig {
            rtx_host: host.to_string(),
            rtx_port: port,
            rtx_account: rtx_account.to_string(),
        };
        if existing_config.as_ref() == Some(&config) && existing_binding.as_ref() == Some(&binding)
        {
            return Ok(false);
        }
        // Retire sends authorized under the old binding *before* the new one
        // becomes visible in the store. An unchanged bind returned above, so it
        // never invalidates. A failed write only wastes one reconnect; a
        // successful one is already covered before visibility.
        self.bump_send_epoch(account);
        self.store
            .bind_legacy(account, binding, config, OffsetDateTime::now_utc())
            .await?;
        Ok(true)
    }

    /// The detached bind mutation: lock, write, reconcile, return.
    #[cfg(test)]
    async fn run_bind(
        self: Arc<Self>,
        account: String,
        host: String,
        port: u16,
        rtx_account: String,
        digests: CredentialDigests,
    ) -> Result<(), ApiError> {
        let (binding, mut state) = self.lock(&account).await?;
        let mut dirty = match self.resolve_rollback_locked(&account, &mut state).await {
            Ok(dirty) => dirty,
            Err(error) => {
                tracing::error!(%error, "could not resolve a dropped sign-in before a bind");
                state.reconcile_deferred = true;
                drop(state);
                self.reclaim(&account, &binding);
                return Err(ApiError::Internal);
            }
        };
        match self
            .bind_locked(&account, &host, port, &rtx_account, &digests)
            .await
        {
            Ok(changed) => dirty |= changed,
            Err(error) => {
                if dirty || state.reconcile_deferred {
                    let _ = self.reconcile_locked(&account, &mut state).await;
                }
                drop(state);
                self.reclaim(&account, &binding);
                return Err(error);
            }
        }
        let result = if dirty || state.reconcile_deferred {
            self.reconcile_locked(&account, &mut state).await
        } else {
            // Same binding, nothing pending: reuse the live session/actor.
            // Still use the epoch-gated start so a later quiesce supersedes it.
            self.start_receiving_locked(&account, &state);
            Ok(())
        };
        drop(state);
        self.reclaim(&account, &binding);
        result
    }

    /// The detached unbind mutation: lock, delete, reconcile, return.
    async fn run_unbind(self: Arc<Self>, account: String) -> Result<bool, ApiError> {
        let (binding, mut state) = self.lock(&account).await?;
        let mut dirty = match self.resolve_rollback_locked(&account, &mut state).await {
            Ok(dirty) => dirty,
            Err(error) => {
                tracing::error!(%error, "could not resolve a dropped sign-in before an unbind");
                state.reconcile_deferred = true;
                drop(state);
                self.reclaim(&account, &binding);
                return Err(ApiError::Internal);
            }
        };
        // The removal makes the binding disappear from the store; retire sends
        // authorized under it before that visibility.
        self.bump_send_epoch(&account);
        let removed = match self.store.unbind_legacy(&account).await {
            Ok(removed) => removed,
            Err(error) => {
                if dirty || state.reconcile_deferred {
                    let _ = self.reconcile_locked(&account, &mut state).await;
                }
                drop(state);
                self.reclaim(&account, &binding);
                return Err(error.into());
            }
        };
        dirty |= removed;
        let result = if dirty || state.reconcile_deferred {
            self.reconcile_locked(&account, &mut state)
                .await
                .map(|()| removed)
        } else {
            Ok(removed)
        };
        drop(state);
        self.reclaim(&account, &binding);
        result
    }

    /// The detached account-wide logout mutation.
    ///
    /// It takes the account's lifecycle gate for writing before the sign-in
    /// lock, so no send can validate a token before this change and dispatch
    /// after it: a send that started earlier holds the gate for reading and
    /// completes first, and one that starts later validates against the new
    /// state. It then runs under the same per-account lock as a sign-in, so the
    /// two cannot interleave: a logout committed before a sign-in is lifted by
    /// that sign-in, and a logout committed after it revokes what it issued.
    /// The durable store call only revokes sessions that existed at `cutoff`; a
    /// session a later sign-in created survives, so a stale logout cannot
    /// defeat a later login.
    pub(super) async fn run_logout(
        self: Arc<Self>,
        account: String,
        cutoff: OffsetDateTime,
    ) -> Result<AccountLogout, ApiError> {
        let (auth_binding, auth) = self.auth_write(&account).await?;
        let (binding, mut state) = self.lock(&account).await?;
        let outcome = match self
            .store
            .logout_account(&account, cutoff, OffsetDateTime::now_utc())
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                drop(state);
                drop(auth);
                self.reclaim(&account, &auth_binding);
                return Err(error.into());
            }
        };
        state.suppressed = outcome.suppressed;
        state.suppression_loaded = true;
        state.suppression_restore_pending = false;
        if outcome.suppressed {
            // The durable suppression is written first, so a send that reads it
            // is never told the account is active while this teardown runs.
            // `quiesce` then invalidates every authorization issued before it
            // and closes the live session, stopping the reconnect supervisor.
            self.quiesce(&account, &mut state).await;
            // Only this branch leaves the gateway in a settled signed-out state,
            // so only it may settle an unresolved first use. A stale logout that
            // kept a newer active session (`suppressed == false`) neither
            // quiesced nor reconciled, so clearing the marker here would lose
            // the receive recovery that newer session still needs; the next
            // authorized request re-validates and applies it instead.
            auth_binding
                .reconcile_required
                .store(false, std::sync::atomic::Ordering::Release);
        }
        // Announce whenever sessions were revoked, including a stale logout
        // that left a newer sign-in alive (`suppressed == false`): the older
        // sockets must still learn that their own tokens are gone, while the
        // newer one revalidates and stays open.
        if outcome.revoked_sessions > 0 {
            let _ = self
                .events
                .send(ServerEvent::AccessRevoked(account.clone()));
        }
        drop(state);
        drop(auth);
        self.reclaim(&account, &binding);
        Ok(outcome)
    }

    /// Restores the temporary binding, then reconciles the prior gateway state.
    ///
    /// A failed restore is recorded as deferred so it is surfaced and retried by
    /// the next mutation/query instead of being silently dropped.
    pub(super) async fn rollback_and_reconcile_locked(
        self: &Arc<Self>,
        account: &str,
        state: &mut BindingState,
    ) {
        // A sign-in that lifted an account-wide logout did so only in memory:
        // the durable flag is cleared when the provisional session is first
        // used (see `AppState::consume_provisional`), so a rolled-back attempt
        // still has it set in the store and a restart stays signed out.
        // Restoring the in-memory state is therefore enough, and there is no
        // restore write that could fail.
        if state.suppression_restore_pending {
            state.suppressed = true;
            state.suppression_loaded = true;
            state.suppression_restore_pending = false;
        }
        if let Err(error) = self.resolve_rollback_locked(account, state).await {
            tracing::error!(%error, "failed to roll back a sign-in's temporary binding");
            state.reconcile_deferred = true;
            // The live gateway may still be serving the temporary binding:
            // stop it before returning so no stale inbound stays active.
            self.quiesce(account, state).await;
            self.schedule_recovery_locked(account, state);
            return;
        }
        let _ = self.reconcile_locked(account, state).await;
    }

    /// The cancellation-independent owner of a sign-in's whole temporary-bind →
    /// LOGIN → rollback transaction.
    ///
    /// It holds the account lock for the entire transaction, so a concurrent
    /// mutation cannot interleave. The temporary write is awaited to completion
    /// *before* the cancellation flag is consulted, so a delayed SQLite commit
    /// always settles before the rollback. `cancel` is set by the caller's drop
    /// guard; if it is set at any point the task restores the prior binding and
    /// gateway (tearing down any session the LOGIN established) and reports
    /// success without a web session being issued.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_sign_in(
        self: Arc<Self>,
        account: String,
        host: String,
        port: u16,
        digests: CredentialDigests,
        cancel: Arc<std::sync::atomic::AtomicBool>,
        ready: tokio::sync::oneshot::Sender<Result<SignInReady, ApiError>>,
        decision: tokio::sync::oneshot::Receiver<SignInDecision>,
        commit: tokio::sync::oneshot::Sender<Result<(), ApiError>>,
        consumed: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<(), ApiError> {
        let cancelled = || cancel.load(std::sync::atomic::Ordering::SeqCst);
        // Hold the lifecycle gate for the whole transaction so no send can
        // validate a token before this sign-in and dispatch after it. It is
        // taken before the account lock, matching the send path's order.
        let (_auth_binding, auth) = self.auth_write(&account).await?;
        let (binding, mut state) = self.lock(&account).await?;

        if let Err(error) = self.resolve_rollback_locked(&account, &mut state).await {
            tracing::error!(%error, "could not resolve a dropped sign-in before a new attempt");
            state.reconcile_deferred = true;
            drop(state);
            self.reclaim(&account, &binding);
            return Err(ApiError::Internal);
        }
        // The caller may already be gone before the lock was taken: nothing has
        // been written, so there is nothing to roll back.
        if cancelled() {
            drop(state);
            self.reclaim(&account, &binding);
            return Ok(());
        }

        // A sign-in establishes a new live session too. Do not do that while a
        // detached teardown for this account is still pending: the teardown may
        // not yet have taken its generation snapshot and could retire the session
        // this attempt establishes. If it does not clear in the bound, stay gated.
        if !self.await_teardown(&state).await {
            tracing::error!(
                account = %account,
                "a gateway teardown is still pending; the sign-in stays gated"
            );
            state.reconcile_deferred = true;
            self.schedule_recovery_locked(&account, &mut state);
            drop(state);
            self.reclaim(&account, &binding);
            return Err(ApiError::Internal);
        }

        // Captured under the account lock, so a concurrent sign-in cannot
        // change it between this read and the session write.
        let prior_enrolled = match self.store.is_enrolled(&account).await {
            Ok(enrolled) => enrolled,
            Err(error) => {
                tracing::error!(%error, "could not read the prior enrollment state");
                drop(state);
                self.reclaim(&account, &binding);
                return Err(ApiError::Internal);
            }
        };

        let previous = match self.store.legacy_binding_and_config(&account).await? {
            Some((config, binding)) => (Some(config), binding),
            None => (None, None),
        };
        self.store
            .upsert_account(&account, &account, Realm::Rtx, OffsetDateTime::now_utc())
            .await?;

        state.pending_rollback = Some(previous);
        state.transaction_active = true;
        state.reconciled = false;

        // The temporary write is awaited fully before cancellation is checked.
        // A delayed commit therefore lands *before* any rollback.
        if let Err(error) = self
            .bind_locked(&account, &host, port, &account, &digests)
            .await
        {
            self.rollback_and_reconcile_locked(&account, &mut state)
                .await;
            state.transaction_active = false;
            drop(state);
            self.reclaim(&account, &binding);
            return Err(error);
        }

        if cancelled() {
            self.rollback_and_reconcile_locked(&account, &mut state)
                .await;
            state.transaction_active = false;
            drop(state);
            self.reclaim(&account, &binding);
            return Ok(());
        }

        let outcome = self.gateway.sign_in(&account).await;
        if cancelled() {
            // The LOGIN completed but the caller is gone: discard the session.
            self.rollback_and_reconcile_locked(&account, &mut state)
                .await;
            state.transaction_active = false;
            drop(state);
            self.reclaim(&account, &binding);
            return Ok(());
        }

        // Three-phase handoff. The owner publishes readiness and keeps the
        // lifecycle lock while the request issues the web session and accepts.
        // After its own final commit it hands the commit to the request and
        // waits for the request to confirm it actually returned the session.
        // A request dropped before either step is observed here, under the same
        // lock, so its token is compensated before a queued logout can run.
        match login_failure(outcome) {
            Some(error) => {
                self.rollback_and_reconcile_locked(&account, &mut state)
                    .await;
                let _ = ready.send(Err(error));
                false
            }
            None => {
                if ready
                    .send(Ok(SignInReady {
                        prior_enrolled,
                        binding: Arc::clone(&binding),
                    }))
                    .is_err()
                {
                    // The request disappeared before the handoff.
                    self.rollback_and_reconcile_locked(&account, &mut state)
                        .await;
                    false
                } else {
                    match decision.await {
                        Ok(SignInDecision::Accept { digest }) => {
                            if cancelled() {
                                // The caller withdrew before the final commit:
                                // keep the restore point and put the prior
                                // binding back. Its guard deletes the token.
                                self.rollback_and_reconcile_locked(&account, &mut state)
                                    .await;
                                false
                            } else {
                                // A successful credential login is the only event
                                // that lifts an account-wide logout. It lifts it
                                // in memory now so the final reconcile may restart
                                // the receive path, but the durable flag is left
                                // set: the issued session is provisional and its
                                // first use activates it and clears the flag in
                                // one store transaction. A crash, a rollback or a
                                // client that never uses the token therefore
                                // leaves the account durably signed out.
                                if state.suppressed {
                                    state.suppression_restore_pending = true;
                                    state.suppressed = false;
                                    state.suppression_loaded = true;
                                }
                                // The restore point stays until the final
                                // reconcile commits, so a failure or withdrawal
                                // can still undo the temporary binding.
                                match self.reconcile_locked(&account, &mut state).await {
                                    Ok(()) if !cancelled() => {
                                        // Test seam: the binding is reconciled,
                                        // the caller has not received the token.
                                        #[cfg(test)]
                                        self.pause_before_commit_handoff().await;
                                        // Hand the commit to the caller and wait
                                        // for it to consume the result, still
                                        // holding the lifecycle lock. A caller
                                        // that leaves first never received the
                                        // token, so this attempt is compensated
                                        // here. Deletion failure is harmless: a
                                        // provisional row authenticates nothing
                                        // and does not count as a live session.
                                        let handed = commit.send(Ok(())).is_ok();
                                        let consumed = handed && consumed.await.is_ok();
                                        if consumed {
                                            state.pending_rollback = None;
                                            state.suppression_restore_pending = false;
                                            true
                                        } else {
                                            self.delete_unconsumed_session(
                                                &account,
                                                digest,
                                                prior_enrolled,
                                            )
                                            .await;
                                            if state.suppression_restore_pending {
                                                // Never durably lifted, so putting
                                                // the in-memory signed-out state
                                                // back is the whole compensation.
                                                state.suppressed = true;
                                                state.suppression_loaded = true;
                                                self.quiesce(&account, &mut state).await;
                                            }
                                            state.suppression_restore_pending = false;
                                            state.pending_rollback = None;
                                            false
                                        }
                                    }
                                    _ => {
                                        // The token was already written by the
                                        // caller and is unconsumed: delete it,
                                        // then restore the prior binding (the
                                        // rollback restores the in-memory
                                        // suppression, which the provisional
                                        // session never lifted durably).
                                        self.delete_unconsumed_session(
                                            &account,
                                            digest,
                                            prior_enrolled,
                                        )
                                        .await;
                                        self.rollback_and_reconcile_locked(&account, &mut state)
                                            .await;
                                        let _ = commit.send(Err(ApiError::Internal));
                                        false
                                    }
                                }
                            }
                        }
                        _ => {
                            // Rejected, or the request dropped its decision
                            // sender before the handoff.
                            self.rollback_and_reconcile_locked(&account, &mut state)
                                .await;
                            false
                        }
                    }
                }
            }
        };
        state.transaction_active = false;
        drop(state);
        drop(auth);
        self.reclaim(&account, &binding);
        Ok(())
    }
}

impl AppState {
    /// Awaits a detached mutation, failing rather than reporting success when it
    /// has not completed within [`MUTATION_WAIT`].
    ///
    /// Dropping the timeout future drops the `JoinHandle`, which detaches the
    /// mutation instead of cancelling it; the task still completes the write and
    /// reconciliation in the background.
    pub(super) async fn await_mutation<T>(
        handle: tokio::task::JoinHandle<Result<T, ApiError>>,
    ) -> Result<T, ApiError> {
        match tokio::time::timeout(MUTATION_WAIT, handle).await {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => {
                tracing::error!(%error, "legacy binding mutation task ended unexpectedly");
                Err(ApiError::Internal)
            }
            Err(_) => {
                tracing::warn!(
                    "legacy binding mutation is still reconciling; reporting failure instead of success"
                );
                Err(ApiError::Internal)
            }
        }
    }

    /// Test-only: whether the account has an unresolved first use.
    #[cfg(test)]
    pub(super) fn reconcile_required_for_test(&self, user_id: &str) -> bool {
        self.binding.reconcile_required(user_id)
    }

    /// Test-only: hold the account binding lock to observe serialization.
    #[cfg(test)]
    pub(super) async fn binding_guard_for_test(
        &self,
        user_id: &str,
    ) -> tokio::sync::OwnedMutexGuard<BindingState> {
        self.binding
            .lock(user_id)
            .await
            .expect("binding lock reservation")
            .1
    }

    /// Test-only: number of per-account coordinator entries currently held.
    #[cfg(test)]
    pub(super) fn binding_account_count_for_test(&self) -> usize {
        self.binding
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Test-only: whether the account's detached mutation has finished and left
    /// no rollback or deferred reconciliation behind.
    #[cfg(test)]
    pub(super) async fn binding_settled_for_test(&self, user_id: &str) -> bool {
        let binding = {
            let accounts = self
                .binding
                .accounts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            accounts.get(user_id).cloned()
        };
        match binding {
            None => true,
            Some(binding) => match binding.state.try_lock() {
                Ok(guard) => {
                    !guard.reconcile_deferred
                        && !guard.transaction_active
                        && !guard.recovery_active
                        && guard.pending_rollback.is_none()
                        && guard
                            .teardown_pending
                            .load(std::sync::atomic::Ordering::Acquire)
                            == 0
                        && guard
                            .receive_starts_pending
                            .load(std::sync::atomic::Ordering::Acquire)
                            == 0
                }
                Err(_) => false,
            },
        }
    }

    /// Binds the web account's own legacy RTX account.
    ///
    /// A test-only domain helper: it keeps the coordinator's bind, replace and
    /// rollback mechanics exercisable against an explicit address, and a
    /// production build does not compile it. The only runtime entrypoint that
    /// writes a binding is the credential sign-in, which binds this process's
    /// runtime RTX endpoint.
    ///
    /// The password borrow is used here and only here: it is narrowed and
    /// hashed into the two compatibility digests inside this call, and no
    /// reachable code path past this point can retain it. The stored row holds
    /// the digests, the server address and the RTX account name — never the
    /// password, never a digest in any response.
    ///
    /// The opaque dword of an existing binding for the same RTX account is
    /// reused; a binding to a different RTX account gets a fresh dword. The
    /// binding and configuration are replaced together in one store
    /// transaction, so no orphaned configuration is left behind.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidRequest`] for an invalid host, port, account or
    /// password shape; [`ApiError::Conflict`] when another web account already
    /// holds the RTX account; [`ApiError::Internal`] for backend failures.
    #[cfg(test)]
    pub async fn bind_legacy(
        &self,
        user_id: &str,
        server_host: &str,
        server_port: u16,
        rtx_account: &str,
        password: &NarrowedPassword<'_>,
    ) -> Result<(), ApiError> {
        // Validate and derive before touching the coordinator: an invalid
        // request must not create a per-account coordinator entry.
        LegacyConfig::validate(server_host, server_port, rtx_account)
            .map_err(legacy_config_api_error)?;
        let digests = derive_password_digests(password)?;

        // Reserve before spawning so a burst cannot create unbounded owner
        // tasks; an exhausted budget is an explicit overload error.
        let permit = self.binding.try_reserve()?;
        // The detached task owns the write and the reconciliation from before
        // the commit. Dropping this request only drops the `JoinHandle`; the
        // task finishes the mutation.
        let coordinator = Arc::clone(&self.binding);
        let account = user_id.to_string();
        let host = server_host.to_string();
        let rtx = rtx_account.to_string();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            coordinator
                .run_bind(account, host, server_port, rtx, digests)
                .await
        });
        Self::await_mutation(handle).await
    }

    /// Removes the web account's legacy binding and configuration.
    ///
    /// Any live legacy session for the account is closed; the next message to
    /// the account therefore reports `unavailable` instead of pretending a
    /// session still exists.
    pub async fn unbind_legacy(&self, user_id: &str) -> Result<bool, ApiError> {
        let permit = self.binding.try_reserve()?;
        let coordinator = Arc::clone(&self.binding);
        let account = user_id.to_string();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            coordinator.run_unbind(account).await
        });
        Self::await_mutation(handle).await
    }

    /// The web account's legacy binding state, excluding every secret.
    ///
    /// The address fields describe this process's runtime RTX endpoint, never
    /// the address a stored row carries: a row written by an older server or by
    /// a stale configuration must not be advertised as the effective upstream.
    ///
    /// `Ok(None)` means the account has no binding; a backend failure is an
    /// error rather than a silent `None`.
    ///
    /// # Errors
    ///
    /// [`ApiError::Internal`] when the gateway could not be reconciled, and
    /// [`ApiError::ProviderUnavailable`] when this process has no runtime RTX
    /// endpoint.
    pub async fn legacy_binding_state(
        &self,
        user_id: &str,
    ) -> Result<Option<LegacyBindingView>, ApiError> {
        // Surface a gateway that could not be reconciled instead of serving the
        // stored binding as if it were live. This lookup never creates an entry.
        if self.binding.reconcile_deferred(user_id).await {
            return Err(ApiError::Internal);
        }
        let Some(config) = self.store.legacy_config(user_id).await? else {
            return Ok(None);
        };
        let Some(endpoint) = self.config.rtx_endpoint.as_ref() else {
            return Err(ApiError::ProviderUnavailable(
                "this server has no configured RTX upstream".to_string(),
            ));
        };
        let session_connected = self.gateway.is_connected(user_id).await;
        Ok(Some(LegacyBindingView {
            server_host: endpoint.host().to_string(),
            server_port: endpoint.port(),
            rtx_account: config.rtx_account,
            session_connected,
        }))
    }
}

/// Maps a configuration validation failure to its client-facing error.
#[cfg(test)]
fn legacy_config_api_error(error: StoreError) -> ApiError {
    match error {
        StoreError::InvalidLegacyConfig(detail) => ApiError::InvalidRequest(detail),
        // Validation can produce no other variant today; any future variant
        // stays an opaque internal failure.
        _ => ApiError::Internal,
    }
}
