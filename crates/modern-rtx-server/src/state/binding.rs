use super::ServerEvent;
use super::directory::DirectorySyncCoordinator;
#[cfg(test)]
use super::session::HandoffPause;
use crate::gateway::LegacyGateway;
use crate::store::{LegacyBinding, LegacyConfig, Store};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;

mod accounts;
mod activation;
mod guards;
mod legacy;
mod mutations;
mod reconciliation;
mod recovery;
mod sign_in;
#[cfg(test)]
mod test_hooks;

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
