use super::{
    BindingCoordinator, BindingState, RECONCILE_FAST_ATTEMPTS, RECONCILE_MAX_ATTEMPTS,
    reconcile_backoff,
};
use crate::error::ApiError;
use crate::gateway::ReceiveGate;
use crate::store::StoreError;
use std::sync::Arc;
use time::OffsetDateTime;

impl BindingCoordinator {
    /// Re-reads the durable suppression into `state`, replacing the cached one.
    pub(in crate::state) async fn refresh_suppression(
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
    pub(super) async fn resolve_rollback_locked(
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
    pub(in crate::state) async fn reconcile_locked(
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
    pub(super) fn start_receiving_locked(&self, account: &str, state: &BindingState) {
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

    /// The bounded read/apply loop behind [`BindingCoordinator::reconcile_locked`].
    pub(super) async fn reconcile_attempts(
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

    /// Restores the temporary binding, then reconciles the prior gateway state.
    ///
    /// A failed restore is recorded as deferred so it is surfaced and retried by
    /// the next mutation/query instead of being silently dropped.
    pub(in crate::state) async fn rollback_and_reconcile_locked(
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
}
