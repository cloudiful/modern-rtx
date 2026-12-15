use super::super::session::TeardownCompletion;
use super::{
    BindingCoordinator, BindingState, QUIESCE_TIMEOUT, RECOVERY_MAX_ROUNDS, RECOVERY_ROUND_BACKOFF,
    TEARDOWN_WAIT,
};
use std::sync::Arc;

impl BindingCoordinator {
    /// Stops inbound delivery and tears down the live gateway session for an
    /// account whose binding could not be confirmed.
    ///
    /// The teardown runs in its own task: a slow runner/actor/image pump must
    /// finish retiring **this** generation even if the awaiting transition
    /// times out or its caller is cancelled. Dropping the `JoinHandle` detaches
    /// the task, it does not abort the teardown.
    pub(in crate::state) async fn quiesce(&self, account: &str, state: &mut BindingState) {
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
    pub(super) async fn await_teardown(&self, state: &BindingState) -> bool {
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

    /// Starts one bounded recovery owner for this deferral episode.
    ///
    /// The account lock is already held, so the spawned task waits for the
    /// caller to finish without interleaving. A missing slot is not an error:
    /// the account stays explicitly gated and the next mutation retries.
    pub(super) fn schedule_recovery_locked(
        self: &Arc<Self>,
        account: &str,
        state: &mut BindingState,
    ) {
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
}
