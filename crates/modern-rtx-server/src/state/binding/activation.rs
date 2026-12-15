use super::{AccountBinding, BindingCoordinator};
use crate::error::ApiError;
use crate::store::TokenDigest;
use std::sync::Arc;
use time::OffsetDateTime;

impl BindingCoordinator {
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
    pub(in crate::state) async fn activate_session(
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
}
