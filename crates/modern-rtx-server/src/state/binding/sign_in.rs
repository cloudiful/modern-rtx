use super::super::session::{SignInDecision, SignInReady, login_failure};
use super::{AccountBinding, BindingCoordinator};
use crate::error::ApiError;
use crate::store::TokenDigest;
use modern_rtx_legacy_protocol::credential::CredentialDigests;
use modern_rtx_protocol::Realm;
use std::sync::Arc;
use time::OffsetDateTime;

impl BindingCoordinator {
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
    pub(in crate::state) async fn compensate_session(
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
    pub(in crate::state) async fn run_sign_in(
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
