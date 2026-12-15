use super::super::AppState;
use super::super::session::HandoffPause;
use super::super::session::derive_password_digests;
use super::{BindingCoordinator, BindingState};
use crate::error::ApiError;
use crate::store::{LegacyConfig, StoreError};
use modern_rtx_legacy_protocol::credential::CredentialDigests;
use modern_rtx_legacy_protocol::credential::NarrowedPassword;
use std::sync::Arc;

impl BindingCoordinator {
    /// Test-only: install a pause after a sign-in's reconcile, before the
    /// commit handoff.
    #[cfg(test)]
    pub(in crate::state) fn set_commit_handoff_pause_for_test(&self, pause: Arc<HandoffPause>) {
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
    pub(super) async fn pause_before_commit_handoff(&self) {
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
    pub(in crate::state) fn set_activation_pause_for_test(&self, pause: Arc<HandoffPause>) {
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
    pub(super) async fn pause_after_activation(&self) {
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
    pub(in crate::state) fn set_send_authorization_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .send_authorization_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: pause after authentication, before the send gate.
    ///
    /// One-shot, so one installed pause covers exactly one send.
    #[cfg(test)]
    pub(in crate::state) async fn pause_before_send_gate(&self) {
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
    pub(in crate::state) fn set_send_gate_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .send_gate_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: install a pause inside a directory commit, after revalidation.
    #[cfg(test)]
    pub(in crate::state) fn set_directory_commit_pause_for_test(&self, pause: Arc<HandoffPause>) {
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
    pub(in crate::state) async fn pause_before_directory_write(&self) {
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
    pub(in crate::state) async fn pause_after_send_check(&self) {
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
}

impl AppState {
    /// Test-only: whether the account has an unresolved first use.
    #[cfg(test)]
    pub(in crate::state) fn reconcile_required_for_test(&self, user_id: &str) -> bool {
        self.binding.reconcile_required(user_id)
    }

    /// Test-only: hold the account binding lock to observe serialization.
    #[cfg(test)]
    pub(in crate::state) async fn binding_guard_for_test(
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
    pub(in crate::state) fn binding_account_count_for_test(&self) -> usize {
        self.binding
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Test-only: whether the account's detached mutation has finished and left
    /// no rollback or deferred reconciliation behind.
    #[cfg(test)]
    pub(in crate::state) async fn binding_settled_for_test(&self, user_id: &str) -> bool {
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
