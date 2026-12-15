use super::super::ServerEvent;
use super::super::session::allocate_opaque_dword;
use super::BindingCoordinator;
use crate::error::ApiError;
use crate::store::{AccountLogout, LegacyBinding, LegacyConfig};
use modern_rtx_legacy_protocol::credential::CredentialDigests;
use std::sync::Arc;
use time::OffsetDateTime;

impl BindingCoordinator {
    /// Writes a bind if it changes the stored binding; returns whether it did.
    ///
    /// It performs no gateway call: the caller reconciles only when this returns
    /// `true`, so a no-op write never retires a generation.
    pub(in crate::state) async fn bind_locked(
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

    /// The detached unbind mutation: lock, delete, reconcile, return.
    pub(super) async fn run_unbind(self: Arc<Self>, account: String) -> Result<bool, ApiError> {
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
    pub(in crate::state) async fn run_logout(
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
}
