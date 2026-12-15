use super::{AccountBinding, BindingCoordinator, BindingState};
use crate::error::ApiError;
use crate::gateway::SessionGate;
use std::sync::Arc;

impl BindingCoordinator {
    pub(in crate::state) async fn lock(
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
    pub(in crate::state) async fn auth_read(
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
    pub(super) async fn auth_write(
        &self,
        account: &str,
    ) -> Result<(Arc<AccountBinding>, tokio::sync::OwnedRwLockWriteGuard<()>), ApiError> {
        let binding = self.account(account)?;
        let guard = Arc::clone(&binding.auth).write_owned().await;
        Ok((binding, guard))
    }

    /// Builds the send authorization gate for `account`.
    ///
    /// The gate is tied to the epoch read while the account lock is held, so a
    /// later quiesce or unbind invalidates it. Building it before the deferred
    /// read means a quiesce that runs between the two still fails the send.
    pub(in crate::state) async fn session_gate(
        &self,
        account: &str,
    ) -> Result<SessionGate, ApiError> {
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
    pub(super) fn bump_send_epoch(&self, account: &str) {
        if let Ok(binding) = self.account(account) {
            binding
                .send_epoch
                .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        }
    }
}
