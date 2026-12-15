use super::{AccountBinding, BindingCoordinator, MAX_BINDING_ACCOUNTS};
use crate::error::ApiError;
use std::sync::Arc;

impl BindingCoordinator {
    /// Reserves a slot for one owner task, or reports explicit overload.
    ///
    /// Called **before** spawning, so a burst cannot create unbounded tasks.
    pub(in crate::state) fn try_reserve(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
        Arc::clone(&self.inflight).try_acquire_owned().map_err(|_| {
            ApiError::CapacityExceeded(
                "legacy binding coordination is busy; retry shortly".to_string(),
            )
        })
    }

    /// Looks up or creates one account's coordination entry.
    ///
    /// At the hard cap it evicts only an entry that no other holder references
    /// (`Arc::strong_count == 1` under the map lock, so no request or task can
    /// be using it) and that has no unresolved state. If no such entry exists it
    /// reports explicit overload instead of growing the map or splitting a lock.
    pub(in crate::state) fn account(&self, account: &str) -> Result<Arc<AccountBinding>, ApiError> {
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
    pub(in crate::state) fn reclaim(&self, account: &str, binding: &Arc<AccountBinding>) {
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
    pub(in crate::state) async fn reconcile_deferred(&self, account: &str) -> bool {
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

    /// Whether this account has an unresolved first use.
    ///
    /// A read-only map lookup: normal requests take this path on every
    /// authenticated call, so it must neither create an entry nor reconcile.
    pub(in crate::state) fn reconcile_required(&self, account: &str) -> bool {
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
}
