use super::super::{AppState, LegacyBindingView};
use super::MUTATION_WAIT;
use crate::error::ApiError;
use std::sync::Arc;

impl AppState {
    /// Awaits a detached mutation, failing rather than reporting success when it
    /// has not completed within [`MUTATION_WAIT`].
    ///
    /// Dropping the timeout future drops the `JoinHandle`, which detaches the
    /// mutation instead of cancelling it; the task still completes the write and
    /// reconciliation in the background.
    pub(in crate::state) async fn await_mutation<T>(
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
