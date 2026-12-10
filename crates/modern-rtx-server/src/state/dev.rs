use std::sync::Arc;

use modern_rtx_protocol::{
    CreateSessionResponse, DirectoryStatus, Message, Realm, SendMessageRequest,
};
use time::OffsetDateTime;

use crate::error::ApiError;
use crate::gateway::LegacyGateway;
use crate::provider::Account;
use crate::store::Store;

use super::config::Config;
use super::{AppState, ServerEvent};

impl AppState {
    /// Builds the state of the development-only mock.
    ///
    /// The gateway must be the [`crate::dev_mock::DevMockGateway`] built from
    /// the same control value. The store is expected to be in-memory; nothing
    /// here opens a socket.
    #[cfg(feature = "dev-mock")]
    pub fn with_store_components_and_dev_mock(
        config: Config,
        store: Arc<dyn Store>,
        gateway: Arc<dyn LegacyGateway>,
        dev_mock: Arc<crate::dev_mock::DevMock>,
    ) -> Self {
        dev_mock.text().attach_store(Arc::clone(&store));
        let mut state = Self::with_store_and_components(config, store, gateway);
        state.dev_mock = Some(dev_mock);
        state
            .binding
            .dev_mock_directory
            .store(true, std::sync::atomic::Ordering::Release);
        state
    }

    /// Whether this process was started as the development-only mock.
    #[cfg(feature = "dev-mock")]
    pub fn is_dev_mock(&self) -> bool {
        self.config.dev_mock && self.dev_mock.is_some()
    }

    /// The fixed synthetic accounts the dev mock exposes.
    #[cfg(feature = "dev-mock")]
    pub fn dev_accounts(&self) -> Vec<(String, String)> {
        crate::dev_mock::DEV_ACCOUNTS
            .iter()
            .map(|(id, display)| ((*id).to_string(), (*display).to_string()))
            .collect()
    }

    /// Writes the fixed synthetic accounts into the in-memory store.
    ///
    /// They are activated from the start, so a message to an account that is
    /// not currently signed in is stored as the recipient's history instead of
    /// being routed to a network gateway.
    #[cfg(feature = "dev-mock")]
    pub async fn seed_dev_accounts(&self) -> Result<(), ApiError> {
        let now = OffsetDateTime::now_utc();
        for (id, display) in crate::dev_mock::DEV_ACCOUNTS {
            self.store
                .upsert_account(id, display, Realm::Rtx, now)
                .await?;
            self.store.set_enrolled(id, now).await?;
        }
        Ok(())
    }

    /// Dev-only sign-in.
    ///
    /// It accepts only a fixed synthetic account and the fixed sentinel
    /// password, and it never derives a persisted credential, writes a legacy
    /// binding or contacts a real RTX server. Any other account name or password
    /// is `401`, so a real RTX credential can never be accepted by the mock.
    #[cfg(feature = "dev-mock")]
    pub async fn dev_sign_in(
        &self,
        user_id: &str,
        password: &str,
    ) -> Result<CreateSessionResponse, ApiError> {
        if !crate::dev_mock::is_dev_account(user_id)
            || password != crate::dev_mock::DEV_SENTINEL_PASSWORD
        {
            return Err(ApiError::Unauthorized);
        }
        let Some(_dev_mock) = self.dev_mock.as_ref() else {
            return Err(ApiError::ProviderUnavailable(
                "this process is not the development-only mock".to_string(),
            ));
        };
        // The sign-in is only reported as a success after the real 0400/0412
        // LOGIN against this process's loopback port-8000 peer completes. A
        // synthetic account name and the sentinel password are not enough.
        if !matches!(
            self.gateway.sign_in(user_id).await,
            crate::gateway::LoginOutcome::Connected
        ) {
            return Err(ApiError::ProviderUnavailable(
                "the dev-mock loopback session did not complete LOGIN".to_string(),
            ));
        }
        let display = crate::dev_mock::dev_display_name(user_id).unwrap_or(user_id);
        let account = Account {
            user_id: user_id.to_string(),
            display_name: display.to_string(),
            realm: Realm::Rtx,
        };
        let response = self.issue_session(&account, true).await?;
        // Sign-in cleared the durable logout suppression; bring the cached
        // in-memory flag in line so the directory sync is allowed to start, then
        // run the ordinary coordinator path. There is no direct snapshot write.
        let binding = self.binding.account(user_id)?;
        {
            let mut state = binding.state.lock().await;
            self.binding
                .refresh_suppression(user_id, &mut state)
                .await
                .map_err(ApiError::from)?;
        }
        self.binding.start_directory_sync(user_id).await?;
        Ok(response)
    }

    /// Selects the synthetic directory fixture and scenario, then starts a real
    /// sync through the ordinary coordinator.
    ///
    /// The new settings take effect for the next transfer and apply to every
    /// synthetic account: this is one process-wide dev control. The sync is
    /// subject to the same coalescing and cooldown as any other refresh.
    #[cfg(feature = "dev-mock")]
    pub async fn dev_configure_directory(
        &self,
        user_id: &str,
        scenario: &str,
        members: Option<usize>,
        departments: Option<usize>,
    ) -> Result<
        (
            crate::dev_directory::DirectoryScenario,
            crate::dev_directory::SyntheticDirectoryConfig,
            DirectoryStatus,
        ),
        ApiError,
    > {
        use crate::dev_directory::{DirectoryScenario, SyntheticDirectoryConfig};

        if !crate::dev_mock::is_dev_account(user_id) {
            return Err(ApiError::InvalidRequest(
                "the dev mock only controls its fixed synthetic accounts".to_string(),
            ));
        }
        let Some(dev_mock) = self.dev_mock.as_ref() else {
            return Err(ApiError::ProviderUnavailable(
                "this process is not the development-only mock".to_string(),
            ));
        };
        let scenario = DirectoryScenario::parse(scenario)
            .ok_or_else(|| ApiError::InvalidRequest("unknown directory scenario".to_string()))?;
        let current = dev_mock.directory_settings().0;
        let config = SyntheticDirectoryConfig {
            members: members.unwrap_or(current.members),
            departments: departments.unwrap_or(current.departments),
        };
        config
            .validate()
            .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
        dev_mock.configure_directory(config, scenario);
        let status = self.refresh_directory(user_id).await?;
        Ok((scenario, config, status))
    }

    /// Sets the synthetic legacy connection state of one dev account.
    ///
    /// `false` closes the loopback text session and every socket it owns;
    /// `true` re-establishes a new one and completes LOGIN before reporting the
    /// answer. The returned flag is read back from the real session, never
    /// assumed.
    #[cfg(feature = "dev-mock")]
    pub async fn dev_set_connected(
        &self,
        user_id: &str,
        connected: bool,
    ) -> Result<bool, ApiError> {
        if !crate::dev_mock::is_dev_account(user_id) {
            return Err(ApiError::InvalidRequest(
                "the dev mock only controls its fixed synthetic accounts".to_string(),
            ));
        }
        if self.dev_mock.is_none() {
            return Err(ApiError::ProviderUnavailable(
                "this process is not the development-only mock".to_string(),
            ));
        }
        if connected {
            if !matches!(
                self.gateway.sign_in(user_id).await,
                crate::gateway::LoginOutcome::Connected
            ) {
                return Ok(false);
            }
        } else {
            self.gateway.disconnect(user_id).await;
        }
        Ok(self.gateway.is_connected(user_id).await)
    }

    /// Selects the one-shot fault the next text send of `user_id` consumes.
    #[cfg(feature = "dev-mock")]
    pub fn dev_set_fault(
        &self,
        user_id: &str,
        fault: Option<crate::dev_text::DevTextFault>,
    ) -> Result<Option<crate::dev_text::DevTextFault>, ApiError> {
        if !crate::dev_mock::is_dev_account(user_id) {
            return Err(ApiError::InvalidRequest(
                "the dev mock only controls its fixed synthetic accounts".to_string(),
            ));
        }
        let Some(dev_mock) = self.dev_mock.as_ref() else {
            return Err(ApiError::ProviderUnavailable(
                "this process is not the development-only mock".to_string(),
            ));
        };
        dev_mock.text().set_fault(user_id, fault);
        Ok(dev_mock.text().fault(user_id))
    }

    /// The safe loopback text counters of this process.
    #[cfg(feature = "dev-mock")]
    pub fn dev_text_snapshot(&self) -> Option<crate::dev_text::DevTextSnapshot> {
        self.dev_mock.as_ref().map(|mock| mock.text().snapshot())
    }

    /// Selects the one-shot file fault the next relevant transfer consumes.
    #[cfg(feature = "dev-mock")]
    pub fn dev_set_attachment_fault(
        &self,
        user_id: &str,
        fault: Option<crate::dev_files::DevAttachmentFault>,
    ) -> Result<Option<crate::dev_files::DevAttachmentFault>, ApiError> {
        if !crate::dev_mock::is_dev_account(user_id) {
            return Err(ApiError::InvalidRequest(
                "the dev mock only controls its fixed synthetic accounts".to_string(),
            ));
        }
        let Some(dev_mock) = self.dev_mock.as_ref() else {
            return Err(ApiError::ProviderUnavailable(
                "this process is not the development-only mock".to_string(),
            ));
        };
        dev_mock.text().set_attachment_fault(user_id, fault);
        Ok(dev_mock.text().attachment_fault(user_id))
    }

    /// Stores a simulated incoming message from a synthetic peer.
    ///
    /// The message goes through the ordinary accept path and store, so it is
    /// announced on the WebSocket and is part of the recipient's history. With
    /// `with_image` or `with_file`, a fixed synthetic attachment is written
    /// afterwards; neither is a real capture and neither ever leaves this
    /// process's memory.
    #[cfg(feature = "dev-mock")]
    pub async fn dev_inject_incoming(
        &self,
        recipient_id: &str,
        peer: &str,
        body: &str,
        with_image: bool,
        with_file: bool,
    ) -> Result<Message, ApiError> {
        if !crate::dev_mock::is_dev_account(recipient_id) || !crate::dev_mock::is_dev_account(peer)
        {
            return Err(ApiError::InvalidRequest(
                "the dev mock only injects between its fixed synthetic accounts".to_string(),
            ));
        }
        if with_image && with_file {
            return Err(ApiError::InvalidRequest(
                "one simulated message may carry an image or a file, not both".to_string(),
            ));
        }
        if recipient_id == peer {
            return Err(ApiError::InvalidRequest(
                "the simulated peer must differ from the recipient".to_string(),
            ));
        }
        let mut message = self
            .accept_message_for_account(
                peer,
                SendMessageRequest {
                    recipient_id: recipient_id.to_string(),
                    client_message_id: uuid::Uuid::new_v4().to_string(),
                    body: body.to_string(),
                    image: None,
                    file: None,
                },
            )
            .await?;
        let saved = if with_image {
            self.store
                .save_message_image(
                    &message.message_id,
                    "image/png",
                    crate::dev_mock::DEV_IMAGE_PNG,
                    OffsetDateTime::now_utc(),
                )
                .await
        } else if with_file {
            self.store
                .save_message_file(
                    &message.message_id,
                    crate::dev_mock::DEV_FILE_NAME,
                    crate::dev_mock::DEV_FILE_BYTES,
                    OffsetDateTime::now_utc(),
                )
                .await
        } else {
            return Ok(message);
        };
        saved?;
        if let Some(refreshed) = self.store.message(&message.message_id).await? {
            let _ = self
                .events
                .send(ServerEvent::Message(Box::new(refreshed.clone())));
            message = refreshed;
        }
        Ok(message)
    }
}
