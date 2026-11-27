//! Development-only mock environment.
//!
//! This module is compiled only with the `dev-mock` feature and is used by the
//! separate `modern-rtx-dev-mock` binary. Sign-in is a fixed sentinel password
//! for a fixed set of synthetic accounts, and message "delivery" goes back into
//! this process's own store through the normal inbound sink.
//!
//! The directory is one real protocol path: the gateway asks a synthetic
//! loopback info peer for a generated `UserList` container, then runs the same
//! `fetch_info_file_bytes` transfer and `parse_user_list_payload` decode the
//! production directory uses.
//!
//! Text to a directory-only peer is a second loopback protocol path: sign-in
//! and sends run the real LOGIN and chat codecs against an in-process peer over
//! [`modern_rtx_legacy_transport::FramedTcp`] (see [`crate::dev_text`]).
//! Everything else — the port-8003 transfer, the port-8015 pull and RTX server
//! compatibility — is explicitly out of scope.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use modern_rtx_protocol::GatewayOutcome;

use crate::dev_directory::{DirectoryScenario, SyntheticDirectoryConfig};
use crate::gateway::{
    InboundMessage, InboundMessageId, InboundSink, LegacyDelivery, LegacyGateway, LoginOutcome,
};

/// The fixed password accepted by the dev-mock sign-in.
///
/// This is a sentinel, not a secret: it exists so a real RTX password can never
/// be accepted by the mock, and it is documented in `doc/dev-mock.md`.
pub const DEV_SENTINEL_PASSWORD: &str = "dev-mock-sentinel";

/// The fixed synthetic accounts the dev mock exposes.
///
/// The names are deliberately not real RTX names: a real account name is never
/// accepted by the mock's sign-in.
pub const DEV_ACCOUNTS: &[(&str, &str)] = &[
    ("dev-alice", "DEV Alice"),
    ("dev-bob", "DEV Bob"),
    ("dev-carol", "DEV Carol"),
];

/// A fixed 1x1 PNG used by the simulated incoming-image fixture.
///
/// It is generated from a constant and is not a capture of anything.
pub const DEV_IMAGE_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x04, 0x00, 0x00, 0x00, 0xB5, 0x1C, 0x0C,
    0x02, 0x00, 0x00, 0x00, 0x0B, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x64, 0x60, 0x00, 0x00,
    0x00, 0x06, 0x00, 0x02, 0x30, 0x81, 0xD0, 0x2F, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
    0xAE, 0x42, 0x60, 0x82,
];

/// A fixed synthetic ordinary file used by the simulated incoming-file fixture.
///
/// The bytes are a constant, not a capture of anything, and the name says so.
pub const DEV_FILE_NAME: &str = "dev-mock-synthetic.txt";
/// Contents of [`DEV_FILE_NAME`].
pub const DEV_FILE_BYTES: &[u8] =
    b"synthetic dev-mock file: not a real RTX transfer and not a real document\n";

/// Whether `account` is one of the fixed synthetic accounts.
pub fn is_dev_account(account: &str) -> bool {
    DEV_ACCOUNTS.iter().any(|(id, _)| *id == account)
}

/// The display name of a synthetic account, or `None` for any other name.
pub fn dev_display_name(account: &str) -> Option<&'static str> {
    DEV_ACCOUNTS
        .iter()
        .find(|(id, _)| *id == account)
        .map(|(_, display)| *display)
}

/// The directory fixture and behaviour the next transfer uses.
#[derive(Debug, Clone, Copy)]
struct DirectoryControl {
    config: SyntheticDirectoryConfig,
    scenario: DirectoryScenario,
}

impl Default for DirectoryControl {
    fn default() -> Self {
        Self {
            config: SyntheticDirectoryConfig::default(),
            scenario: DirectoryScenario::Seeded,
        }
    }
}

/// Process-local state of the dev mock.
///
/// It holds only simulated connection flags, the synthetic directory fixture
/// and the inbound sink attached by `AppState`; it never holds a credential or a
/// real session.
pub struct DevMock {
    connected: Mutex<HashSet<String>>,
    sink: Mutex<Option<Arc<dyn InboundSink>>>,
    directory: Mutex<DirectoryControl>,
    /// Current synthetic member count, shared with the loopback text peer.
    peers: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// The loopback port-8000 stand-in: real LOGIN, real chat codecs.
    text: crate::dev_text::DevTextService,
    transfers: std::sync::atomic::AtomicUsize,
}

impl Default for DevMock {
    fn default() -> Self {
        Self::with_directory_config(SyntheticDirectoryConfig::default())
    }
}

impl DevMock {
    /// Builds the control state with an explicit synthetic directory size.
    ///
    /// The caller validates the size; an invalid value is only a fixture error,
    /// never a security boundary, but the default is always safe.
    pub fn with_directory_config(config: SyntheticDirectoryConfig) -> Self {
        let peers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(config.members));
        let text = crate::dev_text::DevTextService::new(
            std::sync::Arc::clone(&peers),
            crate::dev_text::DEV_HEARTBEAT_INTERVAL,
        );
        Self {
            connected: Mutex::new(HashSet::new()),
            sink: Mutex::new(None),
            directory: Mutex::new(DirectoryControl {
                config,
                scenario: DirectoryScenario::Seeded,
            }),
            peers,
            text,
            transfers: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Records one started synthetic transfer and returns its ordinal.
    pub fn note_transfer(&self) -> usize {
        self.transfers
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1
    }

    /// How many synthetic directory transfers this process started.
    pub fn transfer_count(&self) -> usize {
        self.transfers.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The fixture size and scenario the next transfer will use.
    pub fn directory_settings(&self) -> (SyntheticDirectoryConfig, DirectoryScenario) {
        let control = self
            .directory
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (control.config, control.scenario)
    }

    /// Replaces the fixture size and scenario for the next transfer.
    pub fn configure_directory(
        &self,
        config: SyntheticDirectoryConfig,
        scenario: DirectoryScenario,
    ) {
        let mut control = self
            .directory
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        control.config = config;
        control.scenario = scenario;
        drop(control);
        self.set_peer_members(config.members);
    }

    /// Marks an account's simulated connection state.
    pub fn set_connected(&self, account: &str, connected: bool) {
        let mut set = self
            .connected
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if connected {
            set.insert(account.to_string());
        } else {
            set.remove(account);
        }
    }

    /// The loopback text service shared with the gateway.
    pub fn text(&self) -> &crate::dev_text::DevTextService {
        &self.text
    }

    /// Updates the synthetic member count the text peer validates against.
    fn set_peer_members(&self, members: usize) {
        self.peers
            .store(members, std::sync::atomic::Ordering::Release);
    }

    /// Whether an account is currently marked connected in the mock.
    pub fn is_connected(&self, account: &str) -> bool {
        self.connected
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(account)
    }

    fn attach_sink(&self, sink: Arc<dyn InboundSink>) {
        *self
            .sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&sink));
        self.text.attach_sink(sink);
    }

    fn sink(&self) -> Option<Arc<dyn InboundSink>> {
        self.sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

/// The mock gateway used by the dev-mock binary.
///
/// It answers sign-in for the fixed accounts only and reports the simulated
/// connection flag. It has no socket and never contacts an RTX server.
#[derive(Clone)]
pub struct DevMockGateway {
    state: Arc<DevMock>,
}

impl DevMockGateway {
    /// Wraps the shared dev-mock state.
    pub fn new(state: Arc<DevMock>) -> Self {
        Self { state }
    }
}

#[async_trait]
impl LegacyGateway for DevMockGateway {
    async fn deliver(&self, sender_id: &str, delivery: &LegacyDelivery<'_>) -> GatewayOutcome {
        if !is_dev_account(sender_id) {
            return GatewayOutcome::Unavailable;
        }
        // A directory-only synthetic peer is reached over the real loopback
        // port-8000 text session: real encoders, real `FramedTcp`, real receipt.
        if crate::dev_directory::synthetic_peer_exists(
            self.state.directory_settings().0.members,
            delivery.recipient,
        ) {
            let attachment = match (delivery.image, delivery.file) {
                (Some(image), _) => Some(crate::dev_text::DevOutboundAttachment {
                    kind: modern_rtx_legacy_protocol::attachment::AttachmentKind::Image,
                    file_name: image.file_name.to_string(),
                    bytes: image.bytes.to_vec(),
                }),
                (None, Some(file)) => Some(crate::dev_text::DevOutboundAttachment {
                    kind: modern_rtx_legacy_protocol::attachment::AttachmentKind::File,
                    file_name: file.file_name.to_string(),
                    bytes: file.bytes.to_vec(),
                }),
                (None, None) => None,
            };
            return self
                .state
                .text()
                .send_with_attachment(sender_id, delivery.recipient, delivery.body, attachment)
                .await;
        }
        // Only a fixed pair of synthetic accounts is reachable in memory, and
        // only into this process's own store. Nothing on the RTX wire is
        // contacted. These accounts are native-enrolled, so this branch is a
        // safety net rather than the interactive path.
        if !is_dev_account(delivery.recipient) {
            return GatewayOutcome::Unavailable;
        }
        let Some(sink) = self.state.sink() else {
            return GatewayOutcome::Unavailable;
        };
        if delivery.image.is_some() || delivery.file.is_some() {
            return GatewayOutcome::Unavailable;
        }
        let message = InboundMessage {
            account_id: delivery.recipient.to_string(),
            peer: sender_id.to_string(),
            text: delivery.body.to_string(),
            message_id: InboundMessageId::Chat(*uuid::Uuid::new_v4().as_bytes()),
            prefix: None,
        };
        if sink.deliver_inbound(message).await.is_some() {
            GatewayOutcome::Simulated
        } else {
            GatewayOutcome::Unavailable
        }
    }

    async fn deliver_gated(
        &self,
        sender_id: &str,
        delivery: &LegacyDelivery<'_>,
        gate: crate::gateway::SessionGate,
    ) -> GatewayOutcome {
        if !gate.is_current() {
            return GatewayOutcome::Unavailable;
        }
        self.deliver(sender_id, delivery).await
    }

    async fn is_connected(&self, user_id: &str) -> bool {
        is_dev_account(user_id) && self.state.text().is_connected(user_id)
    }

    async fn disconnect(&self, user_id: &str) {
        self.state.text().disconnect(user_id).await;
        self.state.set_connected(user_id, false);
    }

    async fn disconnect_stale(&self, user_id: &str) {
        self.disconnect(user_id).await;
    }

    fn start_receiving(&self, _user_id: &str) {
        // The loopback session is established by `sign_in`; there is no
        // asynchronous receive-start to reconcile.
    }

    async fn sign_in(&self, user_id: &str) -> LoginOutcome {
        if !is_dev_account(user_id) {
            // A real RTX account name is never accepted by the mock.
            return LoginOutcome::Rejected;
        }
        match self.state.text().sign_in(user_id).await {
            crate::dev_text::DevSignInOutcome::Connected => {
                self.state.set_connected(user_id, true);
                LoginOutcome::Connected
            }
            crate::dev_text::DevSignInOutcome::Unreachable => {
                self.state.set_connected(user_id, false);
                LoginOutcome::Unreachable
            }
        }
    }

    fn attach_inbound_sink(&self, sink: Arc<dyn InboundSink>) {
        self.state.attach_sink(sink);
    }

    /// Downloads the synthetic directory over a real loopback transfer.
    ///
    /// The peer speaks the bounded handshake / `cmd 3` / `cmd 4` exchange on an
    /// ephemeral `127.0.0.1:0` listener; this method then runs the same
    /// `fetch_info_file_bytes` and `parse_user_list_payload` calls the production
    /// directory uses. The metadata is synthetic and is never used for routing.
    async fn directory_download(
        &self,
        user_id: &str,
    ) -> Result<crate::gateway::DirectoryDownload, crate::gateway::DirectorySyncError> {
        if !is_dev_account(user_id) {
            return Err(crate::gateway::DirectorySyncError::NoSession);
        }
        let (config, scenario) = self.state.directory_settings();
        if config.validate().is_err() {
            return Err(crate::gateway::DirectorySyncError::Document);
        }
        self.state.note_transfer();
        let container = crate::dev_directory::run_directory_transfer(scenario, config)
            .await
            .map_err(crate::gateway::map_directory_fetch_error)?;
        let snapshot = modern_rtx_legacy_protocol::parse_user_list_payload(&container)
            .map_err(crate::gateway::map_directory_payload_error)?;
        Ok(crate::gateway::DirectoryDownload {
            metadata: synthetic_visit_info(),
            snapshot,
        })
    }
}

/// Synthetically constructed VISITINFO metadata.
///
/// The mock never performs the port-8000 module exchange, so these values are
/// generated locally and are not a reply from any server. Only the user-list
/// target is meaningful: it is the pair the synthetic peer is asked for.
fn synthetic_visit_info() -> modern_rtx_legacy_protocol::VisitInfo {
    modern_rtx_legacy_protocol::VisitInfo {
        proto_version: String::new(),
        org_version: "synthetic".to_string(),
        info_svr_ip: std::net::Ipv4Addr::LOCALHOST,
        info_svr_port: 8010,
        org_file_dir: "synthetic".to_string(),
        org_file_name: "synthetic-org.zip".to_string(),
        user_list_file_dir: crate::dev_directory::DEV_DIRECTORY_CATEGORY.to_string(),
        user_list_file_name: crate::dev_directory::DEV_DIRECTORY_IDENTIFIER.to_string(),
        user_list_version: "1".to_string(),
        root_user_version: "1".to_string(),
    }
}
