use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use modern_rtx_legacy_protocol::credential::NarrowedPassword;
use modern_rtx_protocol::{GatewayOutcome, Realm, SendMessageImage, SendMessageRequest};
use time::OffsetDateTime;
use tokio::sync::broadcast;

use crate::error::ApiError;
use crate::gateway::InboundSink;
use crate::gateway::{
    AttachmentAnnouncement, DirectoryDownload, DirectorySyncError, InboundMessage, LegacyDelivery,
    LegacyGateway, LoginOutcome, ReceiveGate, SessionGate,
};
use crate::provider::Account;
use crate::rtx_endpoint::RtxEndpoint;
use crate::store::MemoryStore;
use crate::store::{CommitGate, CommitMethod};
use crate::store::{LegacyBinding, LegacyConfig, Store, TokenDigest};

use super::binding::{
    AccountBinding, BindingState, MAX_BINDING_ACCOUNTS, MAX_INFLIGHT_MUTATIONS,
    RECONCILE_FAST_ATTEMPTS, RECONCILE_MAX_ATTEMPTS,
};
use super::config::{
    ALLOWED_ORIGINS, BROADCAST_CAPACITY, Config, DEFAULT_MESSAGE_CAPACITY, MAX_BODY_BYTES,
    OriginCheck, check_origin, parse_allowed_origin,
};
use super::directory::{
    DirectoryBegin, DirectoryLifecycle, DirectoryRelease, DirectorySyncCoordinator,
};
use super::inbound::{AnnouncedInbound, DeliveryGate, InboundRelay, MAX_ANNOUNCED_INBOUND};
use super::session::{HandoffPause, derive_password_digests};
use super::*;

mod bindings;
mod directory;
mod dispatch;
mod first_use;
mod inbound;
mod messages;
mod origins;
mod recovery;
mod sessions;
mod sign_in;

fn state() -> AppState {
    AppState::new(runtime_config())
}

/// The runtime endpoint a sign-in and a binding view are expected to use.
fn runtime_endpoint() -> RtxEndpoint {
    RtxEndpoint::parse(Some("rtx.example"), Some("8000")).expect("test endpoint")
}

/// Configuration of a state that owns one authoritative RTX upstream.
fn runtime_config() -> Config {
    Config {
        rtx_endpoint: Some(runtime_endpoint()),
        ..Config::default()
    }
}

fn request(client_message_id: &str, recipient_id: &str, body: &str) -> SendMessageRequest {
    SendMessageRequest {
        client_message_id: client_message_id.to_string(),
        recipient_id: recipient_id.to_string(),
        body: body.to_string(),
        image: None,
        file: None,
    }
}

fn image_request(
    client_message_id: &str,
    recipient_id: &str,
    body: &str,
    bytes: &[u8],
) -> SendMessageRequest {
    SendMessageRequest {
        client_message_id: client_message_id.to_string(),
        recipient_id: recipient_id.to_string(),
        body: body.to_string(),
        image: Some(SendMessageImage {
            data_base64: encode_base64(bytes),
        }),
        file: None,
    }
}

fn encode_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// A gateway that counts dispatches and can be held inside one.
struct CountingGateway {
    dispatches: std::sync::atomic::AtomicUsize,
    outcome: GatewayOutcome,
    gated: bool,
    entered: tokio::sync::watch::Sender<bool>,
    release: tokio::sync::watch::Sender<bool>,
}

impl CountingGateway {
    fn new(outcome: GatewayOutcome, gated: bool) -> Self {
        Self {
            dispatches: std::sync::atomic::AtomicUsize::new(0),
            outcome,
            gated,
            entered: tokio::sync::watch::channel(false).0,
            release: tokio::sync::watch::channel(false).0,
        }
    }

    fn dispatches(&self) -> usize {
        self.dispatches.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn release(&self) {
        self.release.send_replace(true);
    }

    async fn wait_entered(&self) {
        wait_gate(&self.entered).await;
    }
}

#[async_trait::async_trait]
impl LegacyGateway for CountingGateway {
    async fn deliver(&self, _sender_id: &str, _delivery: &LegacyDelivery<'_>) -> GatewayOutcome {
        self.dispatches
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.entered.send_replace(true);
        if self.gated {
            wait_gate(&self.release).await;
        }
        self.outcome
    }
}

fn send_lock_key(sender_id: &str, client_message_id: &str) -> String {
    format!("{sender_id}\u{1f}{client_message_id}")
}

fn send_lock_entries(state: &AppState) -> usize {
    state
        .send_locks
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .len()
}

fn send_lock_refs(state: &AppState, key: &str) -> usize {
    state
        .send_locks
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(key)
        .map_or(0, Arc::strong_count)
}

const UUID_A: &str = "11111111-1111-4111-8111-111111111111";
const UUID_B: &str = "22222222-2222-4222-8222-222222222222";

#[derive(Default)]
struct RecordingGateway {
    retirements: std::sync::atomic::AtomicUsize,
    disconnects: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl LegacyGateway for RecordingGateway {
    async fn deliver(&self, _sender_id: &str, _delivery: &LegacyDelivery<'_>) -> GatewayOutcome {
        GatewayOutcome::Simulated
    }

    async fn disconnect_stale(&self, _user_id: &str) {
        self.retirements
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    async fn disconnect(&self, _user_id: &str) {
        self.disconnects
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Waits until a test releases a gateway gate.
async fn wait_gate(gate: &tokio::sync::watch::Sender<bool>) {
    let mut released = gate.subscribe();
    while !*released.borrow() {
        if released.changed().await.is_err() {
            break;
        }
    }
}

/// A gateway whose sign-in and first retirement/disconnect can be held at a
/// known point, so a test can cancel a request mid-transaction.
struct GateGateway {
    retirements: std::sync::atomic::AtomicUsize,
    retirement_starts: std::sync::atomic::AtomicUsize,
    disconnects: std::sync::atomic::AtomicUsize,
    disconnect_starts: std::sync::atomic::AtomicUsize,
    sign_in_calls: std::sync::atomic::AtomicUsize,
    sign_in_result: LoginOutcome,
    sign_in_gate: tokio::sync::watch::Sender<bool>,
    retirement_gate: tokio::sync::watch::Sender<bool>,
    disconnect_gate: tokio::sync::watch::Sender<bool>,
    block_first_retirement: bool,
    block_first_disconnect: bool,
}

impl GateGateway {
    fn new(
        sign_in_result: LoginOutcome,
        block_first_retirement: bool,
        block_first_disconnect: bool,
    ) -> Self {
        let gate = || tokio::sync::watch::channel(false).0;
        Self {
            retirements: std::sync::atomic::AtomicUsize::new(0),
            retirement_starts: std::sync::atomic::AtomicUsize::new(0),
            disconnects: std::sync::atomic::AtomicUsize::new(0),
            disconnect_starts: std::sync::atomic::AtomicUsize::new(0),
            sign_in_calls: std::sync::atomic::AtomicUsize::new(0),
            sign_in_result,
            sign_in_gate: gate(),
            retirement_gate: gate(),
            disconnect_gate: gate(),
            block_first_retirement,
            block_first_disconnect,
        }
    }

    fn release_sign_in(&self) {
        self.sign_in_gate.send_replace(true);
    }

    fn release_retirement(&self) {
        self.retirement_gate.send_replace(true);
    }

    fn release_disconnect(&self) {
        self.disconnect_gate.send_replace(true);
    }
}

#[async_trait::async_trait]
impl LegacyGateway for GateGateway {
    async fn deliver(&self, _sender_id: &str, _delivery: &LegacyDelivery<'_>) -> GatewayOutcome {
        GatewayOutcome::Simulated
    }

    async fn sign_in(&self, _user_id: &str) -> LoginOutcome {
        self.sign_in_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        wait_gate(&self.sign_in_gate).await;
        self.sign_in_result
    }

    async fn disconnect_stale(&self, _user_id: &str) {
        let index = self
            .retirement_starts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if self.block_first_retirement && index == 0 {
            wait_gate(&self.retirement_gate).await;
        }
        self.retirements
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    async fn disconnect(&self, _user_id: &str) {
        let index = self
            .disconnect_starts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if self.block_first_disconnect && index == 0 {
            wait_gate(&self.disconnect_gate).await;
        }
        self.disconnects
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A gateway whose receive-start and send can be paused, recording how
/// many receive-starts/sends actually installed or used a session.
struct ReceiveGateway {
    retirements: Arc<std::sync::atomic::AtomicUsize>,
    disconnects: Arc<std::sync::atomic::AtomicUsize>,
    receive_starts: Arc<std::sync::atomic::AtomicUsize>,
    installs: Arc<std::sync::atomic::AtomicUsize>,
    sends: Arc<std::sync::atomic::AtomicUsize>,
    paused_receive: Arc<tokio::sync::Notify>,
    receive_pause: tokio::sync::watch::Sender<bool>,
    pause_receive_at: Arc<std::sync::atomic::AtomicUsize>,
    paused_send: Arc<tokio::sync::Notify>,
    send_pause: tokio::sync::watch::Sender<bool>,
    stale_starts: Arc<std::sync::atomic::AtomicUsize>,
    paused_stale: Arc<tokio::sync::Notify>,
    stale_pause: tokio::sync::watch::Sender<bool>,
    pause_stale_at: Arc<std::sync::atomic::AtomicUsize>,
}

impl ReceiveGateway {
    fn new() -> Self {
        let atomic = || Arc::new(std::sync::atomic::AtomicUsize::new(0));
        Self {
            retirements: atomic(),
            disconnects: atomic(),
            receive_starts: atomic(),
            installs: atomic(),
            sends: atomic(),
            paused_receive: Arc::new(tokio::sync::Notify::new()),
            receive_pause: tokio::sync::watch::channel(false).0,
            pause_receive_at: Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX)),
            paused_send: Arc::new(tokio::sync::Notify::new()),
            send_pause: tokio::sync::watch::channel(false).0,
            stale_starts: atomic(),
            paused_stale: Arc::new(tokio::sync::Notify::new()),
            stale_pause: tokio::sync::watch::channel(false).0,
            pause_stale_at: Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX)),
        }
    }

    /// Pauses the receive-start with this zero-based index.
    fn pause_receive_at(&self, index: usize) {
        self.pause_receive_at
            .store(index, std::sync::atomic::Ordering::SeqCst);
    }

    fn release_receive(&self) {
        self.receive_pause.send_replace(true);
    }

    fn release_send(&self) {
        self.send_pause.send_replace(true);
    }

    /// Pauses the `disconnect_stale` call with this zero-based index.
    fn pause_stale_at(&self, index: usize) {
        self.pause_stale_at
            .store(index, std::sync::atomic::Ordering::SeqCst);
    }

    fn release_stale(&self) {
        self.stale_pause.send_replace(true);
    }
}

#[async_trait::async_trait]
impl LegacyGateway for ReceiveGateway {
    async fn deliver(&self, _sender_id: &str, _delivery: &LegacyDelivery<'_>) -> GatewayOutcome {
        GatewayOutcome::Simulated
    }

    async fn deliver_gated(
        &self,
        _sender_id: &str,
        _delivery: &LegacyDelivery<'_>,
        gate: SessionGate,
    ) -> GatewayOutcome {
        // Model the live gateway: pause after the coordinator's deferred
        // check, then only use a session while the authorization holds.
        self.paused_send.notify_one();
        let mut pause = self.send_pause.subscribe();
        while !*pause.borrow() {
            if pause.changed().await.is_err() {
                break;
            }
        }
        if gate.is_current() {
            self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            GatewayOutcome::Accepted
        } else {
            GatewayOutcome::Unavailable
        }
    }

    async fn disconnect_stale(&self, _user_id: &str) {
        let index = self
            .stale_starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if index
            == self
                .pause_stale_at
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.paused_stale.notify_one();
            let mut pause = self.stale_pause.subscribe();
            while !*pause.borrow() {
                if pause.changed().await.is_err() {
                    break;
                }
            }
        }
        self.retirements
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    async fn disconnect(&self, _user_id: &str) {
        self.disconnects
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn start_receiving_gated(&self, _user_id: &str, gate: ReceiveGate) {
        let index = self
            .receive_starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let block = index
            == self
                .pause_receive_at
                .load(std::sync::atomic::Ordering::SeqCst);
        let installs = Arc::clone(&self.installs);
        let paused = Arc::clone(&self.paused_receive);
        let mut pause = self.receive_pause.subscribe();
        tokio::spawn(async move {
            // Model the live gateway: keep the gate until this start is
            // done, and only install while the account still wants it.
            if block {
                paused.notify_one();
                while !*pause.borrow() {
                    if pause.changed().await.is_err() {
                        break;
                    }
                }
            }
            if gate.is_current() {
                installs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
    }
}

/// Wait until `condition` holds, yielding to the runtime.
async fn wait_until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition reached before the deadline");
}

/// Await one step of an async race test under a deadline, so a stuck lock or
/// missed signal fails the test instead of hanging the suite.
async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

/// Wait until the account's detached mutation has finished and left no
/// rollback or deferred reconciliation behind.
async fn wait_settled(state: &AppState, account: &str) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !state.binding_settled_for_test(account).await {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("binding reconciliation settled");
}
