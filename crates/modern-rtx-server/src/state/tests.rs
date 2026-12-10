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

#[test]
fn origin_check_is_bounded() {
    let allowed: Vec<String> = ALLOWED_ORIGINS.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(check_origin(None, &allowed), OriginCheck::Missing);
    assert_eq!(
        check_origin(Some("http://localhost:1420"), &allowed),
        OriginCheck::Allowed
    );
    assert_eq!(
        check_origin(Some("http://evil.example"), &allowed),
        OriginCheck::Rejected
    );
    // Exact match only: no prefix, suffix or case-insensitive matching.
    assert_eq!(
        check_origin(Some("http://localhost:1420.evil.example"), &allowed),
        OriginCheck::Rejected
    );
    assert_eq!(
        check_origin(Some("HTTP://LOCALHOST:1420"), &allowed),
        OriginCheck::Rejected
    );
}

#[test]
fn explicit_origins_are_validated_and_normalized() {
    assert_eq!(
        parse_allowed_origin("http://203.0.113.13:1420").unwrap(),
        "http://203.0.113.13:1420"
    );
    assert_eq!(
        parse_allowed_origin("https://example.com").unwrap(),
        "https://example.com"
    );
    assert_eq!(
        parse_allowed_origin("http://[::1]:1420").unwrap(),
        "http://[::1]:1420"
    );
    assert_eq!(
        parse_allowed_origin(" http://203.0.113.13:1420 ").unwrap(),
        "http://203.0.113.13:1420"
    );

    for bad in [
        "",
        "   ",
        "null",
        "*",
        "http://*",
        "http://203.0.113.13:1420/",
        "http://203.0.113.13:1420/path",
        "http://203.0.113.13:1420?x=1",
        "http://203.0.113.13:1420#f",
        "http://user@203.0.113.13:1420",
        "http://203.0.113.13:notaport",
        "http://203.0.113.13:99999",
        "http://203.0.113.13:",
        "ws://203.0.113.13:1420",
        "ftp://203.0.113.13:1420",
        "203.0.113.13:1420",
        "http://:1420",
        "http://[garbage]",
        "http://[garbage]:1420",
        "http://[::1",
        "http://[]",
        "http://[::1]extra",
        "http://[gggg::1]:1420",
    ] {
        assert!(
            parse_allowed_origin(bad).is_err(),
            "`{bad}` must be rejected"
        );
    }
}

#[test]
fn configured_origin_only_matches_itself() {
    let mut allowed: Vec<String> = ALLOWED_ORIGINS.iter().map(|s| (*s).to_string()).collect();
    allowed.push(parse_allowed_origin("http://203.0.113.13:1420").unwrap());
    assert_eq!(
        check_origin(Some("http://203.0.113.13:1420"), &allowed),
        OriginCheck::Allowed
    );
    assert_eq!(
        check_origin(Some("http://203.0.113.13:1421"), &allowed),
        OriginCheck::Rejected
    );
    assert_eq!(
        check_origin(Some("http://203.0.113.13:1420/"), &allowed),
        OriginCheck::Rejected
    );
}

#[tokio::test]
async fn expired_sessions_are_purged() {
    let state = state();
    state
        .issue_session(
            &Account {
                user_id: "alice".to_string(),
                display_name: "alice".to_string(),
                realm: Realm::Rtx,
            },
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        state
            .purge_expired(OffsetDateTime::now_utc())
            .await
            .unwrap(),
        0
    );
    let later = OffsetDateTime::now_utc() + time::Duration::hours(13);
    assert_eq!(state.purge_expired(later).await.unwrap(), 1);
    assert_eq!(state.store.session_count().await.unwrap(), 0);
}

#[tokio::test]
async fn accept_message_rejects_invalid_inputs() {
    let state = state();
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "alice", "hi"))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "bob", "   "))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    assert!(matches!(
        state
            .accept_message_for_account("alice", request("nope", "bob", "hi"))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "bad;name", "hi"))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "", "hi"))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "bad\0name", "hi"))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    let big = "x".repeat(MAX_BODY_BYTES + 1);
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "bob", &big))
            .await,
        Err(ApiError::PayloadTooLarge(_))
    ));
}

#[tokio::test]
async fn accept_message_is_idempotent_and_detects_conflict() {
    let state = state();
    let first = state
        .accept_message_for_account("alice", request(UUID_A, "bob", "hi"))
        .await
        .unwrap();
    let retry = state
        .accept_message_for_account("alice", request(UUID_A, "bob", "hi"))
        .await
        .unwrap();
    assert_eq!(first.message_id, retry.message_id);
    assert_eq!(first.route, retry.route);
    assert_eq!(first.gateway_outcome, retry.gateway_outcome);
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "bob", "changed"))
            .await,
        Err(ApiError::Conflict(_))
    ));
}

/// A request authorized by a session that a logout revoked must not reach
/// either dispatch route after a newer sign-in has cleared the suppression
/// and re-established the gateway. This is the "old request resumes after
/// logout + new login" case: the send lock revalidates the caller's token
/// inside the critical section instead of trusting the identity captured
/// when the request arrived.
#[tokio::test]
async fn a_revoked_session_cannot_dispatch_after_a_new_sign_in() {
    let state = state();
    let store = Arc::clone(state.store());
    let alice = Account {
        user_id: "alice".to_string(),
        display_name: "alice".to_string(),
        realm: Realm::Rtx,
    };
    let bob = Account {
        user_id: "bob".to_string(),
        display_name: "bob".to_string(),
        realm: Realm::Rtx,
    };
    let old = state
        .issue_session(&alice, true)
        .await
        .expect("old session");
    let old_session = state
        .authenticate(&old.token)
        .await
        .expect("the old token authenticates");
    // Bob is activated, so a message to him takes the native route.
    state.issue_session(&bob, true).await.expect("bob signs in");

    state
        .logout_account("alice", OffsetDateTime::now_utc())
        .await
        .expect("logout");
    assert!(store.is_session_suppressed("alice").await.unwrap());
    // The newer sign-in clears the durable suppression and leaves the
    // legacy binding and the native route usable again.
    let fresh = state
        .issue_session(&alice, true)
        .await
        .expect("a newer sign-in");
    assert!(!store.is_session_suppressed("alice").await.unwrap());
    let fresh_session = state
        .authenticate(&fresh.token)
        .await
        .expect("the newer token authenticates");

    let before = store.message_count().await.unwrap();
    for (client_message_id, recipient_id) in [(UUID_A, "peer-legacy"), (UUID_B, "bob")] {
        let error = state
            .accept_message(
                &old_session,
                request(client_message_id, recipient_id, "late"),
            )
            .await
            .expect_err("a revoked session may not send");
        assert!(
            matches!(error, ApiError::Unauthorized),
            "the revoked token must fail closed on {recipient_id}, got {error:?}"
        );
    }
    assert_eq!(
        store.message_count().await.unwrap(),
        before,
        "no idempotency row may be written for a revoked request"
    );

    // The session the sign-in actually issued is still able to send.
    let accepted = state
        .accept_message(
            &fresh_session,
            request(UUID_A, "peer-legacy", "after the new sign-in"),
        )
        .await
        .expect("the newer session sends");
    assert_eq!(accepted.sender_id, "alice");
}

/// A request that was authenticated before an account-wide logout cannot
/// dispatch after a newer sign-in: entering the lifecycle gate revalidates
/// the token, which the logout revoked.
#[tokio::test]
async fn a_request_authenticated_before_a_logout_cannot_dispatch_after_a_new_sign_in() {
    let state = Arc::new(state());
    let store = Arc::clone(state.store());
    let alice = Account {
        user_id: "alice".to_string(),
        display_name: "alice".to_string(),
        realm: Realm::Rtx,
    };
    let bob = Account {
        user_id: "bob".to_string(),
        display_name: "bob".to_string(),
        realm: Realm::Rtx,
    };
    let old = state
        .issue_session(&alice, true)
        .await
        .expect("old session");
    let old_session = state
        .authenticate(&old.token)
        .await
        .expect("the old token authenticates");
    // Bob is activated, so a message to him takes the native route.
    state.issue_session(&bob, true).await.expect("bob signs in");
    let before = store.message_count().await.unwrap();

    for (client_message_id, recipient_id) in [(UUID_A, "peer-legacy"), (UUID_B, "bob")] {
        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_send_authorization_pause_for_test(Arc::clone(&pause));
        let send = {
            let state = Arc::clone(&state);
            let session = old_session.clone();
            tokio::spawn(async move {
                state
                    .accept_message(&session, request(client_message_id, recipient_id, "late"))
                    .await
            })
        };
        within("the pre-gate pause", pause.reached.notified()).await;

        state
            .logout_account("alice", OffsetDateTime::now_utc())
            .await
            .expect("logout");
        state
            .issue_session(&alice, true)
            .await
            .expect("a newer sign-in");

        pause.release.notify_one();
        let error = within("the send", send)
            .await
            .expect("join send")
            .expect_err("a request authenticated before the logout may not send");
        assert!(
            matches!(error, ApiError::Unauthorized),
            "the revoked token must fail closed on {recipient_id}, got {error:?}"
        );
    }
    assert_eq!(
        store.message_count().await.unwrap(),
        before,
        "no idempotency row may be written for a request that lost its authorization"
    );
}

/// The lifecycle gate couples the token check and the whole accepted
/// operation: a logout requested after the check cannot complete before the
/// dispatch it would have revoked.
#[tokio::test]
async fn a_logout_cannot_interleave_between_a_send_check_and_dispatch() {
    let state = Arc::new(state());
    let store = Arc::clone(state.store());
    let alice = Account {
        user_id: "alice".to_string(),
        display_name: "alice".to_string(),
        realm: Realm::Rtx,
    };
    let signed_in = state
        .issue_session(&alice, true)
        .await
        .expect("alice signs in");
    let session = state
        .authenticate(&signed_in.token)
        .await
        .expect("the token authenticates");

    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_send_gate_pause_for_test(Arc::clone(&pause));
    let send = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            state
                .accept_message(
                    &session,
                    request(UUID_A, "peer-legacy", "before the logout"),
                )
                .await
        })
    };
    // The token check passed and the send holds the read gate.
    within("the in-gate pause", pause.reached.notified()).await;

    let mut logout = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            state
                .logout_account("alice", OffsetDateTime::now_utc())
                .await
        })
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut logout)
            .await
            .is_err(),
        "a logout must not pass a send that already validated its token"
    );

    pause.release.notify_one();
    let message = within("the send", send)
        .await
        .expect("join send")
        .expect("the authorized send dispatches");
    assert_eq!(message.sender_id, "alice");
    within("the queued logout", logout)
        .await
        .expect("join logout")
        .expect("the logout completes after the send");
    assert_eq!(
        store.message_count().await.unwrap(),
        1,
        "the send that was authorized first is accepted"
    );
}

/// A caller cancelled before it consumed the session leaves the account
/// durably signed out: the token was provisional and its row is deleted, so
/// no orphan can defeat a later logout.
#[tokio::test]
async fn a_cancelled_sign_in_leaves_the_account_signed_out() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");
    store
        .logout_account("alice", now, now)
        .await
        .expect("signed out");
    assert!(store.is_session_suppressed("alice").await.unwrap());
    gateway.release_sign_in();

    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_commit_handoff_pause_for_test(Arc::clone(&pause));
    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    within("the commit handoff pause", pause.reached.notified()).await;
    let pending = store.session_count().await.expect("session count");
    assert_eq!(
        pending, 1,
        "the caller already wrote the session it has not delivered"
    );
    assert!(
        store
            .is_session_suppressed("alice")
            .await
            .expect("suppressed"),
        "the issued session is provisional, so the durable sign-out stands"
    );

    sign_in.abort();
    let _ = sign_in.await;
    pause.release.notify_one();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if store.session_count().await.expect("session count") == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the unconsumed provisional token is deleted");
    assert!(
        store
            .is_session_suppressed("alice")
            .await
            .expect("suppressed"),
        "a cancelled sign-in never lifts the durable sign-out"
    );
    assert!(
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "the live session the sign-in started is closed again"
    );
}

/// Even when the compensating delete fails, the orphan row is provisional:
/// a queued logout still suppresses the account and the token is unusable.
#[tokio::test]
async fn a_failed_compensation_delete_cannot_defeat_a_queued_logout() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");
    store
        .logout_account("alice", now, now)
        .await
        .expect("signed out");
    gateway.release_sign_in();

    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_commit_handoff_pause_for_test(Arc::clone(&pause));
    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    within("the commit handoff pause", pause.reached.notified()).await;
    store.fail_next_session_deletes(1);
    sign_in.abort();
    let _ = sign_in.await;
    pause.release.notify_one();

    // The delete is dropped on the floor, but the row is still provisional.
    within("the compensation", async {
        while store.session_count().await.expect("session count") != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        store
            .is_session_suppressed("alice")
            .await
            .expect("suppressed"),
        "the failed compensation never lifted the durable sign-out"
    );

    // A queued logout that covers the failed attempt must still suppress.
    let cutoff = OffsetDateTime::now_utc() + time::Duration::seconds(1);
    let outcome = state
        .logout_account("alice", cutoff)
        .await
        .expect("the queued logout runs");
    assert!(outcome.suppressed);
    assert_eq!(
        store.session_count().await.expect("session count"),
        0,
        "the provisional row is revoked with the account's sessions"
    );

    // A restart reads the durable flag and stays signed out.
    let restarted =
        AppState::with_store_and_components(runtime_config(), store.clone(), gateway.clone());
    let guard = restarted.binding_guard_for_test("alice").await;
    assert!(guard.suppressed, "a restart stays signed out");
}

/// A failed activation on first use keeps the account signed out and the
/// token provisional; a later retry can still activate it.
#[tokio::test]
async fn a_failed_activation_keeps_the_account_signed_out() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    gateway.release_sign_in();
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");
    store
        .logout_account("alice", now, now)
        .await
        .expect("signed out");
    let response = state
        .create_rtx_session("alice", "pw")
        .await
        .expect("the sign-in succeeds");

    store.fail_next_session_consumes(1);
    assert!(
        state.authenticate(&response.token).await.is_err(),
        "a failed activation must not authenticate"
    );
    assert!(
        store
            .is_session_suppressed("alice")
            .await
            .expect("suppressed"),
        "the durable sign-out survives a failed activation"
    );
    assert!(!state.token_is_live(&response.token, "alice").await.unwrap());

    assert!(
        state.authenticate(&response.token).await.is_ok(),
        "a later use activates the still-provisional token"
    );
    assert!(
        !store
            .is_session_suppressed("alice")
            .await
            .expect("suppressed")
    );
}

/// A logout captured before a sign-in started must still suppress the
/// account when that sign-in's caller is cancelled: the unconsumed token is
/// provisional and never lifted the durable sign-out.
#[tokio::test]
async fn a_queued_older_logout_still_suppresses_after_a_cancelled_sign_in() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");
    store
        .logout_account("alice", now, now)
        .await
        .expect("signed out");
    gateway.release_sign_in();

    let cutoff = OffsetDateTime::now_utc();
    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_commit_handoff_pause_for_test(Arc::clone(&pause));
    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    within("the commit handoff pause", pause.reached.notified()).await;

    let mut logout = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.logout_account("alice", cutoff).await })
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut logout)
            .await
            .is_err(),
        "the older logout is queued behind the sign-in's lifecycle"
    );

    sign_in.abort();
    let _ = sign_in.await;
    pause.release.notify_one();

    let outcome = within("the queued older logout", logout)
        .await
        .expect("join logout")
        .expect("the older logout completes");
    assert!(
        outcome.suppressed,
        "the queued older logout suppresses once the unconsumed token is gone"
    );
    assert!(store.is_session_suppressed("alice").await.unwrap());
    assert_eq!(
        store.session_count().await.expect("session count"),
        0,
        "the orphan session created after the cutoff was compensated"
    );
}

/// A logout whose cutoff leaves a newer sign-in alive still has to announce
/// the revocation: the older sockets exist and their own tokens are gone,
/// so they must be told to revalidate and clear their local session.
#[tokio::test]
async fn a_stale_logout_still_announces_the_revocation() {
    let store = Arc::new(MemoryStore::new());
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .unwrap();
    let expiry = now + time::Duration::hours(1);
    store
        .create_session(TokenDigest::of("older"), "alice", now, expiry, 8, false)
        .await
        .unwrap();
    let cutoff = now + time::Duration::seconds(1);
    store
        .create_session(
            TokenDigest::of("newer"),
            "alice",
            cutoff + time::Duration::seconds(1),
            expiry,
            8,
            false,
        )
        .await
        .unwrap();
    let state = AppState::with_store(runtime_config(), store.clone());
    let mut events = state.events.subscribe();

    let outcome = state.logout_account("alice", cutoff).await.unwrap();

    assert_eq!(outcome.revoked_sessions, 1);
    assert!(!outcome.suppressed, "the newer session is still live");
    match tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
        Ok(Ok(ServerEvent::AccessRevoked(account))) => assert_eq!(account, "alice"),
        other => panic!("expected an access-revoked announcement, got {other:?}"),
    }
    assert!(
        !state.token_is_live("older", "alice").await.unwrap(),
        "the older token is gone"
    );
    assert!(
        state.token_is_live("newer", "alice").await.unwrap(),
        "the newer token keeps its socket"
    );
}

/// A rolled-back sign-in must not lift the durable account-wide logout: the
/// suppression is cleared only at the successful commit, so a failed
/// attempt — or a restart after one — can never reconnect the account.
#[tokio::test]
async fn a_rolled_back_sign_in_keeps_the_durable_logout() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Rejected, false, false));
    gateway.release_sign_in();
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .unwrap();
    store
        .logout_account("alice", now, now)
        .await
        .expect("signed out");
    assert!(store.is_session_suppressed("alice").await.unwrap());

    let result = state.create_rtx_session("alice", "pw").await;
    assert!(result.is_err(), "the RTX server rejected the credential");

    assert!(
        store.is_session_suppressed("alice").await.unwrap(),
        "a failed sign-in must leave the durable suppression set"
    );
    // A restart rebuilds the coordinator from the durable flag; it must
    // read the account as signed out rather than reconnect it.
    let restarted =
        AppState::with_store_and_components(runtime_config(), store.clone(), gateway.clone());
    let guard = restarted.binding_guard_for_test("alice").await;
    assert!(guard.suppressed, "a restart stays signed out");
}

/// A successful credential sign-in issues a provisional session; its first
/// use activates it and durably lifts the suppression together.
#[tokio::test]
async fn a_successful_sign_in_lifts_the_durable_logout_on_first_use() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    gateway.release_sign_in();
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .unwrap();
    store
        .logout_account("alice", now, now)
        .await
        .expect("signed out");

    let response = state
        .create_rtx_session("alice", "pw")
        .await
        .expect("the sign-in succeeds");

    assert!(
        store.is_session_suppressed("alice").await.unwrap(),
        "an unused sign-in token has not lifted the durable sign-out"
    );
    assert!(
        !state.token_is_live(&response.token, "alice").await.unwrap(),
        "a provisional token is not live"
    );
    assert!(
        state.authenticate(&response.token).await.is_ok(),
        "the first use activates the issued session"
    );
    assert!(
        !store.is_session_suppressed("alice").await.unwrap(),
        "activation clears the durable suppression in the same write"
    );
    assert!(state.token_is_live(&response.token, "alice").await.unwrap());
}

/// Two requests can carry the same fresh token and both be its first use.
/// The one that loses the activation race still gets a usable session, so
/// neither a contacts nor a peers request fails on a signed-out account's
/// first use.
#[tokio::test]
async fn two_concurrent_first_uses_of_one_token_both_succeed() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    gateway.release_sign_in();
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .unwrap();
    store
        .logout_account("alice", now, now)
        .await
        .expect("signed out");
    let response = state
        .create_rtx_session("alice", "pw")
        .await
        .expect("the sign-in succeeds");

    // Each request authenticates in its own extractor before the handler,
    // exactly as two concurrent requests would.
    let contacts = {
        let state = Arc::clone(&state);
        let token = response.token.clone();
        tokio::spawn(async move {
            let session = state.authenticate(&token).await?;
            state.contacts(&session.user_id).await
        })
    };
    let peers = {
        let state = Arc::clone(&state);
        let token = response.token.clone();
        tokio::spawn(async move {
            let session = state.authenticate(&token).await?;
            state.peers(&session.user_id).await
        })
    };
    within("the contacts request", contacts)
        .await
        .expect("contacts task")
        .expect("the first use authenticates and lists contacts");
    within("the peers request", peers)
        .await
        .expect("peers task")
        .expect("the loser of the activation race is not rejected");

    assert!(
        !store.is_session_suppressed("alice").await.unwrap(),
        "one activation lifted the durable sign-out"
    );
    assert!(state.token_is_live(&response.token, "alice").await.unwrap());
}

/// A logout must not commit between a session's durable activation and the
/// receive path that activation starts: both run under the same lifecycle
/// write gate.
#[tokio::test]
async fn a_logout_cannot_commit_inside_a_sessions_first_use() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    gateway.release_sign_in();
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .unwrap();
    store
        .logout_account("alice", now, now)
        .await
        .expect("signed out");
    let response = state
        .create_rtx_session("alice", "pw")
        .await
        .expect("the sign-in succeeds");

    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_activation_pause_for_test(Arc::clone(&pause));
    let activation = {
        let state = Arc::clone(&state);
        let token = response.token.clone();
        tokio::spawn(async move { state.authenticate(&token).await })
    };
    within("the activation pause", pause.reached.notified()).await;

    let cutoff = OffsetDateTime::now_utc() + time::Duration::seconds(1);
    let mut logout = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.logout_account("alice", cutoff).await })
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut logout)
            .await
            .is_err(),
        "a logout must not commit while a session's first use is unfinished"
    );

    pause.release.notify_one();
    within("the activation", activation)
        .await
        .expect("activation task")
        .expect("the first use activates the session");
    let outcome = within("the queued logout", logout)
        .await
        .expect("logout task")
        .expect("the logout runs");

    assert!(
        outcome.suppressed,
        "the logout ran after the activation and signed the account out"
    );
    assert!(
        store.is_session_suppressed("alice").await.unwrap(),
        "the later logout owns the durable state"
    );
    assert!(
        !state.token_is_live(&response.token, "alice").await.unwrap(),
        "the logout revoked the session the first use had activated"
    );
}

/// A logout whose cutoff predates a newer sign-in leaves that provisional
/// session alive but does not count it as live, so it quiesces the account.
/// The first use must therefore restart the receive path, not only clear the
/// flag, or a valid newer login stays disconnected.
#[tokio::test]
async fn a_first_use_reconnects_the_account_a_stale_logout_quiesced() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .unwrap();
    // A stored binding gives reconciliation a receive path to restart.
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    let digests = derive_password_digests(&password).expect("digests");
    store
        .bind_legacy(
            "alice",
            LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
            LegacyConfig {
                rtx_host: "rtx.example".to_string(),
                rtx_port: 8000,
                rtx_account: "alice".to_string(),
            },
            now,
        )
        .await
        .expect("seed binding");
    let pending = TokenDigest::of("fresh");
    store
        .create_session(
            pending,
            "alice",
            now,
            now + time::Duration::hours(1),
            8,
            true,
        )
        .await
        .expect("issue a provisional session");

    let outcome = state
        .logout_account("alice", now - time::Duration::seconds(1))
        .await
        .expect("the stale logout runs");
    assert!(
        outcome.suppressed,
        "a provisional session is not a live session for the logout decision"
    );
    assert_eq!(
        outcome.revoked_sessions, 0,
        "the newer session survives the stale cutoff"
    );
    assert_eq!(
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the stale logout quiesced the receive path"
    );

    state
        .authenticate("fresh")
        .await
        .expect("the first use activates the session");

    wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
    assert!(
        !store.is_session_suppressed("alice").await.unwrap(),
        "the first use lifted the durable sign-out"
    );
    assert!(
        state.token_is_live("fresh", "alice").await.unwrap(),
        "the surviving session is live after its first use"
    );
}

/// A request can be cancelled after its first use committed durably. The
/// row is then no longer provisional, so the next authentication must resume
/// the pending activation rather than treat the account as settled.
#[tokio::test]
async fn a_cancelled_first_use_is_resumed_by_the_next_authentication() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .unwrap();
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    let digests = derive_password_digests(&password).expect("digests");
    store
        .bind_legacy(
            "alice",
            LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
            LegacyConfig {
                rtx_host: "rtx.example".to_string(),
                rtx_port: 8000,
                rtx_account: "alice".to_string(),
            },
            now,
        )
        .await
        .expect("seed binding");
    let pending = TokenDigest::of("fresh");
    store
        .create_session(
            pending,
            "alice",
            now,
            now + time::Duration::hours(1),
            8,
            true,
        )
        .await
        .expect("issue a provisional session");
    // A stale logout quiesces the account while the newer row survives.
    let outcome = state
        .logout_account("alice", now - time::Duration::seconds(1))
        .await
        .expect("the stale logout runs");
    assert!(outcome.suppressed);

    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_activation_pause_for_test(Arc::clone(&pause));
    let first_use = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.authenticate("fresh").await })
    };
    within("the activation pause", pause.reached.notified()).await;
    first_use.abort();
    let _ = first_use.await;

    assert!(
        !store
            .session(&pending)
            .await
            .expect("session")
            .expect("row")
            .provisional,
        "the durable activation committed before the request was cancelled"
    );
    {
        let guard = state.binding_guard_for_test("alice").await;
        assert!(
            guard.suppressed,
            "the in-memory state was never lifted by the cancelled request"
        );
        assert!(
            !guard.reconciled,
            "the quiesced receive path was never reconciled"
        );
    }
    assert_eq!(
        gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no receive path was started by the cancelled request"
    );
    assert!(
        state.reconcile_required_for_test("alice"),
        "the first use is still pending"
    );
    {
        // A later request on the same account must not drop the only record
        // that the receive path still has to be reconciled.
        let entry = state.binding.account("alice").expect("coordinator entry");
        state.binding.reclaim("alice", &entry);
        assert_eq!(
            state.binding_account_count_for_test(),
            1,
            "a pending first use keeps its coordinator entry"
        );
    }

    state
        .authenticate("fresh")
        .await
        .expect("the next authentication resumes the first use");

    wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
    {
        let guard = state.binding_guard_for_test("alice").await;
        assert!(
            !guard.suppressed,
            "the resumed first use lifted the in-memory sign-out"
        );
    }
    assert!(
        !store.is_session_suppressed("alice").await.unwrap(),
        "the durable state stays lifted"
    );
    assert!(
        !state.reconcile_required_for_test("alice"),
        "a resumed first use that settles leaves nothing pending"
    );
}

/// A reconcile failure on the resumed first use keeps it pending, so the
/// next authentication still restores the receive path instead of accepting
/// the account as settled.
#[tokio::test]
async fn a_failed_reconcile_keeps_the_first_use_pending() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .unwrap();
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    let digests = derive_password_digests(&password).expect("digests");
    store
        .bind_legacy(
            "alice",
            LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
            LegacyConfig {
                rtx_host: "rtx.example".to_string(),
                rtx_port: 8000,
                rtx_account: "alice".to_string(),
            },
            now,
        )
        .await
        .expect("seed binding");
    let pending = TokenDigest::of("fresh");
    store
        .create_session(
            pending,
            "alice",
            now,
            now + time::Duration::hours(1),
            8,
            true,
        )
        .await
        .expect("issue a provisional session");
    let outcome = state
        .logout_account("alice", now - time::Duration::seconds(1))
        .await
        .expect("the stale logout runs");
    assert!(outcome.suppressed);

    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_activation_pause_for_test(Arc::clone(&pause));
    let first_use = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.authenticate("fresh").await })
    };
    within("the activation pause", pause.reached.notified()).await;
    first_use.abort();
    let _ = first_use.await;

    // Every reconciliation read in the resumed attempt fails.
    store.fail_next_reads(RECONCILE_MAX_ATTEMPTS);
    let error = state
        .authenticate("fresh")
        .await
        .expect_err("the resumed first use reports the failed reconcile");
    assert!(matches!(error, ApiError::Internal));
    assert!(
        state.reconcile_required_for_test("alice"),
        "a failed reconcile does not settle the first use"
    );

    wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
    state
        .authenticate("fresh")
        .await
        .expect("a later authentication settles the pending first use");
    assert!(
        !state.reconcile_required_for_test("alice"),
        "the settled first use leaves nothing pending"
    );
}

/// An account that is durably signed out, quiesced, and holds a seeded
/// binding so an applied first use has a receive path to restart.
async fn quiesced_account(store: &Arc<MemoryStore>, state: &Arc<AppState>, now: OffsetDateTime) {
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .unwrap();
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    let digests = derive_password_digests(&password).expect("digests");
    store
        .bind_legacy(
            "alice",
            LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
            LegacyConfig {
                rtx_host: "rtx.example".to_string(),
                rtx_port: 8000,
                rtx_account: "alice".to_string(),
            },
            now,
        )
        .await
        .expect("seed binding");
    let outcome = state
        .logout_account("alice", now)
        .await
        .expect("the logout quiesces the account");
    assert!(outcome.suppressed);
}

/// Issues a provisional session that survives the logout above.
async fn issue_provisional(store: &Arc<MemoryStore>, token: &str, now: OffsetDateTime) {
    store
        .create_session(
            TokenDigest::of(token),
            "alice",
            now,
            now + time::Duration::hours(1),
            8,
            true,
        )
        .await
        .expect("issue a provisional session");
}

/// Starts a first use and cancels it after its durable activation.
async fn cancel_first_use(state: &Arc<AppState>, token: &'static str) {
    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_activation_pause_for_test(Arc::clone(&pause));
    let first_use = {
        let state = Arc::clone(state);
        tokio::spawn(async move { state.authenticate(token).await })
    };
    within("the activation pause", pause.reached.notified()).await;
    first_use.abort();
    let _ = first_use.await;
    assert!(
        state.reconcile_required_for_test("alice"),
        "the cancelled first use is still pending"
    );
}

/// Capacity pressure must never evict the only record of an unresolved
/// first use, and the retry must still restore the receive path.
#[tokio::test]
async fn capacity_pressure_keeps_an_unresolved_first_use() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    quiesced_account(&store, &state, now).await;
    issue_provisional(&store, "fresh", now).await;
    cancel_first_use(&state, "fresh").await;

    // Fill the coordinator to its hard cap with idle entries, then force one
    // more: eviction must pick an idle entry, never the unresolved account.
    for index in 0..MAX_BINDING_ACCOUNTS - 1 {
        state
            .binding
            .account(&format!("filler-{index}"))
            .expect("filler entry");
    }
    assert_eq!(
        state.binding_account_count_for_test(),
        MAX_BINDING_ACCOUNTS,
        "the coordinator is at its cap"
    );
    state
        .binding
        .account("newcomer")
        .expect("capacity pressure evicts an idle entry, not the pending one");
    assert!(
        state.reconcile_required_for_test("alice"),
        "the unresolved first use survived eviction"
    );

    state
        .authenticate("fresh")
        .await
        .expect("the retry still restores the account");
    wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
    assert!(
        !state.reconcile_required_for_test("alice"),
        "the restored first use is settled"
    );
}

/// A second first use that fails before its own durable write must not
/// forget an earlier cancelled one: the earlier session's next use has to
/// restore the receive path.
#[tokio::test]
async fn a_failed_second_first_use_keeps_the_unresolved_one() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    quiesced_account(&store, &state, now).await;
    issue_provisional(&store, "first", now).await;
    issue_provisional(&store, "second", now).await;
    cancel_first_use(&state, "first").await;

    store.fail_next_session_consumes(1);
    assert!(
        state.authenticate("second").await.is_err(),
        "the second first use fails at its durable write"
    );
    assert!(
        state.reconcile_required_for_test("alice"),
        "the earlier cancelled first use is still pending"
    );
    assert!(
        store
            .session(&TokenDigest::of("second"))
            .await
            .expect("session")
            .expect("row")
            .provisional,
        "the failed attempt changed nothing durably"
    );

    state
        .authenticate("first")
        .await
        .expect("the earlier session's next use restores the account");
    wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
    assert!(
        !state.reconcile_required_for_test("alice"),
        "the restored first use is settled"
    );
    assert!(state.token_is_live("first", "alice").await.unwrap());
}

/// A stale logout whose cutoff predates a newer active session keeps the
/// account signed in but neither quiesces nor reconciles. It must not settle
/// an unresolved first use, or that newer session never gets its receive
/// path back.
#[tokio::test]
async fn a_stale_logout_keeps_an_unresolved_first_use() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    quiesced_account(&store, &state, now).await;
    issue_provisional(&store, "fresh", now).await;
    cancel_first_use(&state, "fresh").await;
    assert_eq!(
        gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the cancelled first use never started receiving"
    );

    let outcome = state
        .logout_account("alice", now - time::Duration::seconds(1))
        .await
        .expect("the stale logout runs");
    assert!(
        !outcome.suppressed,
        "the newer activated session survives the older cutoff"
    );
    assert_eq!(outcome.revoked_sessions, 0);
    assert_eq!(
        gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the stale logout reconciles nothing"
    );
    assert!(
        state.reconcile_required_for_test("alice"),
        "the unresolved first use survives a logout that settled nothing"
    );

    state
        .authenticate("fresh")
        .await
        .expect("the surviving session's next use restores the account");
    wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
    assert!(
        !state.reconcile_required_for_test("alice"),
        "the restored first use is settled"
    );
}

#[tokio::test]
async fn an_accepted_dispatch_is_not_repeated_after_a_failed_outcome_write() {
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nsynthetic-outbound-image";
    let store = Arc::new(MemoryStore::new());
    let gateway = Arc::new(CountingGateway::new(GatewayOutcome::Accepted, false));
    let state =
        AppState::with_store_and_components(runtime_config(), store.clone(), gateway.clone());

    // The dispatch succeeds; storing its result fails. The evidence must
    // already be durable, so the retry below is idempotent.
    store.fail_next_outcome_writes(1);
    let first = state
        .accept_message_for_account("alice", image_request(UUID_A, "bob", "with image", PNG))
        .await
        .expect("the durable row is accepted even when the outcome write fails");
    assert_eq!(gateway.dispatches(), 1);
    assert_eq!(
        first.gateway_outcome,
        GatewayOutcome::Pending,
        "a result that could not be stored must not be reported as accepted"
    );
    assert!(first.image.is_some(), "the image was stored with the row");

    let retry = state
        .accept_message_for_account("alice", image_request(UUID_A, "bob", "with image", PNG))
        .await
        .expect("the retry returns the stored row");
    assert_eq!(retry.message_id, first.message_id);
    assert_eq!(
        gateway.dispatches(),
        1,
        "the retry must not send a second frame"
    );
    assert_eq!(state.messages().await.unwrap().len(), 1);
    assert_eq!(
        store
            .message_image(&first.message_id)
            .await
            .unwrap()
            .expect("image")
            .bytes,
        PNG
    );
}

#[tokio::test]
async fn a_cancelled_dispatch_leaves_a_durable_pending_row_and_no_stuck_lock() {
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nsynthetic-cancelled-image";
    let store = Arc::new(MemoryStore::new());
    let gateway = Arc::new(CountingGateway::new(GatewayOutcome::Accepted, true));
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let key = send_lock_key("alice", UUID_A);

    let task = tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            state
                .accept_message_for_account("alice", image_request(UUID_A, "bob", "in flight", PNG))
                .await
        }
    });
    gateway.wait_entered().await;
    task.abort();
    assert!(task.await.is_err(), "the task was cancelled");

    // The row and its image were durable before the dispatch, so the
    // cancellation cannot erase them.
    let rows = state.messages().await.unwrap();
    assert_eq!(rows.len(), 1, "the pre-dispatch row survived");
    assert_eq!(
        rows[0].gateway_outcome,
        GatewayOutcome::Pending,
        "the interrupted dispatch claims nothing about the wire"
    );
    assert!(
        store
            .message_image(&rows[0].message_id)
            .await
            .unwrap()
            .is_some(),
        "the image was stored with the row"
    );
    wait_until(|| send_lock_entries(&state) == 0).await;
    assert_eq!(send_lock_refs(&state, &key), 0);

    // The retry is the ambiguous outcome: the frames may be on the wire, so
    // it returns the pending row instead of dispatching again.
    let retry = state
        .accept_message_for_account("alice", image_request(UUID_A, "bob", "in flight", PNG))
        .await
        .expect("the retry returns the pending row");
    assert_eq!(retry.message_id, rows[0].message_id);
    assert_eq!(retry.gateway_outcome, GatewayOutcome::Pending);
    assert_eq!(
        gateway.dispatches(),
        1,
        "an ambiguous dispatch is never re-sent automatically"
    );
    assert_eq!(send_lock_entries(&state), 0);
}

#[tokio::test]
async fn a_cancelled_waiter_leaves_no_stuck_send_lock() {
    let gateway = Arc::new(CountingGateway::new(GatewayOutcome::Accepted, true));
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        Arc::new(MemoryStore::new()),
        gateway.clone(),
    ));
    let key = send_lock_key("alice", UUID_A);

    let first = tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            state
                .accept_message_for_account("alice", request(UUID_A, "bob", "one"))
                .await
        }
    });
    gateway.wait_entered().await;
    assert_eq!(send_lock_entries(&state), 1);

    // A second request for the same key waits on the gate; cancelling it
    // must not keep the entry alive after the holder finishes. Reference
    // counts here are the map entry, the holder's guard and its owned gate
    // guard (three), plus the waiter's guard while it waits (four).
    let second = tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            state
                .accept_message_for_account("alice", request(UUID_A, "bob", "one"))
                .await
        }
    });
    wait_until(|| send_lock_refs(&state, &key) >= 4).await;
    second.abort();
    assert!(second.await.is_err(), "the waiter was cancelled");
    wait_until(|| send_lock_refs(&state, &key) == 3).await;

    gateway.release();
    let first = first
        .await
        .expect("the holder finishes")
        .expect("the first send is accepted");
    assert_eq!(first.gateway_outcome, GatewayOutcome::Accepted);
    wait_until(|| send_lock_entries(&state) == 0).await;

    // The key is free again: a new send with a fresh id works normally.
    let next = state
        .accept_message_for_account("alice", request(UUID_B, "bob", "two"))
        .await
        .expect("a new send after cleanup");
    assert_eq!(next.gateway_outcome, GatewayOutcome::Accepted);
    assert_eq!(send_lock_entries(&state), 0);
}

#[tokio::test]
async fn message_capacity_is_rejected_not_evicted() {
    let state = AppState::new(Config {
        message_capacity: 1,
        ..runtime_config()
    });
    state
        .accept_message_for_account("alice", request(UUID_A, "bob", "one"))
        .await
        .unwrap();
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_B, "bob", "two"))
            .await,
        Err(ApiError::CapacityExceeded(_))
    ));
    assert_eq!(state.messages().await.unwrap().len(), 1);
}

#[tokio::test]
async fn conversation_requires_distinct_known_peer() {
    let state = state();
    assert!(state.conversation("alice", "alice").await.is_err());
    assert!(state.conversation("alice", "mallory").await.is_err());
    state
        .accept_message_for_account("alice", request(UUID_A, "bob", "hi"))
        .await
        .unwrap();
    assert_eq!(state.conversation("alice", "bob").await.unwrap().len(), 1);
    assert_eq!(state.conversation("bob", "alice").await.unwrap().len(), 1);
}

fn offline_relay(store: Arc<dyn Store>) -> InboundRelay {
    let (events, _rx) = broadcast::channel(BROADCAST_CAPACITY);
    InboundRelay {
        store,
        events,
        capacity: DEFAULT_MESSAGE_CAPACITY,
        announced: std::sync::Mutex::new(AnnouncedInbound::default()),
        delivery_gate: None,
    }
}

async fn wait_for_gate(
    counter: &std::sync::atomic::AtomicUsize,
    expected: usize,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if counter.load(std::sync::atomic::Ordering::Acquire) >= expected {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn gated_relay(
    store: Arc<dyn Store>,
    gate: Arc<DeliveryGate>,
) -> (Arc<InboundRelay>, broadcast::Receiver<ServerEvent>) {
    let (events, rx) = broadcast::channel(BROADCAST_CAPACITY);
    (
        Arc::new(InboundRelay {
            store,
            events,
            capacity: DEFAULT_MESSAGE_CAPACITY,
            announced: std::sync::Mutex::new(AnnouncedInbound::default()),
            delivery_gate: Some(gate),
        }),
        rx,
    )
}

#[test]
fn the_announced_inbound_set_is_bounded() {
    let mut announced = AnnouncedInbound::default();
    for index in 0..MAX_ANNOUNCED_INBOUND + 32 {
        assert!(announced.claim(&format!("id-{index}")));
    }
    assert_eq!(announced.ids.len(), MAX_ANNOUNCED_INBOUND);
    assert_eq!(announced.order.len(), MAX_ANNOUNCED_INBOUND);
    // The newest id is still deduplicated.
    let newest = format!("id-{}", MAX_ANNOUNCED_INBOUND + 31);
    assert!(!announced.claim(&newest));
}

#[tokio::test]
async fn a_delivery_cancelled_before_insert_is_announced_once_on_retry() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let gate = Arc::new(DeliveryGate {
        before_insert: tokio::sync::watch::channel(false).0,
        after_insert: tokio::sync::watch::channel(true).0,
        before_reached: std::sync::atomic::AtomicUsize::new(0),
        after_reached: std::sync::atomic::AtomicUsize::new(0),
    });
    let (relay, mut events) = gated_relay(Arc::clone(&store), Arc::clone(&gate));
    let message = offline_message(None, "before-insert");

    let first = tokio::spawn({
        let relay = Arc::clone(&relay);
        let message = message.clone();
        async move { relay.deliver_inbound(message).await }
    });
    assert!(
        wait_for_gate(&gate.before_reached, 1, Duration::from_secs(2)).await,
        "the delivery reached the pre-insert pause"
    );
    first.abort();
    let _ = first.await;
    assert_eq!(
        store.message_count().await.expect("count"),
        0,
        "a delivery cancelled before the insert has no row"
    );
    assert!(events.try_recv().is_err(), "nothing was announced");

    gate.before_insert.send_replace(true);
    let id = relay
        .deliver_inbound(message.clone())
        .await
        .expect("the retry stores the message");
    assert_eq!(store.message_count().await.expect("count"), 1);
    assert!(matches!(
        events.recv().await.expect("announced once"),
        ServerEvent::Message(_)
    ));
    assert!(events.try_recv().is_err(), "one event only");

    let again = relay
        .deliver_inbound(message)
        .await
        .expect("a repeated delivery is idempotent");
    assert_eq!(again, id);
    assert_eq!(store.message_count().await.expect("count"), 1);
    assert!(
        events.try_recv().is_err(),
        "a repeated delivery emits no second event"
    );
}

#[tokio::test]
async fn a_delivery_cancelled_after_insert_is_announced_once_on_retry() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let gate = Arc::new(DeliveryGate {
        before_insert: tokio::sync::watch::channel(true).0,
        after_insert: tokio::sync::watch::channel(false).0,
        before_reached: std::sync::atomic::AtomicUsize::new(0),
        after_reached: std::sync::atomic::AtomicUsize::new(0),
    });
    let (relay, mut events) = gated_relay(Arc::clone(&store), Arc::clone(&gate));
    let message = offline_message(None, "after-insert");

    let first = tokio::spawn({
        let relay = Arc::clone(&relay);
        let message = message.clone();
        async move { relay.deliver_inbound(message).await }
    });
    assert!(
        wait_for_gate(&gate.after_reached, 1, Duration::from_secs(2)).await,
        "the delivery reached the post-insert pause"
    );
    first.abort();
    let _ = first.await;
    assert_eq!(
        store.message_count().await.expect("count"),
        1,
        "the row was persisted before the broadcast"
    );
    assert!(
        events.try_recv().is_err(),
        "the cancelled delivery did not announce"
    );

    gate.after_insert.send_replace(true);
    let id = relay
        .deliver_inbound(message.clone())
        .await
        .expect("the retry finds the stored row");
    assert_eq!(store.message_count().await.expect("count"), 1);
    assert!(matches!(
        events.recv().await.expect("the retry announces the row"),
        ServerEvent::Message(_)
    ));
    assert!(events.try_recv().is_err(), "one event only");

    let again = relay
        .deliver_inbound(message)
        .await
        .expect("a repeated delivery is idempotent");
    assert_eq!(again, id);
    assert!(
        events.try_recv().is_err(),
        "the retry did not emit a duplicate event"
    );
}

fn offline_message(create_time: Option<u32>, title: &str) -> InboundMessage {
    InboundMessage {
        account_id: "acct".to_string(),
        peer: "peer".to_string(),
        text: title.to_string(),
        message_id: crate::gateway::InboundMessageId::Offline {
            msg_id: "{THREAD}".to_string(),
            create_time,
            title: title.to_string(),
        },
        prefix: None,
    }
}

#[tokio::test]
async fn two_messages_of_one_offline_thread_are_stored_separately() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let relay = offline_relay(Arc::clone(&store));

    let first = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "one"))
        .await
        .expect("first record");
    let second = relay
        .deliver_inbound(offline_message(Some(1_700_000_050), "two"))
        .await
        .expect("second record");

    assert_ne!(
        first, second,
        "a shared MsgID must not collapse two queued messages"
    );
    assert_eq!(store.message_count().await.unwrap(), 2);
}

#[tokio::test]
async fn two_messages_of_one_thread_in_one_second_are_separated_by_title() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let relay = offline_relay(Arc::clone(&store));

    let first = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "<图片: one.png>"))
        .await
        .expect("first record");
    let second = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "<图片: two.png>"))
        .await
        .expect("second record");

    assert_ne!(
        first, second,
        "the same second and thread id must not collapse two different titles"
    );
    assert_eq!(store.message_count().await.unwrap(), 2);
}

#[tokio::test]
async fn an_identical_offline_record_is_the_only_indistinguishable_case() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let relay = offline_relay(Arc::clone(&store));

    let first = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "same"))
        .await
        .expect("first delivery");
    let second = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "same"))
        .await
        .expect("identical delivery");

    assert_eq!(
        first, second,
        "id, second and title are all equal: nothing on the wire separates them"
    );
    assert_eq!(store.message_count().await.unwrap(), 1);
}

#[tokio::test]
async fn a_repeated_offline_delivery_stores_one_row() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let relay = offline_relay(Arc::clone(&store));

    let first = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "one"))
        .await
        .expect("first delivery");
    let second = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "one"))
        .await
        .expect("repeated delivery");

    assert_eq!(
        first, second,
        "a re-pulled record is the same message, not a new one"
    );
    assert_eq!(store.message_count().await.unwrap(), 1);
}

#[tokio::test]
async fn a_record_without_a_timestamp_falls_back_to_its_title() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let relay = offline_relay(Arc::clone(&store));

    assert!(
        relay
            .deliver_inbound(offline_message(None, "one"))
            .await
            .is_some()
    );
    assert!(
        relay
            .deliver_inbound(offline_message(None, "two"))
            .await
            .is_some()
    );
    assert_eq!(store.message_count().await.unwrap(), 2);

    // The residual ambiguity is real: with no timestamp and the same title,
    // nothing on the wire separates the two records.
    assert!(
        relay
            .deliver_inbound(offline_message(None, "one"))
            .await
            .is_some()
    );
    assert_eq!(store.message_count().await.unwrap(), 2);
}

#[tokio::test]
async fn an_image_refresh_without_subscribers_is_still_published() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    // `offline_relay` drops its only receiver, so the broadcast has no
    // live subscriber at all.
    let relay = offline_relay(Arc::clone(&store));
    let id = relay
        .deliver_inbound(offline_message(None, "with-image"))
        .await
        .expect("message stored");
    store
        .save_message_image(&id, "image/png", b"png", OffsetDateTime::now_utc())
        .await
        .expect("image stored");

    assert_eq!(
        relay.attachment_ready("acct", &id).await,
        AttachmentAnnouncement::Published,
        "no live recipient is not a publication failure"
    );
}

#[tokio::test]
async fn an_image_refresh_is_published_to_an_unrelated_subscriber() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let (events, mut rx) = broadcast::channel(BROADCAST_CAPACITY);
    let relay = InboundRelay {
        store: Arc::clone(&store),
        events,
        capacity: DEFAULT_MESSAGE_CAPACITY,
        announced: std::sync::Mutex::new(AnnouncedInbound::default()),
        delivery_gate: None,
    };
    let id = relay
        .deliver_inbound(offline_message(None, "with-image"))
        .await
        .expect("message stored");
    store
        .save_message_image(&id, "image/png", b"png", OffsetDateTime::now_utc())
        .await
        .expect("image stored");
    while rx.try_recv().is_ok() {}

    assert_eq!(
        relay.attachment_ready("acct", &id).await,
        AttachmentAnnouncement::Published
    );
    let event = rx.try_recv().expect("the refresh was published");
    match event {
        ServerEvent::Message(message) => assert_eq!(message.message_id, id),
        _ => panic!("an image refresh publishes the refreshed message"),
    }
}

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

/// C→B→C re-binds each observe a change and retire exactly once; the
/// consistent snapshot ends on the last written binding.
#[tokio::test]
async fn rebind_c_b_c_retires_each_change_and_ends_at_the_last_binding() {
    let gateway = Arc::new(RecordingGateway::default());
    let state = Arc::new(AppState::with_components(runtime_config(), gateway.clone()));
    let now = OffsetDateTime::now_utc();
    state
        .store
        .upsert_account("alice", "alice", modern_rtx_protocol::Realm::Rtx, now)
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "c.example", 8000, "acct-c", &password)
        .await
        .expect("bind C");
    state
        .bind_legacy("alice", "b.example", 8001, "acct-b", &password)
        .await
        .expect("bind B");
    state
        .bind_legacy("alice", "c.example", 8000, "acct-c", &password)
        .await
        .expect("bind C again");

    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        3,
        "every change retires the previous generation"
    );
    // An identical retry after the change is already applied must not
    // disturb the live session/actor again.
    state
        .bind_legacy("alice", "c.example", 8000, "acct-c", &password)
        .await
        .expect("idempotent retry");
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        3,
        "an identical retry retires nothing"
    );
    let config = state
        .store
        .legacy_config("alice")
        .await
        .expect("read config")
        .expect("config exists");
    assert_eq!(config.rtx_host, "c.example");
    assert_eq!(config.rtx_account, "acct-c");
    let (_config, binding) = state
        .store
        .legacy_binding_and_config("alice")
        .await
        .expect("consistent read")
        .expect("snapshot exists");
    assert!(binding.is_some(), "the snapshot carries the binding");
}

/// A bind or unbind holds the account lock across its store write and
/// gateway retirement, so a concurrent operation cannot interleave.
#[tokio::test]
async fn a_bind_and_unbind_hold_the_account_lock() {
    let gateway = Arc::new(RecordingGateway::default());
    let state = Arc::new(AppState::with_components(runtime_config(), gateway.clone()));
    let now = OffsetDateTime::now_utc();
    state
        .store
        .upsert_account("alice", "alice", modern_rtx_protocol::Realm::Rtx, now)
        .await
        .expect("upsert alice");

    let guard = state.binding_guard_for_test("alice").await;
    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none(),
        "the bind waits for the lock before writing"
    );
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    drop(guard);
    bind.await.expect("join bind").expect("bind succeeds");
    assert!(
        state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_some()
    );
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );

    let guard = state.binding_guard_for_test("alice").await;
    let unbind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.unbind_legacy("alice").await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_some(),
        "the unbind waits for the lock"
    );
    drop(guard);
    assert!(unbind.await.expect("join unbind").expect("unbind"));
    assert!(
        state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none()
    );
    assert_eq!(
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

/// A failed sign-in's bind/rollback transaction is serialized with a
/// concurrent bind: the bind waits, then commits over the rolled-back state
/// and is not overwritten by the rollback.
#[tokio::test]
async fn a_failed_login_transaction_serializes_with_a_concurrent_bind() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Rejected, false, false));
    let state = Arc::new(AppState::with_components(runtime_config(), gateway.clone()));
    let now = OffsetDateTime::now_utc();
    state
        .store
        .upsert_account("alice", "alice", modern_rtx_protocol::Realm::Rtx, now)
        .await
        .expect("upsert alice");

    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    wait_until(|| {
        gateway
            .sign_in_calls
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;

    let concurrent_bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "other.example", 8001, "acct-other", &password)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !concurrent_bind.is_finished(),
        "the concurrent bind waits for the whole sign-in transaction"
    );
    let during = state
        .store
        .legacy_config("alice")
        .await
        .expect("read config")
        .expect("the attempted binding is committed while the login runs");
    assert_eq!(during.rtx_host, "rtx.example");

    gateway.release_sign_in();
    assert!(
        sign_in.await.expect("join sign-in").is_err(),
        "the login is rejected"
    );
    concurrent_bind
        .await
        .expect("join bind")
        .expect("the concurrent bind succeeds after the rollback");

    let final_config = state
        .store
        .legacy_config("alice")
        .await
        .expect("read config")
        .expect("the concurrent bind's config");
    assert_eq!(final_config.rtx_host, "other.example");
    assert_eq!(final_config.rtx_account, "acct-other");
    // Whichever path applies last, the gateway converges on the final
    // binding exactly once; the rolled-back temporary binding never becomes
    // the account's usable state.
    assert!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "the final binding was applied to the gateway"
    );
    assert!(
        !state
            .store
            .is_enrolled("alice")
            .await
            .expect("read enrollment"),
        "a rejected sign-in never enrolls the account"
    );
}

/// A bind dropped after its store write but before its gateway retirement
/// is completed by the detached supervisor; an identical retry does not
/// retire the applied state again.
#[tokio::test]
async fn a_cancelled_bind_is_completed_by_the_detached_supervisor() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, true, false));
    let state = Arc::new(AppState::with_components(runtime_config(), gateway.clone()));
    let now = OffsetDateTime::now_utc();
    state
        .store
        .upsert_account("alice", "alice", modern_rtx_protocol::Realm::Rtx, now)
        .await
        .expect("upsert alice");

    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                .await
        })
    };
    // The transfer starts only after the store write committed.
    wait_until(|| {
        gateway
            .retirement_starts
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;
    bind.abort();
    let _ = bind.await;
    assert!(
        state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_some(),
        "the store write committed before the cancellation"
    );

    // Only the detached task owns the gateway transition; releasing its
    // first retirement lets it complete exactly once.
    gateway.release_retirement();
    wait_settled(&state, "alice").await;
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "exactly one retirement for the committed revision"
    );

    let before = gateway
        .retirements
        .load(std::sync::atomic::Ordering::Relaxed);
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("identical retry");
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        before,
        "an identical retry after the applied state retires nothing"
    );
}

/// An unbind dropped after its delete but before its gateway disconnect is
/// completed by the detached supervisor; an identical retry is a no-op.
#[tokio::test]
async fn a_cancelled_unbind_is_completed_by_the_detached_supervisor() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, false, true));
    let state = Arc::new(AppState::with_components(runtime_config(), gateway.clone()));
    let now = OffsetDateTime::now_utc();
    state
        .store
        .upsert_account("alice", "alice", modern_rtx_protocol::Realm::Rtx, now)
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("bind");

    let unbind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.unbind_legacy("alice").await })
    };
    // The disconnect starts only after the delete committed.
    wait_until(|| {
        gateway
            .disconnect_starts
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;
    unbind.abort();
    let _ = unbind.await;
    assert!(
        state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none(),
        "the delete committed before the cancellation"
    );

    gateway.release_disconnect();
    wait_settled(&state, "alice").await;
    assert_eq!(
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "exactly one disconnect for the committed delete"
    );

    let before = gateway
        .disconnects
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        !state.unbind_legacy("alice").await.expect("identical retry"),
        "the binding is already gone"
    );
    assert_eq!(
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::Relaxed),
        before,
        "an identical retry after the applied state disconnects nothing"
    );
}

/// Cancelling a request while the store has committed but not yet returned
/// still leaves the bind owned and reconciled.
#[tokio::test]
async fn a_bind_whose_store_commit_outlives_the_request_is_reconciled() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");

    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
    store.set_commit_gate(Some(gate));

    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                .await
        })
    };
    // The gate fires after the inner write committed but before the store
    // call returns to the request.
    reached.changed().await.expect("commit reached");
    bind.abort();
    let _ = bind.await;
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_some(),
        "the write committed even though the caller never saw the result"
    );

    release.send_replace(true);
    wait_settled(&state, "alice").await;
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the detached task reconciles the uncertain commit exactly once"
    );
}

/// Cancelling a request while the store has committed a delete but not yet
/// returned still leaves the unbind owned and reconciled.
#[tokio::test]
async fn an_unbind_whose_store_delete_outlives_the_request_is_reconciled() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("bind");

    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Unbind, false);
    store.set_commit_gate(Some(gate));

    let unbind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.unbind_legacy("alice").await })
    };
    reached.changed().await.expect("delete reached");
    unbind.abort();
    let _ = unbind.await;
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none(),
        "the delete committed even though the caller never saw the result"
    );

    release.send_replace(true);
    wait_settled(&state, "alice").await;
    assert_eq!(
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the detached task disconnects exactly once for the uncertain delete"
    );
}

/// Cancelling a request while the rollback store write has committed but not
/// returned still restores the previous binding.
#[tokio::test]
async fn a_rollback_whose_store_write_outlives_the_request_is_completed() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Rejected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");

    // The rollback of an unbound account is an unbind; gate only that.
    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Unbind, false);
    store.set_commit_gate(Some(gate));

    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    // Let the LOGIN be rejected at once so the attempt reaches its rollback;
    // the rollback's delete is what the gate pauses.
    gateway.release_sign_in();
    reached.changed().await.expect("rollback write reached");
    sign_in.abort();
    let _ = sign_in.await;
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none(),
        "the rollback delete committed before the request was dropped"
    );

    release.send_replace(true);
    wait_settled(&state, "alice").await;
    let guard = state.binding_guard_for_test("alice").await;
    assert!(
        guard.pending_rollback.is_none(),
        "the restore point was cleared after the rollback"
    );
    drop(guard);
    assert!(
        !store.is_enrolled("alice").await.expect("read enrollment"),
        "the cancelled sign-in never enrolled the account"
    );
}

/// Cancelling a sign-in during the LOGIN rolls the temporary binding back
/// before a later mutation can observe or keep it.
#[tokio::test]
async fn a_cancelled_sign_in_rolls_back_before_a_concurrent_mutation() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Rejected, false, false));
    let state = Arc::new(AppState::with_components(runtime_config(), gateway.clone()));
    let now = OffsetDateTime::now_utc();
    state
        .store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "old.example", 8000, "acct-old", &password)
        .await
        .expect("initial bind");

    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    wait_until(|| {
        gateway
            .sign_in_calls
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;
    let during = state
        .store
        .legacy_config("alice")
        .await
        .expect("read config")
        .expect("the temporary binding is committed while the login runs");
    assert_eq!(during.rtx_host, "rtx.example");

    sign_in.abort();
    let _ = sign_in.await;
    // The owner is still inside the gated LOGIN; let it return so it can
    // observe the cancellation and roll back.
    gateway.release_sign_in();

    // The later mutation blocks on the sign-in's account lock, then runs
    // against the restored binding.
    assert!(
        state
            .unbind_legacy("alice")
            .await
            .expect("concurrent unbind"),
        "the restored binding is the one the unbind removes"
    );
    assert!(
        state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none()
    );
    assert!(
        !state
            .store
            .is_enrolled("alice")
            .await
            .expect("read enrollment"),
        "the cancelled sign-in never enrolled the account"
    );
    wait_settled(&state, "alice").await;
}

/// A transient store failure never silently abandons reconciliation: the
/// detached task keeps retrying past its fast-attempt window.
#[tokio::test]
async fn a_transient_store_failure_does_not_abandon_reconciliation() {
    let gateway = Arc::new(RecordingGateway::default());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");

    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
    store.set_commit_gate(Some(gate));
    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                .await
        })
    };
    reached.changed().await.expect("commit reached");
    // More failures than the fast-attempt window; recovery must continue.
    store.fail_next_reads(RECONCILE_FAST_ATTEMPTS + 1);
    release.send_replace(true);
    bind.await
        .expect("join bind")
        .expect("the committed bind returns");
    wait_settled(&state, "alice").await;
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the revision is applied after the transient failures clear"
    );
}

/// The store write belongs to the detached owner, so it becomes visible only
/// after the request is cancelled — never while the request is still live.
#[tokio::test]
async fn a_cancelled_bind_commits_after_the_request_is_gone() {
    let gateway = Arc::new(RecordingGateway::default());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, true);
    store.set_commit_gate(Some(gate));
    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                .await
        })
    };
    reached.changed().await.expect("pre-commit reached");
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none(),
        "the write is not visible while the request is still running"
    );

    bind.abort();
    let _ = bind.await;
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none(),
        "the write is still not visible right after the request is cancelled"
    );

    release.send_replace(true);
    wait_settled(&state, "alice").await;
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_some(),
        "the detached owner commits the write after the request is gone"
    );
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

/// A cancelled no-op or a write that never commits must not retire a live
/// actor.
#[tokio::test]
async fn a_cancelled_no_op_or_failed_write_does_not_retire() {
    let gateway = Arc::new(RecordingGateway::default());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("bind");
    let after_bind = gateway
        .retirements
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(after_bind, 1);

    // A write that fails before committing is never reconciled.
    store.fail_next_writes(1);
    assert!(
        state
            .bind_legacy("alice", "y.example", 8001, "acct-y", &password)
            .await
            .is_err(),
        "the write failure is reported"
    );
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        after_bind,
        "an uncommitted write does not retire the live actor"
    );

    // A request cancelled before its write commits does not retire either,
    // even though a live actor exists for the account.
    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, true);
    store.set_commit_gate(Some(gate));
    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "z.example", 8002, "acct-z", &password)
                .await
        })
    };
    reached.changed().await.expect("pre-commit reached");
    bind.abort();
    let _ = bind.await;
    // Arm a write failure while the detached owner is paused before commit,
    // so the write never lands.
    store.fail_next_writes(1);
    release.send_replace(true);
    wait_settled(&state, "alice").await;
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        after_bind,
        "a cancelled, never-committed write does not retire the live actor"
    );
}

/// A reconciliation that outlives the request window is reported as a
/// failure, and the detached owner still completes it.
#[tokio::test]
async fn a_reconciliation_past_the_request_window_reports_failure_then_recovers() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, true, false));
    let state = Arc::new(AppState::with_components(runtime_config(), gateway.clone()));
    state
        .store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };

    // The first retirement is gated, so the request cannot settle inside
    // its window.
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        state.bind_legacy("alice", "x.example", 8000, "acct-x", &password),
    )
    .await
    .expect("bind returns");
    assert!(
        result.is_err(),
        "a pending transition must not report success"
    );
    assert!(
        state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_some(),
        "the durable write is still committed"
    );

    gateway.release_retirement();
    wait_settled(&state, "alice").await;
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the detached owner recovers and retires exactly once"
    );
    assert!(
        state
            .legacy_binding_state("alice")
            .await
            .expect("settled binding state")
            .is_some()
    );
}

/// Invalid accounts allocate no coordinator entry, and the map is
/// hard-bounded even under heavy use.
#[tokio::test]
async fn invalid_accounts_do_not_grow_the_coordinator() {
    let state = AppState::new(runtime_config());
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    for index in 0..500 {
        let user = format!("user-{index}");
        assert!(
            state
                .bind_legacy(&user, "bad host", 8000, "acct", &password)
                .await
                .is_err()
        );
    }
    assert_eq!(
        state.binding_account_count_for_test(),
        0,
        "validation happens before coordinator allocation"
    );

    for index in 0..(MAX_BINDING_ACCOUNTS + 64) {
        let _ = state.binding.account(&format!("acct-{index}"));
    }
    assert!(
        state.binding_account_count_for_test() <= MAX_BINDING_ACCOUNTS,
        "the coordinator map is hard-bounded"
    );
}

/// A permanently failing reconciliation stops after its bounded retries,
/// keeps the durable write, and surfaces the failure instead of succeeding.
#[tokio::test]
async fn a_permanently_failing_reconciliation_defers_without_losing_the_write() {
    let gateway = Arc::new(RecordingGateway::default());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
    store.set_commit_gate(Some(gate));
    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                .await
        })
    };
    reached.changed().await.expect("commit reached");
    // Every subsequent snapshot read fails, so reconciliation exhausts its
    // bounded retries.
    store.fail_next_reads(u32::MAX);
    release.send_replace(true);

    assert!(
        bind.await.expect("join bind").is_err(),
        "an un-reconciled transition is not reported as success"
    );
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_some(),
        "the durable write survives the deferred reconciliation"
    );

    // The bounded retry task has exited (the lock is free) and the failure
    // is surfaced rather than served as if it were current.
    let guard = state.binding_guard_for_test("alice").await;
    assert!(guard.reconcile_deferred);
    drop(guard);
    assert!(
        state.legacy_binding_state("alice").await.is_err(),
        "stale usage is surfaced"
    );
}

/// A burst above the in-flight owner budget is rejected before spawning.
#[tokio::test]
async fn a_request_burst_above_the_inflight_budget_is_rejected() {
    let state = Arc::new(AppState::new(runtime_config()));
    let mut permits = Vec::new();
    for _ in 0..MAX_INFLIGHT_MUTATIONS {
        permits.push(state.binding.try_reserve().expect("reserve"));
    }
    assert!(
        state.binding.try_reserve().is_err(),
        "an exhausted budget is an explicit overload"
    );
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    assert!(matches!(
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await,
        Err(ApiError::CapacityExceeded(_))
    ));
    drop(permits);
}

/// A full coordinator whose entries all hold unresolved state reports
/// overload instead of splitting a lock or growing without bound.
#[tokio::test]
async fn a_full_coordinator_with_unresolved_state_reports_overload() {
    let state = AppState::new(runtime_config());
    for index in 0..MAX_BINDING_ACCOUNTS {
        let binding = state
            .binding
            .account(&format!("acct-{index}"))
            .expect("account entry");
        Arc::clone(&binding.state)
            .lock_owned()
            .await
            .reconcile_deferred = true;
    }
    assert!(matches!(
        state.binding.account("new-account"),
        Err(ApiError::CapacityExceeded(_))
    ));
}

/// A caller cancelled while the temporary sign-in write is still in flight
/// leaves the write to settle, then rolls it back to the prior binding.
#[tokio::test]
async fn a_cancelled_sign_in_settles_a_delayed_commit_and_restores_the_prior_binding() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "old.example", 8000, "acct-old", &password)
        .await
        .expect("prior bind");

    // Pause the temporary write before it commits.
    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, true);
    store.set_commit_gate(Some(gate));
    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    reached.changed().await.expect("temporary write reached");
    assert_eq!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .expect("prior binding")
            .rtx_host,
        "old.example",
        "the delayed commit has not become visible yet"
    );

    sign_in.abort();
    let _ = sign_in.await;

    // The commit is now allowed to settle after the caller is gone; the
    // owner must let it land, then restore the prior binding.
    release.send_replace(true);
    wait_settled(&state, "alice").await;

    let restored = store
        .legacy_config("alice")
        .await
        .expect("read config")
        .expect("the prior binding is restored, not the temporary one");
    assert_eq!(restored.rtx_host, "old.example");
    assert_eq!(restored.rtx_account, "acct-old");
    assert!(
        !store.is_enrolled("alice").await.expect("read enrollment"),
        "the cancelled sign-in never enrolls the account"
    );
    let view = state
        .legacy_binding_state("alice")
        .await
        .expect("settled binding state")
        .expect("prior binding visible");
    assert_eq!(
        view.server_host,
        runtime_endpoint().host(),
        "the view reports this process's runtime endpoint, not the stored row"
    );
    assert_eq!(view.rtx_account, "acct-old");
}

/// A credential sign-in binds this process's runtime endpoint: a stored row
/// that carries another address neither survives the sign-in nor reaches
/// the binding view.
#[tokio::test]
async fn a_sign_in_binds_the_runtime_endpoint_and_a_stale_row_cannot_move_it() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    gateway.release_sign_in();
    let store = Arc::new(MemoryStore::new());
    let state =
        AppState::with_store_and_components(runtime_config(), store.clone(), gateway.clone());
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");
    store
        .bind_legacy(
            "alice",
            LegacyBinding::new([1; 16], Some([1; 16]), Some(7)),
            LegacyConfig {
                rtx_host: "stale.example".to_string(),
                rtx_port: 9999,
                rtx_account: "alice".to_string(),
            },
            now,
        )
        .await
        .expect("write the stale binding");

    state
        .create_rtx_session("alice", "pw")
        .await
        .expect("the sign-in succeeds");

    let config = store
        .legacy_config("alice")
        .await
        .expect("read config")
        .expect("the sign-in wrote a binding");
    assert_eq!(config.rtx_host, runtime_endpoint().host());
    assert_eq!(config.rtx_port, runtime_endpoint().port());
    let view = state
        .legacy_binding_state("alice")
        .await
        .expect("settled binding state")
        .expect("binding present");
    assert_eq!(view.server_host, runtime_endpoint().host());
    assert_eq!(view.server_port, runtime_endpoint().port());
}

/// A later mutation queued behind a cancelled sign-in's transaction runs
/// after the rollback and wins.
#[tokio::test]
async fn a_mutation_queued_behind_a_cancelled_sign_in_runs_after_the_rollback() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "old.example", 8000, "acct-old", &password)
        .await
        .expect("prior bind");

    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, true);
    store.set_commit_gate(Some(gate));
    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    reached.changed().await.expect("temporary write reached");

    let queued = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "new.example", 8002, "acct-new", &password)
                .await
        })
    };
    sign_in.abort();
    let _ = sign_in.await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !queued.is_finished(),
        "the queued mutation waits for the sign-in transaction lock"
    );

    release.send_replace(true);
    queued
        .await
        .expect("join queued bind")
        .expect("the queued bind runs after the rollback");
    wait_settled(&state, "alice").await;

    let final_config = store
        .legacy_config("alice")
        .await
        .expect("read config")
        .expect("the queued bind's config");
    assert_eq!(final_config.rtx_host, "new.example");
    assert_eq!(final_config.rtx_account, "acct-new");
    assert!(
        !store.is_enrolled("alice").await.expect("read enrollment"),
        "the cancelled sign-in never enrolls the account"
    );
}

/// A request that rejects the handoff (its session could not be issued)
/// makes the still-owning task roll the committed binding back.
#[tokio::test]
async fn a_rejected_sign_in_handoff_rolls_back_the_committed_binding() {
    let config = Config {
        session_capacity: 0,
        ..runtime_config()
    };
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let state = Arc::new(AppState::with_components(config, gateway.clone()));
    state
        .store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "old.example", 8000, "acct-old", &password)
        .await
        .expect("prior bind");

    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    wait_until(|| {
        gateway
            .sign_in_calls
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;
    gateway.release_sign_in();
    assert!(
        sign_in.await.expect("join sign-in").is_err(),
        "session issuance failed, so the sign-in must fail"
    );
    wait_settled(&state, "alice").await;

    let restored = state
        .store
        .legacy_config("alice")
        .await
        .expect("read config")
        .expect("prior binding restored");
    assert_eq!(restored.rtx_host, "old.example");
    assert!(
        !state
            .store
            .is_enrolled("alice")
            .await
            .expect("read enrollment"),
        "a rejected handoff never enrolls the account"
    );
}

/// A failed rollback keeps the temp binding pending/deferred and never marks
/// it reconciled; a later mutation retries and completes the restore.
#[tokio::test]
async fn a_failed_rollback_stays_deferred_and_is_retried() {
    let gateway = Arc::new(RecordingGateway::default());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "old.example", 8000, "acct-old", &password)
        .await
        .expect("prior bind");
    let previous = state
        .store
        .legacy_binding_and_config("alice")
        .await
        .expect("snapshot")
        .expect("prior snapshot");
    let digests = derive_password_digests(&password).expect("digests");

    let (binding, mut state_guard) = state.binding.lock("alice").await.expect("lock");
    state
        .binding
        .bind_locked("alice", "rtx.example", 8001, "acct-new", &digests)
        .await
        .expect("temporary write");
    state_guard.pending_rollback = Some((Some(previous.0), previous.1));

    store.fail_next_writes(1);
    state
        .binding
        .rollback_and_reconcile_locked("alice", &mut state_guard)
        .await;
    assert!(state_guard.pending_rollback.is_some());
    assert!(state_guard.reconcile_deferred);
    assert!(
        !state_guard.reconciled,
        "the temporary binding is never marked reconciled"
    );
    drop(state_guard);
    drop(binding);
    assert!(
        state.legacy_binding_state("alice").await.is_err(),
        "the deferred state is surfaced"
    );

    state
        .unbind_legacy("alice")
        .await
        .expect("a later mutation retries the pending restore");
    assert!(
        state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none(),
        "the pending restore ran before the later delete"
    );
}

/// A concurrent unbind cannot run before the web session is issued: the
/// owner holds the account lock through issuance and finalize.
#[tokio::test]
async fn a_concurrent_unbind_cannot_run_before_the_session_is_issued() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, true, false));
    let state = Arc::new(AppState::with_components(runtime_config(), gateway.clone()));
    state
        .store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    wait_until(|| {
        gateway
            .sign_in_calls
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;
    gateway.release_sign_in();
    wait_until(|| {
        gateway
            .retirement_starts
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;

    let unbind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.unbind_legacy("alice").await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !unbind.is_finished(),
        "the unbind cannot interleave before the session is issued"
    );

    gateway.release_retirement();
    let session = sign_in
        .await
        .expect("join sign-in")
        .expect("the session is issued");
    assert!(!session.token.is_empty());
    assert!(
        unbind.await.expect("join unbind").expect("unbind"),
        "the unbind runs after issuance"
    );
}

/// A final reconciliation failure after the LOGIN and the web-session write
/// must not be reported as a successful sign-in: the session token and the
/// enrollment are compensated, and the deferred state is surfaced.
#[tokio::test]
async fn a_final_reconcile_failure_after_session_issuance_fails_and_drops_the_session() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "old.example", 8001, "acct-old", &password)
        .await
        .expect("prior bind");

    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    wait_until(|| {
        gateway
            .sign_in_calls
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;
    // The owner succeeds at the LOGIN; only the final reconcile read fails.
    store.fail_next_reads(u32::MAX);
    gateway.release_sign_in();

    assert!(
        sign_in.await.expect("join sign-in").is_err(),
        "an un-reconciled commit is never returned as a successful session"
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let sessions = store.session_count().await.expect("session count");
            let enrolled = store.is_enrolled("alice").await.expect("enrollment");
            if sessions == 0 && !enrolled {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the uncommitted session and enrollment are compensated");
    let restored = store
        .legacy_config("alice")
        .await
        .expect("read config")
        .expect("the prior binding is restored");
    assert_eq!(restored.rtx_host, "old.example");
    assert_eq!(restored.rtx_port, 8001);
    assert!(
        state.legacy_binding_state("alice").await.is_err(),
        "the deferred reconciliation stays gated"
    );
}

/// Dropping the request after the session row is inserted (but before the
/// call returns) deletes that row and leaves no orphan enrollment once the
/// binding rolls back.
#[tokio::test]
async fn a_cancelled_sign_in_after_the_session_insert_compensates_it() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    gateway.release_sign_in();

    let (gate, mut reached, release) = CommitGate::new(CommitMethod::CreateSession, false);
    store.set_commit_gate(Some(gate));
    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    reached.changed().await.expect("session insert reached");
    sign_in.abort();
    let _ = sign_in.await;
    release.send_replace(true);

    wait_settled(&state, "alice").await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let sessions = store.session_count().await.expect("session count");
            let enrolled = store.is_enrolled("alice").await.expect("enrollment");
            if sessions == 0 && !enrolled {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the cancelled session row is deleted");
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none(),
        "the temporary binding rolled back"
    );
}

/// Dropping the request after enrollment has committed (the last session
/// write) still removes the token and restores the prior enrollment state.
#[tokio::test]
async fn a_cancelled_sign_in_after_enrollment_compensates_it() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    gateway.release_sign_in();

    let (gate, mut reached, release) = CommitGate::new(CommitMethod::SetEnrolled, false);
    store.set_commit_gate(Some(gate));
    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    reached.changed().await.expect("enrollment reached");
    sign_in.abort();
    let _ = sign_in.await;
    release.send_replace(true);

    wait_settled(&state, "alice").await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let sessions = store.session_count().await.expect("session count");
            let enrolled = store.is_enrolled("alice").await.expect("enrollment");
            if sessions == 0 && !enrolled {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the token and enrollment are compensated");
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none(),
        "the temporary binding rolled back"
    );
}

/// A deferred reconcile quiesces the gateway, then a bounded recovery owner
/// retries on its own (no unrelated mutation) and lifts the gate.
#[tokio::test]
async fn a_deferred_reconcile_is_quiesced_and_recovered_by_its_owner() {
    let gateway = Arc::new(RecordingGateway::default());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    // The write commits, then every read fails long enough to defer; the
    // recovery owner consumes the remaining failures and succeeds.
    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
    store.set_commit_gate(Some(gate));
    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                .await
        })
    };
    reached.changed().await.expect("bind commit reached");
    store.fail_next_reads(15);
    release.send_replace(true);
    assert!(
        bind.await.expect("join bind").is_err(),
        "an un-reconciled bind reports failure"
    );
    assert!(
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "the stale gateway is quiesced when the reconcile defers"
    );

    wait_settled(&state, "alice").await;
    let view = state
        .legacy_binding_state("alice")
        .await
        .expect("the recovery owner lifts the gate without another mutation")
        .expect("binding present");
    assert_eq!(
        view.server_host,
        runtime_endpoint().host(),
        "the view reports this process's runtime endpoint, not the stored row"
    );
    assert!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "the recovered reconcile applies the binding to the gateway"
    );
}

/// A later successful sign-in must keep its enrollment when an earlier,
/// delayed-visible issuance is compensated after the fact.
#[tokio::test]
async fn a_late_compensation_cannot_clear_a_newer_sign_in_enrollment() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    gateway.release_sign_in();

    let (gate, mut reached, release) = CommitGate::new(CommitMethod::CreateSession, false);
    store.set_commit_gate(Some(gate));
    let first = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    reached
        .changed()
        .await
        .expect("first session insert reached");
    store.set_commit_gate(None);
    first.abort();
    let _ = first.await;

    // The second sign-in runs while the first issuance is still parked.
    let second = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    let second = second
        .await
        .expect("join second sign-in")
        .expect("the second sign-in succeeds");

    // Let the first, delayed-visible commit complete and compensate.
    release.send_replace(true);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if store.session_count().await.expect("session count") == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the earlier session is deleted, leaving exactly the later one");
    assert!(
        store
            .session(&TokenDigest::of(&second.token))
            .await
            .expect("read session")
            .is_some(),
        "the later session survives the earlier compensation"
    );
    assert!(
        store.is_enrolled("alice").await.expect("enrollment"),
        "the later sign-in's enrollment is not cleared by the earlier compensation"
    );
}

/// A caller that withdraws after accepting the handoff still gets the prior
/// binding restored; the restore point is kept through the final reconcile.
#[tokio::test]
async fn a_caller_withdrawal_after_acceptance_rolls_the_binding_back() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, true, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .expect("upsert alice");
    // Seed the prior binding directly so the blocking retirement is only
    // consumed by the sign-in's final reconcile.
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    let digests = derive_password_digests(&password).expect("digests");
    store
        .bind_legacy(
            "alice",
            LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
            LegacyConfig {
                rtx_host: "old.example".to_string(),
                rtx_port: 8001,
                rtx_account: "acct-old".to_string(),
            },
            now,
        )
        .await
        .expect("seed prior binding");
    gateway.release_sign_in();

    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    wait_until(|| {
        gateway
            .retirement_starts
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;
    // The session exists and Accept was sent; withdraw during final reconcile.
    sign_in.abort();
    let _ = sign_in.await;
    gateway.release_retirement();

    wait_settled(&state, "alice").await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while store.session_count().await.expect("session count") != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the withdrawn session is compensated");
    let restored = store
        .legacy_config("alice")
        .await
        .expect("read config")
        .expect("prior binding restored");
    assert_eq!(restored.rtx_host, "old.example");
    assert_eq!(
        store.session_count().await.expect("session count"),
        0,
        "the withdrawn session is compensated"
    );
    assert!(
        !store.is_enrolled("alice").await.expect("enrollment"),
        "the withdrawn sign-in leaves no enrollment"
    );
}

/// A cancelled caller cannot cancel the gateway teardown: the retiring
/// generation finishes after the gate is released.
#[tokio::test]
async fn a_cancelled_quiesce_still_finishes_the_gateway_teardown() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, false, true));
    let state = Arc::new(AppState::with_components(runtime_config(), gateway.clone()));
    let caller = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let mut binding_state = BindingState::default();
            state.binding.quiesce("alice", &mut binding_state).await;
        })
    };
    wait_until(|| {
        gateway
            .disconnect_starts
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;
    caller.abort();
    let _ = caller.await;
    // The teardown task was detached, not cancelled with the caller.
    gateway.release_disconnect();
    wait_until(|| {
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;
}

/// Recovery over the *same* stored snapshot after quiescence must restart the
/// gateway before clearing the deferred gate.
#[tokio::test]
async fn recovery_of_the_same_snapshot_restarts_the_gateway() {
    let gateway = Arc::new(RecordingGateway::default());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "old.example", 8001, "acct-old", &password)
        .await
        .expect("bind");
    let retirements_before = gateway
        .retirements
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(retirements_before >= 1, "the bind applied the snapshot");

    let (_, mut guard) = state.binding.lock("alice").await.expect("lock");
    store.fail_next_reads(15);
    assert!(
        state
            .binding
            .reconcile_locked("alice", &mut guard)
            .await
            .is_err()
    );
    assert!(
        !guard.reconciled,
        "quiescence invalidates the applied snapshot"
    );
    drop(guard);

    wait_settled(&state, "alice").await;
    assert!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed)
            > retirements_before,
        "recovery restarts the receive path even for the same snapshot"
    );
    state
        .legacy_binding_state("alice")
        .await
        .expect("the gate is lifted")
        .expect("binding present");
}

/// A caller cancelled after the owner's commit, but before consuming the
/// session, never received the token. The owner compensates it under the
/// lifecycle lock: no orphan row survives to defeat a later logout.
#[tokio::test]
async fn a_cancelled_caller_after_the_commit_compensates_the_unconsumed_session() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    gateway.release_sign_in();

    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_commit_handoff_pause_for_test(Arc::clone(&pause));
    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    within("the commit pause", pause.reached.notified()).await;
    sign_in.abort();
    let _ = sign_in.await;
    pause.release.notify_one();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let sessions = store.session_count().await.expect("session count");
            let enrolled = store.is_enrolled("alice").await.expect("enrollment");
            if sessions == 0 && !enrolled {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the unconsumed session and its activation are compensated");
    assert!(
        !store
            .is_session_suppressed("alice")
            .await
            .expect("suppressed"),
        "an account that was not signed out stays reachable"
    );
}

/// While a detached teardown is still pending, recovery must not start a
/// replacement or clear the gate; once released, it may.
#[tokio::test]
async fn recovery_waits_for_the_pending_teardown_before_replacing_the_gateway() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, false, true));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
    store.set_commit_gate(Some(gate));
    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                .await
        })
    };
    reached.changed().await.expect("bind commit reached");
    store.fail_next_reads(15);
    release.send_replace(true);
    assert!(bind.await.expect("join bind").is_err());
    wait_until(|| {
        gateway
            .disconnect_starts
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;

    // The teardown is stalled: recovery is waiting on it, so no replacement
    // start (retirement) may happen and the gate stays deferred.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "recovery must not install a replacement before the teardown finishes"
    );
    assert!(state.legacy_binding_state("alice").await.is_err());

    gateway.release_disconnect();
    wait_settled(&state, "alice").await;
    assert!(
        gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "recovery applies the binding after the teardown barrier"
    );
    state
        .legacy_binding_state("alice")
        .await
        .expect("the gate is lifted after the teardown")
        .expect("binding present");
}

/// A burst that leaves no issuance slot is rejected explicitly before any
/// owner, issuer or compensation task is spawned or any write happens.
#[tokio::test]
async fn a_stalled_issuance_slot_shortage_is_an_explicit_overload() {
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        Arc::new(GateGateway::new(LoginOutcome::Connected, false, false)),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let mut held = Vec::new();
    for _ in 0..(MAX_INFLIGHT_MUTATIONS - 1) {
        held.push(state.binding.try_reserve().expect("reserve all but one"));
    }
    assert!(matches!(
        state.create_rtx_session("alice", "pw").await,
        Err(ApiError::CapacityExceeded(_))
    ));
    assert_eq!(
        store.session_count().await.expect("session count"),
        0,
        "no session write happens when the issuance slot is unavailable"
    );
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_none(),
        "no binding write happens when the issuance slot is unavailable"
    );
    drop(held);
}

/// A new sign-in must not establish its LOGIN while a detached teardown is
/// still pending; once the teardown finishes, it proceeds.
#[tokio::test]
async fn a_sign_in_waits_for_a_pending_teardown_before_the_login() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, true));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    gateway.release_sign_in();

    // Create a deferred bind whose teardown is held open.
    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
    store.set_commit_gate(Some(gate));
    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                .await
        })
    };
    reached.changed().await.expect("bind commit reached");
    store.fail_next_reads(15);
    release.send_replace(true);
    assert!(bind.await.expect("join bind").is_err());
    wait_until(|| {
        gateway
            .disconnect_starts
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    })
    .await;

    let sign_in = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        gateway
            .sign_in_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "no LOGIN may run while the teardown is pending"
    );

    gateway.release_disconnect();
    sign_in
        .await
        .expect("join sign-in")
        .expect("the sign-in proceeds after the teardown barrier");
    wait_settled(&state, "alice").await;
}

/// An earlier attempt whose caller never consumed its session is
/// compensated before a newer sign-in starts, so the compensation cannot
/// delete the newer session or clear its activation afterwards.
#[tokio::test]
async fn an_earlier_unconsumed_commit_does_not_delete_a_newer_sign_in() {
    let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");
    gateway.release_sign_in();

    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_commit_handoff_pause_for_test(Arc::clone(&pause));

    // A commits, then its caller is cancelled before consuming the result.
    let first = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    within("the commit pause", pause.reached.notified()).await;
    first.abort();
    let _ = first.await;

    // B queues behind A's lifecycle: it cannot issue while A is deciding.
    let second = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.create_rtx_session("alice", "pw").await })
    };
    pause.release.notify_one();
    within("the second sign-in", second)
        .await
        .expect("join second sign-in")
        .expect("the second sign-in succeeds");
    assert_eq!(
        store.session_count().await.expect("session count"),
        1,
        "the unconsumed session is compensated and the delivered one remains"
    );
    assert!(
        store.is_enrolled("alice").await.expect("enrollment"),
        "the later sign-in's enrollment survives the earlier compensation"
    );
}

/// A receive-start spawned before a quiesce must not install a session when
/// it only runs after the quiesce; recovery's later start does.
#[tokio::test]
async fn a_delayed_receive_start_is_invalidated_by_quiescence() {
    let gateway = Arc::new(ReceiveGateway::new());
    gateway.pause_receive_at(0);
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    // The first bind applies a snapshot and spawns a receive-start, which is
    // held before it could install a session.
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("the first bind applies");
    tokio::time::timeout(Duration::from_secs(5), gateway.paused_receive.notified())
        .await
        .expect("the first receive-start reached its pause");
    assert_eq!(
        gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    // A second bind writes, but its reconcile cannot read the binding back:
    // the account is quiesced (epoch bumped, disconnect) and recovery is
    // scheduled.
    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
    store.set_commit_gate(Some(gate));
    let bind = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "y.example", 8001, "acct-y", &password)
                .await
        })
    };
    reached.changed().await.expect("second bind commit reached");
    store.fail_next_reads(15);
    release.send_replace(true);
    assert!(bind.await.expect("join bind").is_err());
    wait_until(|| {
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 1
    })
    .await;

    // Release the stale start: it must decline to install a session.
    gateway.release_receive();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a receive-start spawned before quiescence must not install"
    );

    // Recovery reconciles the stored binding and starts receiving again;
    // that start observes the current epoch and installs.
    wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
    assert!(
        gateway
            .receive_starts
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 2,
        "recovery issues a fresh receive-start"
    );
}

/// An identical bind's receive-start uses the epoch gate: a quiesce that
/// runs while it is paused supersedes it, so it never installs.
#[tokio::test]
async fn an_identical_bind_receive_start_is_invalidated_by_quiescence() {
    let gateway = Arc::new(ReceiveGateway::new());
    // The first (applying) bind's start runs; the identical bind's does not.
    gateway.pause_receive_at(1);
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("the first bind applies");
    wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
    let installs_before = gateway.installs.load(std::sync::atomic::Ordering::SeqCst);

    // The identical bind takes the fast path, which must still use the
    // gated receive-start.
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("the identical bind is a no-op");
    tokio::time::timeout(Duration::from_secs(5), gateway.paused_receive.notified())
        .await
        .expect("the identical bind's receive-start is paused");

    // Quiesce via an unbind whose reconcile cannot read the binding back.
    store.fail_next_reads(15);
    let _ = state.unbind_legacy("alice").await;
    wait_until(|| {
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 1
    })
    .await;

    // Release the superseded identical-bind start: it must not install.
    gateway.release_receive();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
        installs_before,
        "a receive-start superseded by quiescence must not install"
    );
    wait_settled(&state, "alice").await;
    assert_eq!(
        gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
        installs_before,
        "no post-quiescence session is installed"
    );
}

/// A send authorized before a quiesce but paused before the gateway uses a
/// session must fail closed and never touch a stale post-quiescence session.
#[tokio::test]
async fn a_send_authorized_before_quiescence_is_not_used_after_it() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("the bind applies");

    let send = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            state
                .accept_message_for_account(
                    "alice",
                    SendMessageRequest {
                        client_message_id: UUID_A.to_string(),
                        recipient_id: "peer".to_string(),
                        body: "hello".to_string(),
                        image: None,
                        file: None,
                    },
                )
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
        .await
        .expect("the send pauses after the deferred check");

    // Quiesce while the send is paused, before it uses a session.
    store.fail_next_reads(15);
    let _ = state.unbind_legacy("alice").await;
    wait_until(|| {
        gateway
            .disconnects
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 1
    })
    .await;

    gateway.release_send();
    let message = send
        .await
        .expect("join send")
        .expect("the send is recorded with a failed outcome");
    assert_eq!(
        gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a send authorized before quiescence must not use a session after it"
    );
    assert_eq!(message.gateway_outcome, GatewayOutcome::Unavailable);
    wait_settled(&state, "alice").await;
}

/// A send authorized under binding A must not transmit on the session a
/// successful replacement to binding B installs.
#[tokio::test]
async fn a_send_authorized_under_one_binding_does_not_transmit_on_a_replacement() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("binding A applies");

    let send = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            state
                .accept_message_for_account(
                    "alice",
                    SendMessageRequest {
                        client_message_id: UUID_A.to_string(),
                        recipient_id: "peer".to_string(),
                        body: "hello".to_string(),
                        image: None,
                        file: None,
                    },
                )
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
        .await
        .expect("the send pauses after the deferred check");

    // A different, effective binding replacement installs a new session.
    state
        .bind_legacy("alice", "y.example", 8001, "acct-y", &password)
        .await
        .expect("binding B replaces A");

    gateway.release_send();
    let message = send
        .await
        .expect("join send")
        .expect("the send is recorded with a failed outcome");
    assert_eq!(
        gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a send authorized under A must not transmit on B's session"
    );
    assert_eq!(message.gateway_outcome, GatewayOutcome::Unavailable);
    wait_settled(&state, "alice").await;
}

/// A replacement must invalidate the send epoch *before* `disconnect_stale`
/// can adopt or install the new session. The send is paused and the
/// replacement is parked inside `disconnect_stale`; releasing the send then
/// must already find its authorization withdrawn.
#[tokio::test]
async fn a_replacement_invalidates_sends_before_disconnect_stale_can_adopt() {
    let gateway = Arc::new(ReceiveGateway::new());
    // Index 0 is the first bind's replacement; park the next one.
    gateway.pause_stale_at(1);
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("binding A applies");

    let send = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            state
                .accept_message_for_account(
                    "alice",
                    SendMessageRequest {
                        client_message_id: UUID_A.to_string(),
                        recipient_id: "peer".to_string(),
                        body: "hello".to_string(),
                        image: None,
                        file: None,
                    },
                )
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
        .await
        .expect("the send pauses after the deferred check");

    let replace = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "y.example", 8001, "acct-y", &password)
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), gateway.paused_stale.notified())
        .await
        .expect("the replacement is parked inside disconnect_stale");

    // Release the send while the replacement is still parked. The epoch
    // must already be advanced, so the send must not transmit.
    gateway.release_send();
    let message = send
        .await
        .expect("join send")
        .expect("the send is recorded with a failed outcome");
    assert_eq!(
        gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the send epoch is advanced before disconnect_stale can adopt a session"
    );
    assert_eq!(message.gateway_outcome, GatewayOutcome::Unavailable);

    gateway.release_stale();
    replace
        .await
        .expect("join replacement")
        .expect("binding B applies");
    wait_settled(&state, "alice").await;
}

/// The send epoch must advance *before* the changed binding becomes visible
/// in the store. The store commits B and pauses before returning; a send
/// authorized under A, released in that window, must not use B.
#[tokio::test]
async fn a_send_authorized_under_a_cannot_use_b_once_b_is_visible_in_the_store() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("binding A applies");

    let send = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            state
                .accept_message_for_account(
                    "alice",
                    SendMessageRequest {
                        client_message_id: UUID_A.to_string(),
                        recipient_id: "peer".to_string(),
                        body: "hello".to_string(),
                        image: None,
                        file: None,
                    },
                )
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
        .await
        .expect("the send pauses after the deferred check");

    // The store commits B, then pauses before `bind_legacy` returns, so B is
    // visible while the old send is still parked.
    let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
    store.set_commit_gate(Some(gate));
    let replace = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let password = NarrowedPassword {
                bytes: b"pw",
                wide_count: 2,
            };
            state
                .bind_legacy("alice", "y.example", 8001, "acct-y", &password)
                .await
        })
    };
    reached.changed().await.expect("B is committed and visible");
    assert!(
        store
            .legacy_config("alice")
            .await
            .expect("read config")
            .is_some_and(|config| config.rtx_account == "acct-y"),
        "the store already shows binding B while the write has not returned"
    );

    // Release the send in this window: it must already be invalidated.
    gateway.release_send();
    let message = send
        .await
        .expect("join send")
        .expect("the send is recorded with a failed outcome");
    assert_eq!(
        gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "an A send must not use B even before bind_legacy returns"
    );
    assert_eq!(message.gateway_outcome, GatewayOutcome::Unavailable);

    release.send_replace(true);
    replace
        .await
        .expect("join replacement")
        .expect("binding B applies");
    wait_settled(&state, "alice").await;
}

/// An unchanged (identical) bind must not invalidate a live authorization.
#[tokio::test]
async fn an_identical_bind_does_not_invalidate_a_send() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("binding A applies");

    let send = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            state
                .accept_message_for_account(
                    "alice",
                    SendMessageRequest {
                        client_message_id: UUID_A.to_string(),
                        recipient_id: "peer".to_string(),
                        body: "hello".to_string(),
                        image: None,
                        file: None,
                    },
                )
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
        .await
        .expect("the send pauses after the deferred check");

    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("the identical bind is a no-op");

    gateway.release_send();
    let message = send
        .await
        .expect("join send")
        .expect("the send is recorded");
    assert_eq!(
        gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "an identical bind must not invalidate a current authorization"
    );
    assert_eq!(message.gateway_outcome, GatewayOutcome::Accepted);
    wait_settled(&state, "alice").await;
}

/// A clean unbind advances the send epoch before the binding is removed, so
/// a send authorized under it cannot transmit.
#[tokio::test]
async fn a_send_authorized_before_an_unbind_is_not_used() {
    let gateway = Arc::new(ReceiveGateway::new());
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    store
        .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
        .await
        .expect("upsert alice");

    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    state
        .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
        .await
        .expect("binding A applies");

    let send = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            state
                .accept_message_for_account(
                    "alice",
                    SendMessageRequest {
                        client_message_id: UUID_A.to_string(),
                        recipient_id: "peer".to_string(),
                        body: "hello".to_string(),
                        image: None,
                        file: None,
                    },
                )
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
        .await
        .expect("the send pauses after the deferred check");

    state.unbind_legacy("alice").await.expect("unbind applies");

    gateway.release_send();
    let message = send
        .await
        .expect("join send")
        .expect("the send is recorded with a failed outcome");
    assert_eq!(
        gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a send authorized before an unbind must not transmit"
    );
    assert_eq!(message.gateway_outcome, GatewayOutcome::Unavailable);
    wait_settled(&state, "alice").await;
}

/// A gateway whose directory download can be held open and made to fail.
struct DirectoryGateway {
    downloads: std::sync::atomic::AtomicUsize,
    connected: std::sync::atomic::AtomicBool,
    entered: tokio::sync::watch::Sender<bool>,
    release: tokio::sync::watch::Sender<bool>,
    fail: bool,
}

impl DirectoryGateway {
    fn new(fail: bool) -> Self {
        Self {
            downloads: std::sync::atomic::AtomicUsize::new(0),
            connected: std::sync::atomic::AtomicBool::new(true),
            entered: tokio::sync::watch::channel(false).0,
            release: tokio::sync::watch::channel(false).0,
            fail,
        }
    }

    /// Simulates a session whose receive path has not connected yet.
    fn disconnect(&self) {
        self.connected
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    fn connect(&self) {
        self.connected
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    async fn wait_entered(&self) {
        wait_gate(&self.entered).await;
    }

    fn release(&self) {
        self.release.send_replace(true);
    }

    fn snapshot() -> modern_rtx_legacy_protocol::DirectorySnapshot {
        use modern_rtx_legacy_protocol::{DirectoryDepartment, DirectoryMember, DirectorySnapshot};
        DirectorySnapshot {
            pro_version: "1".to_string(),
            dept_version: "1".to_string(),
            departments: vec![DirectoryDepartment {
                id: "1".to_string(),
                version: "1".to_string(),
            }],
            members: vec![
                DirectoryMember {
                    uin: 1,
                    nick: "nick-a".to_string(),
                    name: "Alice".to_string(),
                    gender: "0".to_string(),
                    departments: vec!["1".to_string()],
                },
                DirectoryMember {
                    uin: 2,
                    nick: "nick-b".to_string(),
                    name: "Bob".to_string(),
                    gender: "0".to_string(),
                    departments: vec!["1".to_string()],
                },
            ],
        }
    }

    fn metadata() -> modern_rtx_legacy_protocol::VisitInfo {
        use modern_rtx_legacy_protocol::visit_info::VisitInfo;
        VisitInfo {
            proto_version: String::new(),
            org_version: "0000000000000001".to_string(),
            info_svr_ip: std::net::Ipv4Addr::new(192, 0, 2, 10),
            info_svr_port: 8010,
            org_file_dir: "OrgFiles".to_string(),
            org_file_name: "Orgstruct_1.zip".to_string(),
            user_list_file_dir: "OrgFiles".to_string(),
            user_list_file_name: "UserList_1.zip".to_string(),
            user_list_version: "1".to_string(),
            root_user_version: "1".to_string(),
        }
    }
}

#[async_trait::async_trait]
impl LegacyGateway for DirectoryGateway {
    async fn deliver(&self, _sender_id: &str, _delivery: &LegacyDelivery<'_>) -> GatewayOutcome {
        GatewayOutcome::Simulated
    }

    async fn sign_in(&self, _user_id: &str) -> LoginOutcome {
        LoginOutcome::Connected
    }

    async fn is_connected(&self, _user_id: &str) -> bool {
        self.connected.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn directory_download(
        &self,
        _user_id: &str,
    ) -> Result<DirectoryDownload, DirectorySyncError> {
        self.downloads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.entered.send_replace(true);
        wait_gate(&self.release).await;
        if self.fail {
            return Err(DirectorySyncError::Transport);
        }
        Ok(DirectoryDownload {
            metadata: Self::metadata(),
            snapshot: Self::snapshot(),
        })
    }
}

async fn directory_state(gateway: Arc<DirectoryGateway>) -> Arc<AppState> {
    let store = Arc::new(MemoryStore::new());
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway,
    ));
    let now = OffsetDateTime::now_utc();
    store
        .upsert_account("alice", "alice", Realm::Rtx, now)
        .await
        .unwrap();
    let password = NarrowedPassword {
        bytes: b"pw",
        wide_count: 2,
    };
    let digests = derive_password_digests(&password).expect("digests");
    store
        .bind_legacy(
            "alice",
            LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
            LegacyConfig {
                rtx_host: "rtx.example".to_string(),
                rtx_port: 8000,
                rtx_account: "alice".to_string(),
            },
            now,
        )
        .await
        .expect("seed binding");
    state
}

/// Waits (bounded) until the account is no longer marked syncing.
async fn wait_directory_settled(state: &AppState, account: &str) {
    for _ in 0..200 {
        if !state.binding.directory.is_syncing(account) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the directory sync did not finish");
}

/// Waits (bounded) until the gateway has started the given number of
/// directory downloads.
async fn wait_directory_downloads(gateway: &DirectoryGateway, expected: usize) {
    for _ in 0..400 {
        if gateway.downloads.load(std::sync::atomic::Ordering::SeqCst) >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the directory download did not start");
}

/// Counts the `DirectoryChanged` events that arrive in a short window.
async fn count_directory_changes(
    events: &mut tokio::sync::broadcast::Receiver<ServerEvent>,
) -> usize {
    let mut announced = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(20), events.recv()).await {
            Ok(Ok(ServerEvent::DirectoryChanged(_))) => announced += 1,
            Ok(Ok(_)) => {}
            Ok(Err(_)) => break,
            Err(_) => {}
        }
    }
    announced
}

#[test]
fn the_directory_coordinator_runs_one_wire_per_lifecycle() {
    let coordinator = DirectorySyncCoordinator::default();
    let binding = Arc::new(AccountBinding::default());
    let lifecycle = |epoch: u64| DirectoryLifecycle {
        binding: binding.lifecycle.expect("binding identity"),
        epoch,
    };
    let start = |epoch: u64| coordinator.begin("alice", lifecycle(epoch), Arc::clone(&binding));

    assert_eq!(start(1), DirectoryBegin::Claimed);
    assert_eq!(
        start(1),
        DirectoryBegin::Coalesced,
        "one attempt runs per lifecycle"
    );
    assert_eq!(
        start(2),
        DirectoryBegin::Queued,
        "a newer lifecycle waits behind the active wire"
    );
    assert!(coordinator.is_syncing("alice"));

    let DirectoryRelease::Released(Some(queued)) = coordinator.finish("alice", lifecycle(1)) else {
        panic!("the release hands the wire over");
    };
    assert_eq!(queued.lifecycle, lifecycle(2));
    assert_eq!(start(2), DirectoryBegin::Claimed);

    assert!(
        matches!(
            coordinator.finish("alice", lifecycle(1)),
            DirectoryRelease::Stale
        ),
        "a stale attempt releases nothing"
    );
    assert!(
        coordinator.is_syncing("alice"),
        "the new lifecycle keeps its claim after a stale finish"
    );

    assert!(
        matches!(
            coordinator.finish("alice", lifecycle(2)),
            DirectoryRelease::Released(None)
        ),
        "the second attempt owned the wire and nothing was waiting"
    );
    assert_eq!(
        start(2),
        DirectoryBegin::Coalesced,
        "the cooldown belongs to the lifecycle that started"
    );
    assert_eq!(
        start(3),
        DirectoryBegin::Claimed,
        "a newer lifecycle is not blocked by the old cooldown"
    );
}

#[test]
fn an_older_attempt_after_an_idle_finish_cannot_rewind_the_watermark() {
    let coordinator = DirectorySyncCoordinator::default();
    let binding = Arc::new(AccountBinding::default());
    let lifecycle = |epoch: u64| DirectoryLifecycle {
        binding: binding.lifecycle.expect("binding identity"),
        epoch,
    };

    assert_eq!(
        coordinator.begin("alice", lifecycle(5), Arc::clone(&binding)),
        DirectoryBegin::Claimed
    );
    assert!(matches!(
        coordinator.finish("alice", lifecycle(5)),
        DirectoryRelease::Released(None)
    ));

    // Delayed old request while the wire is idle and its own cooldown is long
    // gone: it must not be accepted, because accepting it would put the
    // overlay on, publish nothing, and move the watermark back.
    assert_eq!(
        coordinator.begin("alice", lifecycle(4), Arc::clone(&binding)),
        DirectoryBegin::Coalesced,
        "a lifecycle older than the newest start is refused even when idle"
    );
    assert!(
        !coordinator.is_syncing("alice"),
        "the refused candidate never took the overlay"
    );
    assert_eq!(
        coordinator.begin("alice", lifecycle(5), Arc::clone(&binding)),
        DirectoryBegin::Coalesced,
        "the current lifecycle still owns the cooldown; its watermark was not rewound"
    );
    assert_eq!(
        coordinator.begin("alice", lifecycle(6), Arc::clone(&binding)),
        DirectoryBegin::Claimed,
        "a genuinely newer lifecycle still starts"
    );
}

#[test]
fn an_attempt_older_than_the_active_one_is_refused_not_queued() {
    let coordinator = DirectorySyncCoordinator::default();
    let binding = Arc::new(AccountBinding::default());
    let lifecycle = |epoch: u64| DirectoryLifecycle {
        binding: binding.lifecycle.expect("binding identity"),
        epoch,
    };

    assert_eq!(
        coordinator.begin("alice", lifecycle(5), Arc::clone(&binding)),
        DirectoryBegin::Claimed
    );
    // A delayed request of an older epoch must not wait behind the wire: the
    // handoff would start a task that exits at once and blinks the overlay.
    assert_eq!(
        coordinator.begin("alice", lifecycle(4), Arc::clone(&binding)),
        DirectoryBegin::Coalesced
    );
    assert!(
        matches!(
            coordinator.finish("alice", lifecycle(5)),
            DirectoryRelease::Released(None)
        ),
        "no stale attempt was queued behind the new one"
    );
    assert!(
        !coordinator.is_syncing("alice"),
        "the overlay is released with the only attempt"
    );
}

#[tokio::test]
async fn a_recreated_binding_with_the_same_epoch_is_a_new_lifecycle() {
    let coordinator = DirectorySyncCoordinator::default();
    let first = Arc::new(AccountBinding::default());
    let second = Arc::new(AccountBinding::default());
    let first_id = first.lifecycle.expect("first binding identity");
    let second_id = second.lifecycle.expect("second binding identity");
    assert_ne!(
        first_id, second_id,
        "a recreated binding never reuses an identity"
    );
    {
        let first_state = first.state.lock().await;
        let second_state = second.state.lock().await;
        assert_eq!(
            first_state
                .receive_epoch
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
        assert_eq!(
            second_state
                .receive_epoch
                .load(std::sync::atomic::Ordering::Acquire),
            0,
            "a recreated binding restarts its numeric epoch"
        );
    }

    let first_lifecycle = DirectoryLifecycle {
        binding: first_id,
        epoch: 0,
    };
    let second_lifecycle = DirectoryLifecycle {
        binding: second_id,
        epoch: 0,
    };
    assert_eq!(
        coordinator.begin("alice", first_lifecycle, Arc::clone(&first)),
        DirectoryBegin::Claimed
    );
    assert!(
        matches!(
            coordinator.finish("alice", first_lifecycle),
            DirectoryRelease::Released(None)
        ),
        "the first lifecycle owned the wire and had nothing waiting"
    );
    // The same numeric epoch on the recreated binding is inside the first
    // lifecycle's cooldown but is not that lifecycle, so it must not coalesce.
    assert_eq!(
        coordinator.begin("alice", second_lifecycle, Arc::clone(&second)),
        DirectoryBegin::Claimed
    );
}

#[tokio::test]
async fn a_new_sign_in_syncs_once_after_a_paused_transfer_of_the_old_session() {
    let gateway = Arc::new(DirectoryGateway::new(false));
    let state = directory_state(gateway.clone()).await;
    let mut events = state.events.subscribe();

    // The old session holds the wire in an unfinished download.
    state.refresh_directory("alice").await.expect("accepted");
    gateway.wait_entered().await;

    // It signs out and back in while that transfer is still open.
    state
        .logout_account("alice", OffsetDateTime::now_utc())
        .await
        .expect("the logout applies");
    let response = state
        .create_rtx_session("alice", "pw")
        .await
        .expect("the sign-in succeeds");
    state
        .authenticate(&response.token)
        .await
        .expect("the first use activates the session");
    assert_eq!(
        state.directory_status("alice").await.expect("status").state,
        "syncing",
        "the new first use waits for the wire instead of being dropped"
    );

    // The stale transfer ends; it must write nothing and hand the wire over.
    gateway.release();
    wait_directory_downloads(&gateway, 2).await;
    wait_directory_settled(&state, "alice").await;

    let status = state.directory_status("alice").await.expect("status");
    assert_eq!(status.state, "synced");
    assert_eq!(status.member_count, 2);
    assert_eq!(
        gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the old transfer plus exactly one for the new session"
    );
    assert_eq!(
        count_directory_changes(&mut events).await,
        1,
        "only the new attempt committed, so exactly one change is announced"
    );
}

#[tokio::test]
async fn a_delayed_start_of_an_older_lifecycle_is_refused_and_holds_no_overlay() {
    // Allocate an identity before the state's binding so it sorts older.
    let older = Arc::new(AccountBinding::default());
    let gateway = Arc::new(DirectoryGateway::new(false));
    let state = directory_state(gateway.clone()).await;
    let mut events = state.events.subscribe();

    // The current lifecycle holds the wire in an unfinished download.
    state.refresh_directory("alice").await.expect("accepted");
    gateway.wait_entered().await;

    // A delayed start of the older lifecycle arrives. Queueing it would hand
    // the wire to a task that exits at once, so it must be refused outright.
    state
        .binding
        .spawn_directory_sync("alice", Arc::clone(&older), 0);

    gateway.release();
    wait_directory_settled(&state, "alice").await;

    assert_eq!(
        gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the older candidate never ran a wire transfer"
    );
    let status = state.directory_status("alice").await.expect("status");
    assert_eq!(
        status.state, "synced",
        "the delayed older start did not leave the overlay on"
    );
    assert_eq!(status.member_count, 2);
    assert_eq!(
        count_directory_changes(&mut events).await,
        1,
        "only the current attempt committed, so exactly one change is announced"
    );
}

#[tokio::test]
async fn a_delayed_older_start_after_the_wire_is_idle_is_refused() {
    // Allocate an identity before the state's binding so it sorts older.
    let older = Arc::new(AccountBinding::default());
    let gateway = Arc::new(DirectoryGateway::new(false));
    let state = directory_state(gateway.clone()).await;
    let mut events = state.events.subscribe();

    // The current lifecycle finishes a sync, so the wire is idle.
    state.refresh_directory("alice").await.expect("accepted");
    gateway.wait_entered().await;
    gateway.release();
    wait_directory_settled(&state, "alice").await;
    assert_eq!(
        state.directory_status("alice").await.expect("status").state,
        "synced"
    );

    // A delayed start of the older lifecycle arrives now. Accepting it would
    // blink `syncing`, commit nothing, announce nothing, and move the
    // watermark back so the current refresh bypasses its cooldown.
    state
        .binding
        .spawn_directory_sync("alice", Arc::clone(&older), 0);
    assert!(
        !state.binding.directory.is_syncing("alice"),
        "the older candidate never took the wire"
    );
    assert_eq!(
        state.directory_status("alice").await.expect("status").state,
        "synced",
        "the refused candidate left no `syncing` overlay"
    );
    assert_eq!(
        gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the older candidate never ran a wire transfer"
    );
    assert_eq!(
        count_directory_changes(&mut events).await,
        1,
        "the refused candidate announces nothing"
    );
    // The current lifecycle still owns its cooldown, so an immediate repeat
    // refresh joins it instead of bypassing it.
    assert_eq!(
        state
            .refresh_directory("alice")
            .await
            .expect("coalesced")
            .state,
        "synced",
        "the current refresh was not unblocked by the refused candidate"
    );
    assert_eq!(
        gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the cooldown still holds"
    );
}

#[tokio::test]
async fn a_second_refresh_joins_the_running_sync() {
    let gateway = Arc::new(DirectoryGateway::new(false));
    let state = directory_state(gateway.clone()).await;
    let first = state.refresh_directory("alice").await.expect("accepted");
    assert_eq!(first.state, "syncing");
    gateway.wait_entered().await;

    let second = state.refresh_directory("alice").await.expect("coalesced");
    assert_eq!(second.state, "syncing");
    assert_eq!(
        gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one active sync per account"
    );

    gateway.release();
    wait_directory_settled(&state, "alice").await;
    let status = state.directory_status("alice").await.expect("status");
    assert_eq!(status.state, "synced");
    assert_eq!(status.member_count, 2);
}

#[tokio::test]
async fn a_late_sync_does_not_write_after_a_logout() {
    let gateway = Arc::new(DirectoryGateway::new(false));
    let state = directory_state(gateway.clone()).await;
    state.refresh_directory("alice").await.expect("accepted");
    gateway.wait_entered().await;

    let mut events = state.events.subscribe();
    state
        .logout_account("alice", OffsetDateTime::now_utc())
        .await
        .expect("the logout applies");
    gateway.release();
    wait_directory_settled(&state, "alice").await;

    assert!(
        state
            .store
            .directory_status("alice")
            .await
            .unwrap()
            .is_none(),
        "a sync that finishes after a logout must not commit"
    );
    assert!(
        state
            .store
            .directory_entries("alice", 0, 10)
            .await
            .unwrap()
            .is_empty()
    );
    let announced = tokio::time::timeout(Duration::from_millis(300), async {
        loop {
            match events.recv().await {
                Ok(ServerEvent::DirectoryChanged(_)) => return true,
                Ok(_) => continue,
                Err(error) => panic!("the event channel closed: {error}"),
            }
        }
    })
    .await;
    assert!(
        announced.is_err(),
        "a stale sync must not announce a directory it refused to write"
    );
}

#[tokio::test]
async fn a_failed_sync_records_only_a_bounded_code() {
    let gateway = Arc::new(DirectoryGateway::new(true));
    let state = directory_state(gateway.clone()).await;
    state.refresh_directory("alice").await.expect("accepted");
    gateway.wait_entered().await;
    gateway.release();
    wait_directory_settled(&state, "alice").await;

    let status = state.directory_status("alice").await.expect("status");
    assert_eq!(status.state, "failed");
    assert_eq!(status.failure_code.as_deref(), Some("transport"));
    assert_eq!(status.member_count, 0);
}

#[tokio::test]
async fn the_first_use_after_a_sign_in_starts_the_directory_sync() {
    let gateway = Arc::new(DirectoryGateway::new(false));
    let state = directory_state(gateway.clone()).await;
    let response = state
        .create_rtx_session("alice", "pw")
        .await
        .expect("the sign-in succeeds");
    assert_eq!(
        gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "an unconsumed sign-in token starts nothing"
    );

    state
        .authenticate(&response.token)
        .await
        .expect("the first use activates the session");
    gateway.wait_entered().await;

    gateway.release();
    wait_directory_settled(&state, "alice").await;
    let status = state.directory_status("alice").await.expect("status");
    assert_eq!(status.state, "synced");
    assert_eq!(status.member_count, 2);
}

#[tokio::test]
async fn the_first_use_waits_for_the_connection_before_downloading() {
    let gateway = Arc::new(DirectoryGateway::new(false));
    gateway.disconnect();
    let state = directory_state(gateway.clone()).await;
    let response = state
        .create_rtx_session("alice", "pw")
        .await
        .expect("the sign-in succeeds");
    state
        .authenticate(&response.token)
        .await
        .expect("the first use activates the session");

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing is downloaded while the session has no live connection"
    );
    assert_eq!(
        state.directory_status("alice").await.expect("status").state,
        "syncing",
        "the waiting sync is reported as running rather than silently skipped"
    );

    // A second trigger coalesces with the wait instead of queueing a download.
    state.refresh_directory("alice").await.expect("coalesced");
    assert_eq!(
        gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    gateway.connect();
    gateway.wait_entered().await;
    gateway.release();
    wait_directory_settled(&state, "alice").await;

    assert_eq!(
        gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the delayed connection still produces exactly one download"
    );
    let status = state.directory_status("alice").await.expect("status");
    assert_eq!(status.state, "synced");
    assert_eq!(status.member_count, 2);
}

#[tokio::test]
async fn a_failed_sync_announces_only_after_it_stops_syncing() {
    let gateway = Arc::new(DirectoryGateway::new(true));
    let state = directory_state(gateway.clone()).await;
    let mut events = state.events.subscribe();
    state.refresh_directory("alice").await.expect("accepted");
    gateway.wait_entered().await;
    gateway.release();

    let account = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match events.recv().await {
                Ok(ServerEvent::DirectoryChanged(account)) => return account,
                Ok(_) => continue,
                Err(_) => panic!("the directory event channel closed"),
            }
        }
    })
    .await
    .expect("a failed attempt still announces the change");
    assert_eq!(account, "alice");
    assert!(
        !state.binding.directory.is_syncing("alice"),
        "the overlay is cleared before the announcement"
    );
    let status = state.directory_status("alice").await.expect("status");
    assert_eq!(status.state, "failed");
    assert_eq!(status.failure_code.as_deref(), Some("transport"));
}

#[tokio::test]
async fn a_logout_cannot_interleave_a_directory_commit() {
    let gateway = Arc::new(DirectoryGateway::new(false));
    let state = directory_state(gateway.clone()).await;
    let pause = Arc::new(HandoffPause {
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    state
        .binding
        .set_directory_commit_pause_for_test(Arc::clone(&pause));
    state.refresh_directory("alice").await.expect("accepted");
    gateway.wait_entered().await;
    gateway.release();
    tokio::time::timeout(Duration::from_secs(5), pause.reached.notified())
        .await
        .expect("the commit pauses between revalidation and the write");

    let mut logout = Box::pin({
        let state = Arc::clone(&state);
        async move {
            state
                .logout_account("alice", OffsetDateTime::now_utc())
                .await
        }
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut logout)
            .await
            .is_err(),
        "the logout waits for the commit it would otherwise race"
    );

    pause.release.notify_one();
    logout.await.expect("the logout applies after the commit");
    wait_directory_settled(&state, "alice").await;

    let status = state.directory_status("alice").await.expect("status");
    assert_eq!(
        status.state, "synced",
        "the commit validated before the logout and wrote before it, \
         so the logout never made it refuse the write"
    );
    assert_eq!(status.member_count, 2);
}

#[tokio::test]
async fn an_accepted_sync_publishes_the_directory_invalidation() {
    let gateway = Arc::new(DirectoryGateway::new(false));
    let state = directory_state(gateway.clone()).await;
    let mut events = state.events.subscribe();
    state.refresh_directory("alice").await.expect("accepted");
    gateway.wait_entered().await;
    gateway.release();
    wait_directory_settled(&state, "alice").await;

    let account = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match events.recv().await {
                Ok(ServerEvent::DirectoryChanged(account)) => return account,
                Ok(_) => continue,
                Err(_) => panic!("the directory event channel closed"),
            }
        }
    })
    .await
    .expect("the commit did not announce the new directory");
    assert_eq!(account, "alice");
}
