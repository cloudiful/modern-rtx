use super::*;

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
