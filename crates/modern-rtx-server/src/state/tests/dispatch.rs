use super::*;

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
