use super::*;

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
