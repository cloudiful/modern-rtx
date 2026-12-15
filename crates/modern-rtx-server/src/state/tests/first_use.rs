use super::*;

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
