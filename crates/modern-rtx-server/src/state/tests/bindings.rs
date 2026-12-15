use super::*;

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
