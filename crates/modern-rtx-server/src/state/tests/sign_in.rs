use super::*;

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
