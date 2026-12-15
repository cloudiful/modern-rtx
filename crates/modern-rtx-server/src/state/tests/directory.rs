use super::*;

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
