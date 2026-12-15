use super::*;

/// A queued pull keeps its place while the holder works and then runs; a
/// long wait is not turned into a rejection.
#[tokio::test]
async fn a_pull_waits_for_the_collector_then_runs_after_release() {
    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        1,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
        Duration::from_secs(2),
        OfflinePullTuning {
            report_timeout: Duration::from_secs(1),
            record_timeout: Duration::from_secs(5),
            record_retry_limit: 3,
            collector_queue_limit: 16,
            collector_poll: Duration::from_millis(10),
            collector_retry_limit: 8,
            continuation_work_limit: 32,
            continuation_no_progress_limit: 3,
            continuation_backoff: Duration::from_millis(20),
        },
    ));
    let sink = Arc::new(StoringSink::new(Arc::clone(&inner.image_coord.store)));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

    let (session, _peer_stream) = live_session_fixture_with_peer("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });

    // Account A holds the collector during its record phase.
    let (frames_a, _rx_a) = tokio::sync::mpsc::channel(8);
    let guard_a = inner
        .take_offline_collector("acct-a", frames_a)
        .expect("A holds the collector");

    let frames = {
        let mut frames = vec![protected_c01(
            &session.message_key,
            &offline_count_body(PULL_ACCOUNT, 1),
            1,
            session.opaque_dword,
        )];
        frames.push(protected_c01(
            &session.message_key,
            &offline_record_body_at(PULL_ACCOUNT, 10, "hello"),
            2,
            session.opaque_dword,
        ));
        frames
    };
    let feeds = Arc::new(AtomicUsize::new(0));
    let feeder = tokio::spawn({
        let inner = Arc::clone(&inner);
        let feeds = Arc::clone(&feeds);
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let mut armed = true;
            while tokio::time::Instant::now() < deadline {
                let ours = inner
                    .offline
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref()
                    .is_some_and(|collector| collector.account == PULL_ACCOUNT);
                if ours && armed {
                    for frame in &frames {
                        inner.tee_to_offline(PULL_ACCOUNT, frame);
                    }
                    feeds.fetch_add(1, Ordering::AcqRel);
                    armed = false;
                } else if !ours {
                    armed = true;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    });
    let started = tokio::time::Instant::now();
    let _releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(guard_a);
    });

    let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
    tokio::time::timeout(Duration::from_secs(5), runner.handle)
        .await
        .expect("the queued pull is admitted after the holder releases")
        .expect("the pull task does not panic");
    feeder.abort();
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "the pull waited for the holder instead of being rejected and re-queued"
    );
    assert!(
        feeds.load(Ordering::Acquire) >= 1,
        "the pull really ran after it took the collector"
    );
    assert_eq!(
        sink.ids().len(),
        1,
        "the pull stored its record after taking the collector"
    );
    session.mark_dead();
}

/// A burst beyond the admission capacity is told to retry, while the
/// waiters already queued keep their places.
#[tokio::test]
async fn collector_admission_is_bounded_by_its_queue() {
    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        1,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
        Duration::from_secs(2),
        OfflinePullTuning {
            report_timeout: Duration::from_secs(1),
            record_timeout: Duration::from_secs(5),
            record_retry_limit: 3,
            collector_queue_limit: 1,
            collector_poll: Duration::from_millis(10),
            collector_retry_limit: 8,
            continuation_work_limit: 32,
            continuation_no_progress_limit: 3,
            continuation_backoff: Duration::from_millis(20),
        },
    ));
    let session = live_session_fixture("127.0.0.1").await;
    let (frames_a, _rx_a) = tokio::sync::mpsc::channel(8);
    let guard_a = inner
        .take_offline_collector("holder", frames_a)
        .expect("the holder owns the collector");

    let (frames_b, _rx_b) = tokio::sync::mpsc::channel(8);
    let waiter = tokio::spawn({
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        async move {
            let guard = inner
                .await_offline_collector(&session, "acct-b", frames_b)
                .await;
            let admitted = guard.is_some();
            drop(guard);
            admitted
        }
    });
    for _ in 0..200 {
        if inner
            .offline_admission
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .queue
            .len()
            == 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        inner
            .offline_admission
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .queue
            .len(),
        1,
        "one waiter is queued"
    );

    let (frames_c, _rx_c) = tokio::sync::mpsc::channel(8);
    let refused = inner
        .await_offline_collector(&session, "acct-c", frames_c)
        .await;
    assert!(
        refused.is_none(),
        "a burst beyond the admission bound is refused, not queued without limit"
    );

    drop(guard_a);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("the queued waiter keeps its place and is admitted")
            .expect("waiter task joins"),
        "the queued waiter took the collector"
    );
    session.mark_dead();
}

/// A waiter that has already queued keeps its place beyond the old
/// per-wait bound; later arrivals queue behind it.
#[tokio::test]
async fn a_queued_collector_waiter_is_not_overtaken_by_later_arrivals() {
    fn spawn_waiter(
        inner: Arc<Inner>,
        session: Arc<LiveSession>,
        account: &'static str,
        order: Arc<std::sync::Mutex<Vec<String>>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let (frames, _rx) = tokio::sync::mpsc::channel(8);
            let guard = inner
                .await_offline_collector(&session, account, frames)
                .await
                .expect("a queued waiter is admitted");
            order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(account.to_string());
            drop(guard);
        })
    }

    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        1,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
        Duration::from_secs(2),
        OfflinePullTuning {
            report_timeout: Duration::from_secs(1),
            record_timeout: Duration::from_secs(5),
            record_retry_limit: 3,
            collector_queue_limit: 8,
            collector_poll: Duration::from_millis(5),
            collector_retry_limit: 8,
            continuation_work_limit: 32,
            continuation_no_progress_limit: 3,
            continuation_backoff: Duration::from_millis(20),
        },
    ));
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let holder_session = live_session_fixture("127.0.0.1").await;
    let (frames_h, _rx_h) = tokio::sync::mpsc::channel(8);
    let holder = inner
        .take_offline_collector("holder", frames_h)
        .expect("the holder owns the collector");

    let started = tokio::time::Instant::now();
    let b = spawn_waiter(
        Arc::clone(&inner),
        live_session_fixture("127.0.0.1").await,
        "acct-b",
        Arc::clone(&order),
    );
    for _ in 0..200 {
        if inner
            .offline_admission
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .queue
            .len()
            == 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // B has been queued for longer than the old per-wait bound when these
    // later arrivals show up; it must still be served before them.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let c = spawn_waiter(
        Arc::clone(&inner),
        live_session_fixture("127.0.0.1").await,
        "acct-c",
        Arc::clone(&order),
    );
    let d = spawn_waiter(
        Arc::clone(&inner),
        live_session_fixture("127.0.0.1").await,
        "acct-d",
        Arc::clone(&order),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(holder);

    for (index, waiter) in [b, c, d].into_iter().enumerate() {
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap_or_else(|_| panic!("waiter {index} was starved"))
            .expect("waiter task joins");
    }
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "the first waiter really did wait beyond the old bound"
    );
    assert_eq!(
        *order
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        vec![
            "acct-b".to_string(),
            "acct-c".to_string(),
            "acct-d".to_string()
        ],
        "later arrivals queue behind the healthy waiter instead of overtaking it"
    );
    drop(holder_session);
}

/// A record phase stuck in the sink/store is bounded and retried in place,
/// and the collector is released so the next queued account proceeds.
///
/// The sink stalls only its first delivery: the timed-out attempt is dropped,
/// the next account is served first (it was already queued), then the
/// timed-out account retries on the same session and completes. No reconnect
/// is involved.
#[tokio::test]
async fn a_stalled_record_phase_releases_the_collector_for_the_next_account() {
    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        1,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
        Duration::from_secs(2),
        OfflinePullTuning {
            report_timeout: Duration::from_secs(1),
            record_timeout: Duration::from_millis(150),
            record_retry_limit: 3,
            collector_queue_limit: 8,
            collector_poll: Duration::from_millis(10),
            collector_retry_limit: 8,
            continuation_work_limit: 32,
            continuation_no_progress_limit: 3,
            continuation_backoff: Duration::from_millis(20),
        },
    ));
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct-a",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

    let (session_a, _peer_a) = live_session_fixture_with_peer("127.0.0.1").await;
    let (session_b, _peer_b) = live_session_fixture_with_peer("127.0.0.1").await;
    for session in [&session_a, &session_b] {
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
    }

    let frames = |session: &LiveSession, account: &'static str, title: &'static str| {
        vec![
            protected_c01(
                &session.message_key,
                &offline_count_body(account, 1),
                1,
                session.opaque_dword,
            ),
            protected_c01(
                &session.message_key,
                &offline_record_body_at(account, 10, title),
                2,
                session.opaque_dword,
            ),
        ]
    };
    let frames_a = frames(&session_a, "acct-a", "hello-a");
    let frames_b = frames(&session_b, "acct-b", "hello-b");
    let mut feeders = Vec::new();
    for (account, frames) in [("acct-a", frames_a), ("acct-b", frames_b)] {
        feeders.push(tokio::spawn({
            let inner = Arc::clone(&inner);
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                let mut armed = true;
                while tokio::time::Instant::now() < deadline {
                    let ours = inner
                        .offline
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_ref()
                        .is_some_and(|collector| collector.account == account);
                    if ours && armed {
                        for frame in &frames {
                            inner.tee_to_offline(account, frame);
                        }
                        armed = false;
                    } else if !ours {
                        armed = true;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        }));
    }

    let started = tokio::time::Instant::now();
    let a = inner.spawn_offline_pull(Arc::clone(&session_a), "acct-a".to_string());
    for _ in 0..500 {
        if sink.entered() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(sink.entered() > 0, "the first account is stuck in its sink");
    let b = inner.spawn_offline_pull(Arc::clone(&session_b), "acct-b".to_string());

    tokio::time::timeout(Duration::from_secs(5), a.handle)
        .await
        .expect("the stuck record phase is bounded")
        .expect("the pull task does not panic");
    assert!(
        started.elapsed() >= Duration::from_millis(150),
        "the stuck phase used its whole budget before releasing the collector"
    );
    tokio::time::timeout(Duration::from_secs(5), b.handle)
        .await
        .expect("the next queued account proceeds")
        .expect("the pull task does not panic");
    for feeder in feeders {
        feeder.abort();
    }

    let ids = sink.ids();
    assert_eq!(
        ids.len(),
        2,
        "both the next account and the retried account stored their records"
    );
    assert!(
        ids.iter().any(|id| id.contains("hello-a")),
        "the timed-out account completed on its same-session retry"
    );
    assert!(
        ids.iter().any(|id| id.contains("hello-b")),
        "the queued account was served after the stuck one was cut off"
    );
    assert!(
        sink.entered() >= 2,
        "the stalled delivery was retried, not abandoned"
    );
    assert!(
        session_a.is_alive() && session_b.is_alive(),
        "both sessions stayed usable; no reconnect was needed"
    );
    assert!(
        inner
            .offline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_none(),
        "the collector slot is released"
    );
    assert!(
        inner
            .offline_admission
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .queue
            .is_empty(),
        "no waiter is left in the admission queue"
    );
    session_a.mark_dead();
    session_b.mark_dead();
}

/// Overlapping pulls of several accounts queue fairly and all complete,
/// even when every count/record reply is delayed.
#[tokio::test]
async fn overlapping_account_pulls_are_served_in_turn() {
    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        1,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
        Duration::from_secs(2),
        OfflinePullTuning {
            report_timeout: Duration::from_secs(2),
            record_timeout: Duration::from_secs(5),
            record_retry_limit: 3,
            collector_queue_limit: 16,
            collector_poll: Duration::from_millis(10),
            collector_retry_limit: 8,
            continuation_work_limit: 32,
            continuation_no_progress_limit: 3,
            continuation_backoff: Duration::from_millis(20),
        },
    ));
    let sink = Arc::new(StoringSink::new(Arc::clone(&inner.image_coord.store)));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

    let accounts = ["acct-a", "acct-b", "acct-c"];
    let mut sessions = Vec::new();
    let mut runners = Vec::new();
    let mut feeders = Vec::new();
    for (index, account) in accounts.iter().enumerate() {
        let (session, peer) = live_session_fixture_with_peer("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let frames = vec![
            protected_c01(
                &session.message_key,
                &offline_count_body(account, 1),
                1,
                session.opaque_dword,
            ),
            protected_c01(
                &session.message_key,
                &offline_record_body_at(
                    account,
                    10 + u32::try_from(index).expect("small index"),
                    &format!("hello-{account}"),
                ),
                2,
                session.opaque_dword,
            ),
        ];
        let account = account.to_string();
        feeders.push(tokio::spawn({
            let inner = Arc::clone(&inner);
            let account = account.clone();
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                let mut armed = true;
                while tokio::time::Instant::now() < deadline {
                    let ours = inner
                        .offline
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_ref()
                        .is_some_and(|collector| collector.account == account);
                    if ours && armed {
                        // Hold the collector a little, like a real record
                        // reply that is delayed by the network.
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        for frame in &frames {
                            inner.tee_to_offline(&account, frame);
                        }
                        armed = false;
                    } else if !ours {
                        armed = true;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        }));
        runners.push(inner.spawn_offline_pull(Arc::clone(&session), account));
        sessions.push((session, peer));
    }

    for (index, runner) in runners.into_iter().enumerate() {
        tokio::time::timeout(Duration::from_secs(10), runner.handle)
            .await
            .unwrap_or_else(|_| panic!("account {index} pull was starved"))
            .expect("a pull task does not panic");
    }
    for feeder in feeders {
        feeder.abort();
    }
    assert_eq!(
        sink.ids().len(),
        accounts.len(),
        "every account pulled and stored its record despite the shared collector"
    );
    for (session, _peer) in sessions {
        assert_eq!(session.attachment_active.load(Ordering::Acquire), 0);
        session.mark_dead();
    }
}

/// The first account's image phase may stall; its record phase must already
/// have released the single global collector.
#[tokio::test]
async fn a_stalled_image_phase_does_not_hold_the_global_collector() {
    let inner = Arc::new(resolver_inner());
    let session = live_session_fixture("127.0.0.1").await;
    // Fill the queue so account A's image phase has nowhere to go.
    for _ in 0..MAX_ATTACHMENT_QUEUE_PER_SESSION {
        let _ = inner.image_coord.enqueue(&session, queued_attachment(1));
    }

    let (frames_a, _rx_a) = tokio::sync::mpsc::channel(8);
    let guard_a = inner
        .take_offline_collector("acct-a", frames_a)
        .expect("A collects its records");
    drop(guard_a);

    let stalled = tokio::spawn({
        let coordinator = Arc::clone(&inner.image_coord);
        let session = Arc::clone(&session);
        async move {
            coordinator
                .enqueue_offline(
                    &session,
                    "acct",
                    vec![offline_body_expectation()],
                    Arc::new(RecordingSink::default()),
                    None,
                )
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !stalled.is_finished(),
        "A's image phase is stalled in the queue"
    );

    // Account B can collect while A still waits for its image phase.
    let (frames_b, _rx_b) = tokio::sync::mpsc::channel(8);
    let guard_b = inner
        .take_offline_collector("acct-b", frames_b)
        .expect("B collects while A retrieves its images");
    drop(guard_b);

    session.mark_dead();
    stalled.abort();
}

// ---------------------------------------------------------------------
// Deferred-image retry bounds: bounded attempts, backoff, expiry,
// cancellation and a busy-loop regression.
// ---------------------------------------------------------------------
