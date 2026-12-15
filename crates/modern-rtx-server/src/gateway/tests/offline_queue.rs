use super::*;

#[tokio::test]
async fn a_waiting_offline_body_stops_when_the_session_is_cancelled() {
    let inner = resolver_inner();
    let session = live_session_fixture("127.0.0.1").await;
    for _ in 0..MAX_ATTACHMENT_QUEUE_PER_SESSION {
        let _ = inner.image_coord.enqueue(&session, queued_attachment(1));
    }

    let wait = tokio::spawn({
        let coordinator = Arc::clone(&inner.image_coord);
        let session = Arc::clone(&session);
        async move {
            coordinator
                .enqueue_waiting(&session, queued_attachment(1))
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    session.mark_dead();

    let accepted = tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .expect("a cancelled wait ends promptly")
        .expect("join");
    assert!(!accepted, "a cancelled session accepts no new body");
}

#[tokio::test]
async fn an_offline_batch_waits_then_is_dropped_after_cancellation() {
    let inner = resolver_inner();
    let session = live_session_fixture("127.0.0.1").await;
    let expectations = vec![OfflineExpectation {
        offline_msg_id: "{AAAA}".to_string(),
        create_time: Some(10),
        title: "<图片: a.png>".to_string(),
        sender: "peer".to_string(),
        receivers: "peer;acct".to_string(),
        stored_message_id: "stored-1".to_string(),
    }];

    assert!(
        inner
            .image_coord
            .enqueue_offline(
                &session,
                "acct",
                expectations,
                Arc::new(RecordingSink::default()),
                None,
            )
            .await
            .is_some(),
        "the batch is queued while the session is alive"
    );
    assert_eq!(
        queued_len(&session),
        1,
        "the offline batch waits for the auth record"
    );

    session.mark_dead();
    assert_eq!(
        queued_len(&session),
        0,
        "logout drops the offline batch like any other transfer"
    );
    assert!(
        inner
            .image_coord
            .enqueue_offline(
                &session,
                "acct",
                vec![OfflineExpectation {
                    offline_msg_id: "{AAAA}".to_string(),
                    create_time: Some(10),
                    title: "<图片: a.png>".to_string(),
                    sender: "peer".to_string(),
                    receivers: "peer;acct".to_string(),
                    stored_message_id: "stored-1".to_string(),
                }],
                Arc::new(RecordingSink::default()),
                None,
            )
            .await
            .is_none(),
        "a cancelled session reports the batch as not queued, so the pull is not counted complete"
    );
}

#[tokio::test]
async fn an_empty_offline_batch_is_not_queued() {
    let inner = resolver_inner();
    let session = live_session_fixture("127.0.0.1").await;

    assert!(
        inner
            .image_coord
            .enqueue_offline(
                &session,
                "acct",
                Vec::new(),
                Arc::new(RecordingSink::default()),
                None,
            )
            .await
            .is_some()
    );
    assert_eq!(queued_len(&session), 0);
}

#[test]
fn a_replayed_placeholder_does_not_consume_the_distinct_budget() {
    // The first and the third record are distinct images; the second is a
    // replay of the first. The replay must not consume the distinct-record
    // budget, so the distinct record after it still gets its own body.
    let records = [
        ("{THREAD}", Some(10_u32), "<图片: a.png>"),
        ("{THREAD}", Some(10_u32), "<图片: a.png>"),
        ("{THREAD}", Some(10_u32), "<图片: b.png>"),
    ];
    let mut identities = OfflinePullIdentities::default();
    let mut bodies = Vec::new();
    for (index, (msg_id, create_time, title)) in records.iter().enumerate() {
        if identities.contains(msg_id, *create_time, title) {
            identities.duplicate();
            continue;
        }
        // The store accepted this record before the identity is marked.
        identities.record(msg_id, *create_time, title);
        bodies.push(format!("stored-{index}"));
    }
    assert_eq!(identities.duplicates, 1);
    assert_eq!(
        bodies,
        vec!["stored-0", "stored-2"],
        "the duplicate adds no body; the distinct record after it is kept"
    );
}

#[test]
fn a_record_whose_store_failed_is_retried_on_replay() {
    // The first delivery fails to store, so its identity must stay
    // unmarked; the server's replay stores it exactly once. A third replay
    // is then recognised as the same stored message.
    let mut identities = OfflinePullIdentities::default();
    let mut stores = 0_usize;
    let mut delivered = 0_usize;
    for store_succeeds in [false, true, true] {
        if identities.contains("{THREAD}", Some(10), "<图片: a.png>") {
            identities.duplicate();
            continue;
        }
        if !store_succeeds {
            continue;
        }
        identities.record("{THREAD}", Some(10), "<图片: a.png>");
        stores += 1;
        delivered += 1;
    }
    assert_eq!(stores, 1, "the failed store is retried and stored once");
    assert_eq!(delivered, 1, "the retried record counts once");
    assert_eq!(identities.duplicates, 1, "the later replay is a duplicate");
}

#[test]
fn join_offline_batch_refuses_ambiguous_and_absent_records() {
    let entries = vec![
        index_entry("{A}", Some(10), "same", 0),
        index_entry("{A}", Some(10), "same", 1),
        index_entry("{B}", Some(20), "b", 2),
    ];
    let expectations = vec![
        offline_expectation("{A}", Some(10), "same", "stored-a"),
        offline_expectation("{B}", Some(20), "b", "stored-b"),
        offline_expectation("{C}", Some(30), "c", "stored-c"),
    ];
    let (matched, refused) = join_offline_batch(&entries, &expectations);
    assert_eq!(matched.len(), 1, "only the unambiguous record matches");
    assert_eq!(matched[0].0.stored_message_id, "stored-b");
    assert_eq!(
        refused, 2,
        "an ambiguous record and an absent id are permanent refusals, not retries"
    );
}

#[tokio::test]
async fn a_missing_auth_offline_batch_is_retried_and_a_late_auth_starts_it() {
    let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
    let offline_port =
        spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
    let image_port = spawn_image_loopback(LOOPBACK_IMAGE.to_vec()).await;
    let inner = resolver_inner_with_ports(Duration::from_millis(50), image_port, offline_port);
    insert_stored_row(&inner).await;
    let session = live_session_fixture("127.0.0.1").await;

    let (completion, mut report) = oneshot::channel();
    assert!(
        inner
            .image_coord
            .enqueue_offline(
                &session,
                "acct",
                vec![offline_body_expectation()],
                Arc::new(RecordingSink::default()),
                Some(completion),
            )
            .await
            .is_some()
    );
    assert_eq!(offline_queued(&session), 1);
    let reserved = session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .reserved_bytes;
    assert!(reserved > 0, "the queued batch reserves its budget");

    // Past one offline queue lifetime with no auth record and no event: the
    // job is retried with the same reservation instead of being failed, and
    // the pull keeps waiting.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        offline_queued(&session),
        1,
        "a missing-auth offline batch is retried, not dropped"
    );
    assert_eq!(
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes,
        reserved,
        "the retry keeps the same reservation"
    );
    assert!(report.try_recv().is_err(), "the pull has no verdict yet");

    // A late auth record starts the retried job; it is not a resurrection of
    // a removed entry, because the entry never left the queue.
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    inner.image_coord.start_ready(&session);

    let report = tokio::time::timeout(Duration::from_secs(10), report)
        .await
        .expect("the late auth record starts the retried batch")
        .expect("report sent");
    assert_eq!(
        report,
        OfflineBatchReport::Done {
            refused: 0,
            stored: 1
        }
    );
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("read stored image")
            .is_some(),
        "the retried batch stored the body"
    );
    assert_eq!(queued_len(&session), 0);
    assert_eq!(
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes,
        0,
        "the finished batch releases its reservation"
    );
    session.mark_dead();
}

#[tokio::test]
async fn a_stalled_active_transfer_reports_an_offline_batch_failure() {
    use std::net::Ipv4Addr;

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind stalled peer");
    let port = listener.local_addr().expect("peer address").port();
    let peers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let acceptor = tokio::spawn({
        let peers = Arc::clone(&peers);
        async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                peers
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(stream);
            }
        }
    });

    let inner = resolver_inner_with_ports(
        Duration::from_millis(50),
        port,
        1, // nothing listens on 127.0.0.1:1, so the 8015 download is refused
    );
    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: [0_u8; 16],
        token: vec![1, 2, 3],
    });

    for index in 0..MAX_ATTACHMENT_TASKS_PER_SESSION {
        let _ = inner
            .image_coord
            .enqueue(&session, queued_transfer(port, &format!("stalled-{index}")));
    }
    let mut stalled = false;
    for _ in 0..200 {
        if session.attachment_active.load(Ordering::Acquire) == MAX_ATTACHMENT_TASKS_PER_SESSION {
            stalled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(stalled, "both transfer slots are held by stalled peers");

    let (completion, report) = oneshot::channel();
    let started = tokio::time::Instant::now();
    assert!(
        inner
            .image_coord
            .enqueue_offline(
                &session,
                "acct",
                vec![offline_expectation(
                    "{A}",
                    Some(10),
                    "<图片: a.png>",
                    "stored-a"
                )],
                Arc::new(RecordingSink::default()),
                Some(completion),
            )
            .await
            .is_some()
    );
    let report = tokio::time::timeout(Duration::from_secs(10), report)
        .await
        .expect("the batch reports instead of disappearing")
        .expect("report sent");
    assert_eq!(report, OfflineBatchReport::Failed { stored: 0 });
    assert_eq!(
        session.offline_failures.load(Ordering::Acquire),
        1,
        "the detached failure is recorded, not hidden"
    );
    assert!(
        started.elapsed() >= OFFLINE_BATCH_RETRY_BACKOFF,
        "the batch retried before reporting failure"
    );

    session.mark_dead();
    assert_eq!(queued_len(&session), 0);
    let mut stopped = false;
    for _ in 0..200 {
        if session.attachment_active.load(Ordering::Acquire) == 0 {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(stopped, "cancellation abandons the stalled transfers");
    acceptor.abort();
}

#[tokio::test]
async fn an_empty_offline_batch_reports_done() {
    let inner = resolver_inner();
    let session = live_session_fixture("127.0.0.1").await;
    let (completion, report) = oneshot::channel();
    assert!(
        inner
            .image_coord
            .enqueue_offline(
                &session,
                "acct",
                Vec::new(),
                Arc::new(RecordingSink::default()),
                Some(completion),
            )
            .await
            .is_some()
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), report)
            .await
            .expect("an empty batch reports immediately")
            .expect("report sent"),
        OfflineBatchReport::Done {
            refused: 0,
            stored: 0
        }
    );
}
