use super::*;

/// An 8015-downloaded body must be fetched over 8003 **and** persisted
/// before the batch reports success.
#[tokio::test]
async fn an_offline_body_is_reported_done_only_after_it_is_stored() {
    let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
    let offline_port =
        spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
    let image_port = spawn_image_loopback(LOOPBACK_IMAGE.to_vec()).await;
    let inner = resolver_inner_with_ports(Duration::from_millis(50), image_port, offline_port);
    insert_stored_row(&inner).await;

    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let sink = Arc::new(RecordingSink::default());
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let (completion, report) = oneshot::channel();
    assert!(
        inner
            .image_coord
            .enqueue_offline(
                &session,
                "acct",
                vec![offline_body_expectation()],
                sink_dyn,
                Some(completion),
            )
            .await
            .is_some()
    );

    let report = tokio::time::timeout(Duration::from_secs(10), report)
        .await
        .expect("the batch reports")
        .expect("report sent");
    assert_eq!(
        report,
        OfflineBatchReport::Done {
            refused: 0,
            stored: 1
        }
    );
    let stored = inner
        .image_coord
        .store
        .message_image(STORED_ROW)
        .await
        .expect("read stored image")
        .expect("the body was persisted");
    assert_eq!(stored.bytes, LOOPBACK_IMAGE);
    assert_eq!(stored.content_type, "image/png");
    assert_eq!(
        sink.ready.load(Ordering::Acquire),
        1,
        "the stored image is announced once"
    );
    session.mark_dead();
}

/// 8015 succeeds but the 8003 transfer cannot; the batch must report
/// failure, retry a bounded number of times, and never claim a stored body.
#[tokio::test]
async fn an_8015_success_with_an_8003_failure_is_reported_as_failed() {
    let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
    let offline_port =
        spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
    // Nothing listens here, so every 8003 attempt is refused.
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a port to close");
    let image_port = closed.local_addr().expect("closed address").port();
    drop(closed);
    let inner = resolver_inner_with_ports(Duration::from_millis(50), image_port, offline_port);
    insert_stored_row(&inner).await;

    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let (completion, report) = oneshot::channel();
    let started = tokio::time::Instant::now();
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

    let report = tokio::time::timeout(Duration::from_secs(10), report)
        .await
        .expect("the batch reports instead of pretending success")
        .expect("report sent");
    assert_eq!(report, OfflineBatchReport::Failed { stored: 0 });
    assert_eq!(
        session.offline_failures.load(Ordering::Acquire),
        1,
        "the failed bodies are counted"
    );
    assert!(
        started.elapsed() >= OFFLINE_BODY_RETRY_BACKOFF,
        "the bodies were retried before the failure was reported"
    );
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("read stored image")
            .is_none(),
        "an 8003 failure must not store anything"
    );
    session.mark_dead();
}

/// A loopback 8003 peer that stalls its first connection.
///
/// The first accepted connection reads the handshake and then waits for the
/// client to close it; `first_closed` becomes true only then. Later
/// connections are served normally **after** `first_closed`, so a test can
/// prove the retry never overlapped the cancelled original.
struct StallingImagePeer {
    port: u16,
    first_closed: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
}

async fn spawn_image_loopback_stalling_first(bytes: Vec<u8>) -> StallingImagePeer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalling 8003 loopback");
    let port = listener.local_addr().expect("8003 address").port();
    let first_closed = Arc::new(AtomicBool::new(false));
    let connections = Arc::new(AtomicUsize::new(0));
    {
        let first_closed = Arc::clone(&first_closed);
        let connections = Arc::clone(&connections);
        tokio::spawn(async move {
            let mut first = true;
            while let Ok((mut stream, _peer)) = listener.accept().await {
                connections.fetch_add(1, Ordering::AcqRel);
                if first {
                    first = false;
                    let first_closed = Arc::clone(&first_closed);
                    tokio::spawn(async move {
                        use tokio::io::AsyncReadExt;
                        let _ = read_packet(&mut stream).await;
                        let mut scratch = [0_u8; 64];
                        while matches!(stream.read(&mut scratch).await, Ok(read) if read > 0) {}
                        first_closed.store(true, Ordering::Release);
                    });
                } else {
                    let bytes = bytes.clone();
                    let first_closed = Arc::clone(&first_closed);
                    tokio::spawn(async move {
                        for _ in 0..400 {
                            if first_closed.load(Ordering::Acquire) {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        let _ = serve_image_connection(&mut stream, bytes).await;
                    });
                }
            }
        });
    }
    StallingImagePeer {
        port,
        first_closed,
        connections,
    }
}

/// A body that outlives the batch report budget must be cancelled and joined
/// with its reservation released, and it must not store or announce later.
#[tokio::test]
async fn a_stalled_offline_batch_is_cancelled_and_joined_without_a_late_store() {
    let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
    let offline_port =
        spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
    let peer = spawn_image_loopback_stalling_first(LOOPBACK_IMAGE.to_vec()).await;
    let inner = resolver_inner_with_ports(Duration::from_millis(50), peer.port, offline_port);
    insert_stored_row(&inner).await;

    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let sink = Arc::new(RecordingSink::default());
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let (completion, mut report) = oneshot::channel();
    let batch = inner
        .image_coord
        .enqueue_offline(
            &session,
            "acct",
            vec![offline_body_expectation()],
            sink_dyn,
            Some(completion),
        )
        .await
        .expect("the batch is admitted");

    // Wait until the body really holds the session's transfer slot.
    let mut stalled = false;
    for _ in 0..200 {
        if session.attachment_active.load(Ordering::Acquire) == 1
            && peer.connections.load(Ordering::Acquire) >= 1
        {
            stalled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(stalled, "the body is stalled in a real 8003 transfer");
    let reserved = session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .reserved_bytes;
    assert!(
        reserved > 0,
        "the running batch still holds its reservation"
    );

    // This is what the pull does when the report budget expires.
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut report)
            .await
            .is_err(),
        "the batch outlives its report budget"
    );
    inner
        .image_coord
        .cancel_offline_batch(&session, &batch)
        .await;

    // The join closes the client side; the peer observes EOF promptly.
    let mut closed = false;
    for _ in 0..200 {
        if peer.first_closed.load(Ordering::Acquire) {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        closed,
        "the cancelled batch must close the stalled socket before the join returns"
    );
    assert_eq!(
        session.attachment_active.load(Ordering::Acquire),
        0,
        "the cancelled body releases its transfer slot"
    );
    assert_eq!(queued_len(&session), 0, "no queued work is left");
    assert_eq!(
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes,
        0,
        "the cancelled batch releases its reservation"
    );

    // Neither a late store nor a late announcement may follow the join.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("read stored image")
            .is_none(),
        "a cancelled batch must not store a late body"
    );
    assert_eq!(
        sink.ready.load(Ordering::Acquire),
        0,
        "a cancelled batch must not announce a late image"
    );
    session.mark_dead();
}

/// A body that times out is dropped (socket closed, slot released) before the
/// retry starts, so one message never has two transfers in flight and the
/// image is stored exactly once.
#[tokio::test]
async fn a_timed_out_offline_body_is_cancelled_before_it_is_retried() {
    let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
    let offline_port =
        spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
    let peer = spawn_image_loopback_stalling_first(LOOPBACK_IMAGE.to_vec()).await;
    let inner = resolver_inner_with_body_timeout(
        Duration::from_millis(50),
        peer.port,
        offline_port,
        Duration::from_millis(200),
    );
    insert_stored_row(&inner).await;

    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let sink = Arc::new(RecordingSink::default());
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let (completion, report) = oneshot::channel();
    assert!(
        inner
            .image_coord
            .enqueue_offline(
                &session,
                "acct",
                vec![offline_body_expectation()],
                sink_dyn,
                Some(completion),
            )
            .await
            .is_some()
    );

    let report = tokio::time::timeout(Duration::from_secs(10), report)
        .await
        .expect("the retried body reports")
        .expect("report sent");
    assert_eq!(
        report,
        OfflineBatchReport::Done {
            refused: 0,
            stored: 1
        },
        "the retry stored the body after the first attempt timed out"
    );
    assert!(
        peer.first_closed.load(Ordering::Acquire),
        "the timed-out transfer was cancelled before the retry"
    );
    assert_eq!(
        peer.connections.load(Ordering::Acquire),
        2,
        "the first attempt and exactly one retry connect; no duplicate transfer"
    );
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("read stored image")
            .is_some(),
        "the retried body is stored"
    );
    assert_eq!(
        sink.ready.load(Ordering::Acquire),
        1,
        "the image is announced exactly once"
    );
    assert_eq!(
        session.attachment_active.load(Ordering::Acquire),
        0,
        "every body released its slot"
    );
    session.mark_dead();
}

/// A cancellation between the queue handoff and the runner's first poll must
/// be retained, not lost.
///
/// `#[tokio::test]` runs on a current-thread runtime and there is no `.await`
/// between `enqueue_offline` returning (which spawns the runner) and
/// `batch.cancel()`, so the runner cannot have subscribed yet. A `send` that
/// dropped the value would therefore let the batch start and store the image;
/// the retained `send_replace` prevents it.
#[tokio::test]
async fn a_cancel_sent_before_the_runner_subscribes_is_not_lost() {
    let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
    let offline_port =
        spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
    let image_port = spawn_image_loopback(LOOPBACK_IMAGE.to_vec()).await;
    let inner = resolver_inner_with_ports(Duration::from_millis(50), image_port, offline_port);
    insert_stored_row(&inner).await;

    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let sink = Arc::new(RecordingSink::default());
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let (completion, _report) = oneshot::channel();
    let batch = inner
        .image_coord
        .enqueue_offline(
            &session,
            "acct",
            vec![offline_body_expectation()],
            sink_dyn,
            Some(completion),
        )
        .await
        .expect("the batch is admitted");

    // The runner was spawned by `enqueue_offline` but has not been polled.
    batch.cancel();
    assert!(batch.is_cancelled());
    tokio::task::yield_now().await;
    batch.join().await;

    assert_eq!(
        session.attachment_active.load(Ordering::Acquire),
        0,
        "the cancelled runner releases its slot"
    );
    assert_eq!(queued_len(&session), 0);
    assert_eq!(
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes,
        0,
        "the cancelled runner releases its reservation"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("read stored image")
            .is_none(),
        "a retained cancellation must prevent a late store"
    );
    assert_eq!(
        sink.ready.load(Ordering::Acquire),
        0,
        "a retained cancellation must prevent a late announcement"
    );
    session.mark_dead();
}

/// The join must cover the dequeue handoff, not only an admitted runner:
/// while an entry is dequeued but not yet released, `join` cannot return.
#[tokio::test]
async fn a_dequeued_entry_keeps_the_join_waiting_until_it_releases_its_work() {
    let batch = OfflineBatch::new();
    batch.note_dequeued();
    batch.cancel();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), batch.join())
            .await
            .is_err(),
        "a dequeued entry keeps the join waiting"
    );
    batch.finish_run();
    tokio::time::timeout(Duration::from_secs(1), batch.join())
        .await
        .expect("the join completes once the entry released its work");
}

/// Every body gets its own budget, so a slow chunk cannot starve a later
/// image even when the batch is larger than the transfer concurrency limit.
#[tokio::test]
async fn slow_offline_bodies_make_progress_past_the_transfer_capacity() {
    // More bodies than may run at once, each transfer slower than the
    // remaining time a *shared* batch deadline would leave for the later
    // chunk.
    let total = MAX_ATTACHMENT_TASKS_PER_SESSION + 2;
    let slices: Vec<Vec<u8>> = (0..total)
        .map(|_| offline_image_slice(LOOPBACK_IMAGE.len() as u32))
        .collect();
    let times: Vec<u32> = (0..total as u32).map(|index| 10 + index).collect();
    let index = offline_index_document_for(&slices, &times);
    let mut file = Vec::new();
    for slice in &slices {
        file.extend_from_slice(slice);
    }
    let offline_port = spawn_offline_loopback(index, file).await;
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(140)).await;
    let inner = resolver_inner_with_body_timeout(
        Duration::from_millis(50),
        peer.port,
        offline_port,
        Duration::from_millis(220),
    );

    let mut expectations = Vec::new();
    for (index, time) in times.iter().enumerate() {
        let row = format!("stored-slow-{index}");
        insert_stored_row_named(&inner, &row).await;
        expectations.push(offline_expectation(
            "{THREAD}",
            Some(*time),
            "<图片: a.png>",
            &row,
        ));
    }

    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let sink = Arc::new(RecordingSink::default());
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let (completion, report) = oneshot::channel();
    assert!(
        inner
            .image_coord
            .enqueue_offline(&session, "acct", expectations, sink_dyn, Some(completion))
            .await
            .is_some()
    );

    let report = tokio::time::timeout(Duration::from_secs(15), report)
        .await
        .expect("the batch progresses instead of starving later images")
        .expect("report sent");
    assert_eq!(
        report,
        OfflineBatchReport::Done {
            refused: 0,
            stored: total
        }
    );
    assert_eq!(
        peer.connections.load(Ordering::Acquire),
        total,
        "every image of the batch was fetched exactly once"
    );
    assert_eq!(
        peer.max_active.load(Ordering::Acquire),
        MAX_ATTACHMENT_TASKS_PER_SESSION,
        "the batch never exceeds the session's transfer concurrency"
    );
    assert_eq!(
        sink.ready.load(Ordering::Acquire),
        total,
        "every image is stored and announced"
    );
    for index in 0..total {
        let row = format!("stored-slow-{index}");
        assert!(
            inner
                .image_coord
                .store
                .message_image(&row)
                .await
                .expect("read stored image")
                .is_some(),
            "image {index} was stored"
        );
    }
    assert_eq!(
        session.attachment_active.load(Ordering::Acquire),
        0,
        "every body released its slot"
    );
    session.mark_dead();
}
