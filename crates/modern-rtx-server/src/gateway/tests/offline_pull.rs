use super::*;

/// An image a previous pull already stored is skipped on the next pull: the
/// batch does neither transfer it again nor announce it twice.
#[tokio::test]
async fn an_already_stored_offline_image_is_skipped_on_the_next_pull() {
    let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
    let offline_port =
        spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = resolver_inner_with_ports(Duration::from_millis(50), peer.port, offline_port);
    insert_stored_row(&inner).await;
    inner
        .image_coord
        .store
        .save_message_image(
            STORED_ROW,
            "image/png",
            LOOPBACK_IMAGE,
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("pre-store the image an earlier pull already fetched");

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
        .expect("the skipped batch reports")
        .expect("report sent");
    assert_eq!(
        report,
        OfflineBatchReport::Done {
            refused: 0,
            stored: 0
        }
    );
    assert_eq!(
        peer.connections.load(Ordering::Acquire),
        0,
        "an already stored image is not transferred again"
    );
    assert_eq!(
        sink.ready.load(Ordering::Acquire),
        1,
        "the stored image is announced to recover an announcement that never reached a client"
    );
    session.mark_dead();
}

/// An incomplete pull (its image batch outlively the report budget) continues
/// on the same connected session instead of waiting for a reconnect.
///
/// The batch holds more transfer work than one report window, so the first
/// pull stores only the first chunk and times out; the continuation re-pulls
/// the records and skips the images already stored. Every image is served
/// exactly once, which proves the completed ones were not refetched.
#[tokio::test]
async fn an_incomplete_pull_continues_on_the_same_session() {
    let total = MAX_ATTACHMENT_TASKS_PER_SESSION + 2;
    let times: Vec<u32> = (0..total as u32).map(|index| 10 + index).collect();
    let slices: Vec<Vec<u8>> = (0..total)
        .map(|_| offline_image_slice(LOOPBACK_IMAGE.len() as u32))
        .collect();
    let index = offline_index_document_for(&slices, &times);
    // The synthetic record must parse exactly like a real one.
    let limits = OfflineRecordLimits {
        max_body_bytes: MAX_OFFLINE_RECORD_BYTES,
        max_field_bytes: MAX_OFFLINE_FIELD_BYTES,
    };
    let sample = offline_record_body_at(PULL_ACCOUNT, 10, "<图片: a.png>");
    let parsed =
        parse_offline_record(&sample, PULL_ACCOUNT, &limits).expect("the synthetic record parses");
    assert_eq!(parsed.create_time, Some(10));
    assert_eq!(parsed.title, "<图片: a.png>");
    assert_eq!(parsed.sender, PULL_PEER);
    let mut file = Vec::new();
    for slice in &slices {
        file.extend_from_slice(slice);
    }
    let offline_port = spawn_offline_loopback(index, file).await;
    // One chunk (2 bodies) finishes inside the window; the next chunk's
    // transfers need longer, so the first pull times out with work left.
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(180)).await;
    let continuation_work_limit = 8;
    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        peer.port,
        offline_port,
        Duration::from_secs(2),
        OfflinePullTuning {
            report_timeout: Duration::from_millis(330),
            record_timeout: Duration::from_secs(5),
            record_retry_limit: 3,
            collector_queue_limit: 16,
            collector_poll: Duration::from_millis(10),
            collector_retry_limit: 8,
            continuation_work_limit,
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

    let count = protected_c01(
        &session.message_key,
        &offline_count_body(PULL_ACCOUNT, total as u32),
        1,
        session.opaque_dword,
    );
    let mut frames = vec![count];
    for (index, time) in times.iter().enumerate() {
        frames.push(protected_c01(
            &session.message_key,
            &offline_record_body_at(PULL_ACCOUNT, *time, "<图片: a.png>"),
            u16::try_from(index + 2).expect("sequence fits"),
            session.opaque_dword,
        ));
    }

    // Feed one count + all records for every pull that installs a collector.
    let feeds = Arc::new(AtomicUsize::new(0));
    let feeder = tokio::spawn({
        let inner = Arc::clone(&inner);
        let frames = frames.clone();
        let feeds = Arc::clone(&feeds);
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let mut armed = true;
            while tokio::time::Instant::now() < deadline {
                let present = inner
                    .offline
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_some();
                if present && armed {
                    for frame in &frames {
                        inner.tee_to_offline(PULL_ACCOUNT, frame);
                    }
                    feeds.fetch_add(1, Ordering::AcqRel);
                    armed = false;
                } else if !present {
                    armed = true;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    });

    let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
    tokio::time::timeout(Duration::from_secs(10), runner.handle)
        .await
        .expect("the pull loop finishes after its continuation")
        .expect("the pull task does not panic");
    feeder.abort();
    let feed_count = feeds.load(Ordering::Acquire);
    assert!(
        feed_count >= 2,
        "the incomplete pull must continue on the same session, not wait for a reconnect"
    );
    assert!(
        feed_count <= continuation_work_limit + 1,
        "the continuation budget stays bounded"
    );

    assert_eq!(
        peer.served.load(Ordering::Acquire),
        total,
        "each image is transferred exactly once; stored images are skipped"
    );
    assert!(
        peer.connections.load(Ordering::Acquire) > total,
        "the timed-out attempt connected but did not serve its transfers"
    );
    assert!(
        peer.max_active.load(Ordering::Acquire) <= MAX_ATTACHMENT_TASKS_PER_SESSION,
        "offline bodies never exceed the session's transfer concurrency"
    );
    assert_eq!(
        sink.ready.load(Ordering::Acquire),
        total,
        "every image is stored and announced once"
    );
    let ids = sink.ids();
    assert_eq!(ids.len(), total, "one stored row per record");
    for id in &ids {
        let stored = inner
            .image_coord
            .store
            .message_image(id)
            .await
            .expect("read stored image")
            .expect("the image is persisted");
        assert_eq!(stored.bytes, LOOPBACK_IMAGE);
    }
    assert_eq!(
        session.attachment_active.load(Ordering::Acquire),
        0,
        "no transfer is left running after the continuation"
    );
    session.mark_dead();
}

/// A continuation wait is cancellable: once the session/pull is stopped, the
/// loop must not sit out its backoff.
#[tokio::test]
async fn an_offline_pull_continuation_stops_when_cancelled() {
    let total = MAX_ATTACHMENT_TASKS_PER_SESSION + 2;
    let times: Vec<u32> = (0..total as u32).map(|index| 10 + index).collect();
    let slices: Vec<Vec<u8>> = (0..total)
        .map(|_| offline_image_slice(LOOPBACK_IMAGE.len() as u32))
        .collect();
    let index = offline_index_document_for(&slices, &times);
    let mut file = Vec::new();
    for slice in &slices {
        file.extend_from_slice(slice);
    }
    let offline_port = spawn_offline_loopback(index, file).await;
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(180)).await;
    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        peer.port,
        offline_port,
        Duration::from_secs(2),
        OfflinePullTuning {
            report_timeout: Duration::from_millis(330),
            record_timeout: Duration::from_secs(5),
            record_retry_limit: 3,
            collector_queue_limit: 16,
            collector_poll: Duration::from_millis(10),
            collector_retry_limit: 8,
            continuation_work_limit: 16,
            continuation_no_progress_limit: 3,
            // Long enough that a non-cancellable loop could not finish in
            // the assertion's window.
            continuation_backoff: Duration::from_secs(3),
        },
    ));
    let sink = Arc::new(StoringSink::new(Arc::clone(&inner.image_coord.store)));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    assert!(inner.sink.set(sink_dyn).is_ok());

    let (session, _peer_stream) = live_session_fixture_with_peer("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });

    let frames = {
        let mut frames = vec![protected_c01(
            &session.message_key,
            &offline_count_body(PULL_ACCOUNT, total as u32),
            1,
            session.opaque_dword,
        )];
        for (index, time) in times.iter().enumerate() {
            frames.push(protected_c01(
                &session.message_key,
                &offline_record_body_at(PULL_ACCOUNT, *time, "<图片: a.png>"),
                u16::try_from(index + 2).expect("sequence fits"),
                session.opaque_dword,
            ));
        }
        frames
    };
    let feeder = tokio::spawn({
        let inner = Arc::clone(&inner);
        let frames = frames.clone();
        async move {
            let mut armed = true;
            loop {
                let present = inner
                    .offline
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_some();
                if present && armed {
                    for frame in &frames {
                        inner.tee_to_offline(PULL_ACCOUNT, frame);
                    }
                    armed = false;
                } else if !present {
                    armed = true;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    });

    let RunnerHandle { cancel, handle } =
        inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
    // Past the report timeout: the first pull timed out and the loop is in
    // its (long) continuation backoff.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        !handle.is_finished(),
        "the loop waits in its continuation backoff"
    );
    let _ = cancel.send(true);
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("a cancelled continuation stops promptly instead of waiting out the backoff")
        .expect("the pull task does not panic");
    feeder.abort();

    assert_eq!(
        session.attachment_active.load(Ordering::Acquire),
        0,
        "no transfer survives the cancellation"
    );
    assert_eq!(queued_len(&session), 0);
    assert_eq!(
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes,
        0
    );
    session.mark_dead();
}

/// A batch whose work needs more than two report windows still finishes on
/// the same session: each continuation stores its chunk and the next one
/// skips those images.
///
/// Eight images with two transfer slots and a 180 ms transfer take four
/// chunks, but one 330 ms report window covers only one chunk. That needs
/// three progress-making continuations, which the work budget (not a fixed
/// attempt count) must allow.
#[tokio::test]
async fn an_incomplete_pull_needs_more_than_two_progress_continuations() {
    let total = 8_usize;
    assert!(total > 2 * 2, "the scenario needs more than two chunks");
    let times: Vec<u32> = (0..total as u32).map(|index| 10 + index).collect();
    let slices: Vec<Vec<u8>> = (0..total)
        .map(|_| offline_image_slice(LOOPBACK_IMAGE.len() as u32))
        .collect();
    let index = offline_index_document_for(&slices, &times);
    let mut file = Vec::new();
    for slice in &slices {
        file.extend_from_slice(slice);
    }
    let offline_port = spawn_offline_loopback(index, file).await;
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(250)).await;
    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        peer.port,
        offline_port,
        Duration::from_secs(2),
        OfflinePullTuning {
            report_timeout: Duration::from_millis(380),
            record_timeout: Duration::from_secs(5),
            record_retry_limit: 3,
            collector_queue_limit: 16,
            collector_poll: Duration::from_millis(10),
            collector_retry_limit: 8,
            // Generous work budget: the point is that three continuations
            // are allowed because each one stores bodies.
            continuation_work_limit: 32,
            continuation_no_progress_limit: 2,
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

    let mut frames = vec![protected_c01(
        &session.message_key,
        &offline_count_body(PULL_ACCOUNT, total as u32),
        1,
        session.opaque_dword,
    )];
    for (index, time) in times.iter().enumerate() {
        frames.push(protected_c01(
            &session.message_key,
            &offline_record_body_at(PULL_ACCOUNT, *time, "<图片: a.png>"),
            u16::try_from(index + 2).expect("sequence fits"),
            session.opaque_dword,
        ));
    }

    let feeds = Arc::new(AtomicUsize::new(0));
    let feeder = tokio::spawn({
        let inner = Arc::clone(&inner);
        let frames = frames.clone();
        let feeds = Arc::clone(&feeds);
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            let mut armed = true;
            while tokio::time::Instant::now() < deadline {
                let present = inner
                    .offline
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_some();
                if present && armed {
                    for frame in &frames {
                        inner.tee_to_offline(PULL_ACCOUNT, frame);
                    }
                    feeds.fetch_add(1, Ordering::AcqRel);
                    armed = false;
                } else if !present {
                    armed = true;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    });

    let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
    tokio::time::timeout(Duration::from_secs(15), runner.handle)
        .await
        .expect("the pull loop finishes after all progress continuations")
        .expect("the pull task does not panic");
    feeder.abort();
    let feed_count = feeds.load(Ordering::Acquire);
    assert!(
        feed_count >= 4,
        "the pull needs the initial attempt plus more than two continuations (feeds = {feed_count})"
    );
    assert!(
        feed_count <= 8,
        "progress continuations stay bounded by the work budget"
    );

    assert_eq!(
        peer.served.load(Ordering::Acquire),
        total,
        "every image is served exactly once; stored ones are never refetched"
    );
    assert!(
        peer.max_active.load(Ordering::Acquire) <= MAX_ATTACHMENT_TASKS_PER_SESSION,
        "offline bodies never exceed the session's transfer concurrency"
    );
    assert_eq!(sink.ready.load(Ordering::Acquire), total);
    assert_eq!(sink.ids().len(), total);
    assert_eq!(
        session.attachment_active.load(Ordering::Acquire),
        0,
        "no transfer is left running"
    );
    session.mark_dead();
}

/// A permanently failing body stops after the no-progress budget instead of
/// being retried forever.
#[tokio::test]
async fn a_permanently_failing_offline_image_stops_after_bounded_retries() {
    let total = 2_usize;
    let times: Vec<u32> = (0..total as u32).map(|index| 10 + index).collect();
    let slices: Vec<Vec<u8>> = (0..total)
        .map(|_| offline_image_slice(LOOPBACK_IMAGE.len() as u32))
        .collect();
    let index = offline_index_document_for(&slices, &times);
    let mut file = Vec::new();
    for slice in &slices {
        file.extend_from_slice(slice);
    }
    let offline_port = spawn_offline_loopback(index, file).await;
    // A port with nothing listening: every 8003 transfer fails.
    let dead_port = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a dead port");
        listener.local_addr().expect("dead address").port()
    };
    let no_progress_limit = 2_usize;
    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        dead_port,
        offline_port,
        Duration::from_secs(2),
        OfflinePullTuning {
            report_timeout: Duration::from_millis(200),
            record_timeout: Duration::from_secs(5),
            record_retry_limit: 3,
            collector_queue_limit: 16,
            collector_poll: Duration::from_millis(10),
            collector_retry_limit: 8,
            continuation_work_limit: 32,
            continuation_no_progress_limit: no_progress_limit,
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

    let mut frames = vec![protected_c01(
        &session.message_key,
        &offline_count_body(PULL_ACCOUNT, total as u32),
        1,
        session.opaque_dword,
    )];
    for (index, time) in times.iter().enumerate() {
        frames.push(protected_c01(
            &session.message_key,
            &offline_record_body_at(PULL_ACCOUNT, *time, "<图片: a.png>"),
            u16::try_from(index + 2).expect("sequence fits"),
            session.opaque_dword,
        ));
    }

    let feeds = Arc::new(AtomicUsize::new(0));
    let feeder = tokio::spawn({
        let inner = Arc::clone(&inner);
        let frames = frames.clone();
        let feeds = Arc::clone(&feeds);
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let mut armed = true;
            while tokio::time::Instant::now() < deadline {
                let present = inner
                    .offline
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_some();
                if present && armed {
                    for frame in &frames {
                        inner.tee_to_offline(PULL_ACCOUNT, frame);
                    }
                    feeds.fetch_add(1, Ordering::AcqRel);
                    armed = false;
                } else if !present {
                    armed = true;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    });

    let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
    tokio::time::timeout(Duration::from_secs(10), runner.handle)
        .await
        .expect("a permanently failing batch stops instead of spinning")
        .expect("the pull task does not panic");
    feeder.abort();
    let feed_count = feeds.load(Ordering::Acquire);
    assert_eq!(
        feed_count, no_progress_limit,
        "the pull stops exactly at its no-progress budget"
    );
    assert_eq!(
        sink.ready.load(Ordering::Acquire),
        0,
        "nothing was ever stored"
    );
    assert_eq!(queued_len(&session), 0);
    assert_eq!(
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes,
        0,
        "the failed batch released its reservations"
    );
    assert_eq!(session.attachment_active.load(Ordering::Acquire), 0);
    session.mark_dead();
}

/// A store that succeeded before its announcement was cancelled is
/// re-announced by the continuation instead of staying silent forever.
///
/// The sink holds `attachment_ready` until the test opens its gate. The report
/// budget expires while the store is already persisted and the announcement
/// is in flight, so the batch is cancelled there. The continuation sees the
/// stored image, skips the bytes (one transfer in total) and re-announces it.
#[tokio::test]
async fn a_cancelled_announcement_is_recovered_by_the_continuation() {
    let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
    let times = [10_u32];
    let index = offline_index_document_for(std::slice::from_ref(&slice), &times);
    let offline_port = spawn_offline_loopback(index, slice).await;
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        peer.port,
        offline_port,
        Duration::from_secs(2),
        OfflinePullTuning {
            report_timeout: Duration::from_millis(500),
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
    let sink = Arc::new(PausedSink::new(Arc::clone(&inner.image_coord.store)));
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

    let frames = vec![
        protected_c01(
            &session.message_key,
            &offline_count_body(PULL_ACCOUNT, 1),
            1,
            session.opaque_dword,
        ),
        protected_c01(
            &session.message_key,
            &offline_record_body_at(PULL_ACCOUNT, 10, "<图片: a.png>"),
            2,
            session.opaque_dword,
        ),
    ];
    let feeds = Arc::new(AtomicUsize::new(0));
    let feeder = tokio::spawn({
        let inner = Arc::clone(&inner);
        let feeds = Arc::clone(&feeds);
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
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

    let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
    // Wait until the first announcement is paused, the report budget has
    // cancelled it, and the continuation has installed the collector and
    // reached the recovery announcement for the stored image.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if feeds.load(Ordering::Acquire) >= 2 && sink.entered() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        feeds.load(Ordering::Acquire) >= 2,
        "the continuation re-pulled the records"
    );
    assert!(
        sink.entered() >= 2,
        "the continuation re-announced the stored image"
    );
    assert_eq!(
        sink.announced(),
        0,
        "neither the cancelled announcement nor the paused recovery was delivered yet"
    );
    sink.open();
    tokio::time::timeout(Duration::from_secs(5), runner.handle)
        .await
        .expect("the continuation finishes after recovering the announcement")
        .expect("the pull task does not panic");
    feeder.abort();

    assert!(
        sink.entered() >= 2,
        "the continuation re-announced the stored image"
    );
    assert_eq!(
        sink.announced(),
        1,
        "exactly one announcement reaches a client"
    );
    assert_eq!(sink.ids().len(), 1, "one stored row");
    assert_eq!(
        peer.connections.load(Ordering::Acquire),
        1,
        "the continuation skipped the stored bytes instead of refetching them"
    );
    assert_eq!(peer.served.load(Ordering::Acquire), 1);
    assert_eq!(session.attachment_active.load(Ordering::Acquire), 0);
    session.mark_dead();
}

/// A transient refreshed-row read failure is retried; the announcement is
/// recorded only when it actually succeeds, and the continuation recovers it
/// without refetching the stored image.
#[tokio::test]
async fn a_transient_announcement_failure_recovers_on_the_next_continuation() {
    let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
    let index = offline_index_document_for(std::slice::from_ref(&slice), &[10_u32]);
    let offline_port = spawn_offline_loopback(index, slice).await;
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_tuning(
        Duration::from_millis(50),
        peer.port,
        offline_port,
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
    // Three failed announcements exhaust the first batch, three more (two
    // failing, one succeeding) exhaust the continuation's batch and recover.
    let sink = Arc::new(FlakyReadySink::new(Arc::clone(&inner.image_coord.store), 5));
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

    let frames = vec![
        protected_c01(
            &session.message_key,
            &offline_count_body(PULL_ACCOUNT, 1),
            1,
            session.opaque_dword,
        ),
        protected_c01(
            &session.message_key,
            &offline_record_body_at(PULL_ACCOUNT, 10, "<图片: a.png>"),
            2,
            session.opaque_dword,
        ),
    ];
    let feeds = Arc::new(AtomicUsize::new(0));
    let feeder = tokio::spawn({
        let inner = Arc::clone(&inner);
        let feeds = Arc::clone(&feeds);
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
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

    let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
    tokio::time::timeout(Duration::from_secs(10), runner.handle)
        .await
        .expect("the pull loop continues until the announcement succeeds")
        .expect("the pull task does not panic");
    feeder.abort();

    assert!(
        feeds.load(Ordering::Acquire) >= 2,
        "the announcement failure was retried on a same-session continuation"
    );
    assert_eq!(
        sink.attempts(),
        6,
        "the failed announcements were retried, not recorded as delivered"
    );
    assert_eq!(
        sink.delivered(),
        1,
        "the refreshed row is broadcast exactly once, after it succeeds"
    );
    assert_eq!(sink.ids().len(), 1);
    assert_eq!(
        peer.connections.load(Ordering::Acquire),
        1,
        "recovery never refetches the stored image"
    );
    assert_eq!(peer.served.load(Ordering::Acquire), 1);
    assert_eq!(session.attachment_active.load(Ordering::Acquire), 0);
    session.mark_dead();
}
