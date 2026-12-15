use super::*;

#[tokio::test]
async fn an_attachment_queued_before_the_auth_record_starts_when_it_arrives() {
    let inner = resolver_inner();
    let session = live_session_fixture("127.0.0.1").await;

    let _ = inner.image_coord.enqueue(&session, queued_attachment(128));
    assert_eq!(
        queued_len(&session),
        1,
        "the transfer waits for the auth record"
    );

    // A real `0x0803` reply: `00 | TokenKcs[16] | len | Token`, protected
    // with the session's message key.
    let mut plaintext = vec![0_u8];
    plaintext.extend_from_slice(&[0x11_u8; 16]);
    plaintext.push(3);
    plaintext.extend_from_slice(&[1, 2, 3]);
    let body = modern_rtx_legacy_protocol::info_server::symmetry::encrypt2(
        &plaintext,
        session.message_key.as_bytes(),
        [0_u8; 8],
    );
    let frame = encode(
        &FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: AUTH_RECORD_COMMAND,
            sequence: 1,
            opaque: 0,
        },
        &body,
    )
    .expect("frame the auth record");
    inner.handle_auth_record(&session, &frame);

    assert!(
        session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some(),
        "the reply must store the record"
    );
    assert!(
        wait_idle(&session).await,
        "the queued transfer must start and leave the queue"
    );
}

#[tokio::test]
async fn the_default_auth_record_request_is_the_observed_empty_body() {
    let inner = Arc::new(resolver_inner());
    let (session, mut peer) = live_session_fixture_with_peer("127.0.0.1").await;

    let request = tokio::spawn({
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        async move {
            inner
                .request_auth_record(&session, None, Duration::from_millis(100))
                .await
        }
    });

    let wire = read_packet(&mut peer).await.expect("auth-record request");
    let decoded = decode(&wire, 8192).expect("decode the request");
    assert_eq!(decoded.header.type_word, AUTH_RECORD_COMMAND);
    assert_eq!(
        decoded.body.len(),
        16,
        "the observed request is the minimum envelope"
    );
    let opened = modern_rtx_legacy_protocol::protection::unprotect_level(
        ProtectionLevel::Level2,
        decoded.body,
        Some(&session.message_key),
        0,
    )
    .expect("open the request");
    assert!(opened.is_empty(), "the observed request carries no word");

    let fetch = request.await.expect("request task").expect("fetch");
    assert_eq!(fetch.word, None);
    assert_eq!(fetch.plaintext_bytes, 0);
    assert_eq!(fetch.reply_bytes, None);
}

#[tokio::test]
async fn a_burst_is_bounded_by_the_per_session_queue_and_byte_budget() {
    let inner = resolver_inner();
    let session = live_session_fixture("127.0.0.1").await;

    for _ in 0..(MAX_ATTACHMENT_QUEUE_PER_SESSION + 4) {
        let _ = inner.image_coord.enqueue(&session, queued_attachment(1));
    }
    assert_eq!(
        queued_len(&session),
        MAX_ATTACHMENT_QUEUE_PER_SESSION,
        "the queue is bounded"
    );

    let other = live_session_fixture("127.0.0.1").await;
    let _ = inner.image_coord.enqueue(
        &other,
        queued_attachment(MAX_ATTACHMENT_BYTES_PER_SESSION + 1),
    );
    assert_eq!(
        queued_len(&other),
        0,
        "one transfer over the byte budget is dropped"
    );
}

#[tokio::test]
async fn a_batch_larger_than_the_queue_and_slot_capacity_is_queued_without_loss() {
    let inner = resolver_inner();
    let session = live_session_fixture("127.0.0.1").await;
    let total = MAX_ATTACHMENT_QUEUE_PER_SESSION + MAX_ATTACHMENT_TASKS_PER_SESSION + 3;

    let consumer = {
        let session = Arc::clone(&session);
        tokio::spawn(async move {
            let mut seen = Vec::new();
            while seen.len() < total {
                let next = {
                    let mut queue = session
                        .attachment_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    queue.items.pop_front()
                };
                if let Some(item) = next {
                    let mut queue = session
                        .attachment_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    queue.reserved_bytes = queue.reserved_bytes.saturating_sub(item.declared_bytes);
                    seen.push(item.message_id);
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            seen
        })
    };

    let producer = tokio::time::timeout(Duration::from_secs(10), async {
        for index in 0..total {
            let queued = QueuedAttachment {
                account: "fixture-account".to_string(),
                message_id: format!("offline-{index}"),
                sink: Arc::new(RecordingSink::default()),
                declared_bytes: 1,
                queued_at: tokio::time::Instant::now(),
                completion: None,
                batch: None,
                queue_attempts: 0,
                kind: QueuedKind::Live(Vec::new()),
            };
            assert!(
                inner.image_coord.enqueue_waiting(&session, queued).await,
                "an offline body must wait for a slot, never be dropped"
            );
        }
    })
    .await;
    assert!(producer.is_ok(), "the batch must not stall forever");

    let seen = consumer.await.expect("consumer");
    assert_eq!(
        seen.len(),
        total,
        "every body of a batch larger than the queue is queued exactly once"
    );
    let unique: std::collections::BTreeSet<&String> = seen.iter().collect();
    assert_eq!(unique.len(), total, "no body is queued twice");
}

#[tokio::test]
async fn logout_cancels_queued_and_running_image_transfers() {
    let inner = resolver_inner();
    let session = live_session_fixture("127.0.0.1").await;

    let _ = inner.image_coord.enqueue(&session, queued_attachment(128));
    assert_eq!(queued_len(&session), 1);

    // `mark_dead` is the path logout and a replaced binding use.
    session.mark_dead();

    assert!(session.attachments_cancelled());
    assert_eq!(queued_len(&session), 0, "queued transfers are dropped");
    assert_eq!(
        session.attachment_active.load(Ordering::Acquire),
        0,
        "no transfer survives logout"
    );

    // A late auth record must not revive a cancelled session.
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: [0_u8; 16],
        token: vec![1, 2, 3],
    });
    inner.image_coord.start_ready(&session);
    assert_eq!(queued_len(&session), 0);
}

#[tokio::test]
async fn an_enqueue_after_cancellation_does_not_resurrect_the_queue() {
    let inner = resolver_inner();
    let session = live_session_fixture("127.0.0.1").await;

    // Cancellation happens before enqueue, so the under-lock recheck is the
    // only thing that can keep the transfer (and its key) out of the queue.
    session.mark_dead();
    let _ = inner.image_coord.enqueue(&session, queued_attachment(128));

    assert!(session.attachments_cancelled());
    assert_eq!(queued_len(&session), 0);
    let reserved = session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .reserved_bytes;
    assert_eq!(reserved, 0);
}

#[tokio::test]
async fn an_idle_queue_expires_without_auth_or_events() {
    let inner = resolver_inner_with(Duration::from_millis(20), IMAGE_SERVER_PORT);
    let session = live_session_fixture("127.0.0.1").await;

    let _ = inner.image_coord.enqueue(&session, queued_attachment(128));
    assert_eq!(queued_len(&session), 1, "the transfer is queued");

    // No auth record, no event: only the watchdog can drop it.
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(queued_len(&session), 0, "the idle queue expires itself");
    let reserved = session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .reserved_bytes;
    assert_eq!(reserved, 0);
}

#[tokio::test]
async fn a_finishing_expiry_owner_cannot_clear_a_new_owner() {
    let session = live_session_fixture("127.0.0.1").await;

    // Owner A releases an empty queue.
    session.image_expiry.store(1, Ordering::Release);
    finish_expiry(&session, 1);
    assert_eq!(session.image_expiry.load(Ordering::Acquire), 0);

    // Owner B arms while A's finalisation is still in flight.
    session.image_expiry.store(2, Ordering::Release);
    assert_eq!(
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .items
            .len(),
        0
    );
    finish_expiry(&session, 1);

    assert_eq!(
        session.image_expiry.load(Ordering::Acquire),
        2,
        "a stale owner must not disarm the new watchdog"
    );

    finish_expiry(&session, 2);
    assert_eq!(session.image_expiry.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn a_stalled_loopback_transfer_is_cancelled_and_active_is_bounded() {
    use std::net::Ipv4Addr;

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind stalled peer");
    let port = listener.local_addr().expect("peer address").port();
    let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::unbounded_channel();
    let acceptor = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            if accepted_tx.send(stream).is_err() {
                break;
            }
        }
    });

    let inner = resolver_inner_with(IMAGE_QUEUE_TIMEOUT, port);
    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: [0_u8; 16],
        token: vec![1, 2, 3],
    });

    for index in 0..(MAX_ATTACHMENT_TASKS_PER_SESSION + 2) {
        let _ = inner
            .image_coord
            .enqueue(&session, queued_transfer(port, &format!("stalled-{index}")));
    }

    // Both running transfers must actually reach the peer and write their
    // 8003 handshake before the "no third connection" check is meaningful.
    let mut peers = Vec::new();
    for _ in 0..MAX_ATTACHMENT_TASKS_PER_SESSION {
        let mut stream = tokio::time::timeout(Duration::from_secs(2), accepted_rx.recv())
            .await
            .expect("a stalled peer connection")
            .expect("the accept channel is open");
        let frame = tokio::time::timeout(Duration::from_secs(2), read_peer_frame(&mut stream))
            .await
            .expect("a handshake frame");
        assert!(
            frame.len() > 13,
            "the running transfer writes a complete handshake frame"
        );
        peers.push(stream);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), accepted_rx.recv())
            .await
            .is_err(),
        "the active limit must prevent a third connection while both are stalled"
    );

    let mut reached = false;
    for _ in 0..200 {
        if session.attachment_active.load(Ordering::Acquire) == MAX_ATTACHMENT_TASKS_PER_SESSION
            && queued_len(&session) == 2
        {
            reached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        reached,
        "active={} queued={}",
        session.attachment_active.load(Ordering::Acquire),
        queued_len(&session)
    );

    session.mark_dead();

    let mut stopped = false;
    for _ in 0..200 {
        if session.attachment_active.load(Ordering::Acquire) == 0 && queued_len(&session) == 0 {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        stopped,
        "a logout must abandon the stalled transfers: active={} queued={}",
        session.attachment_active.load(Ordering::Acquire),
        queued_len(&session)
    );

    use tokio::io::AsyncReadExt;
    for mut peer in peers {
        let mut byte = [0_u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut byte))
            .await
            .expect("the cancelled transfer closes its socket")
            .expect("the peer socket is readable");
        assert_eq!(read, 0, "each stalled socket must close on cancellation");
    }

    acceptor.abort();
}
