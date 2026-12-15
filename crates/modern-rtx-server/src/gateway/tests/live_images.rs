use super::*;

/// A live image descriptor accepted with a message survives the original
/// session's death and fetches on the replacement session's auth, without
/// any offline replay.
#[tokio::test]
async fn a_live_image_descriptor_is_retried_on_the_replacement_session() {
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;

    let old = live_session_fixture("127.0.0.1").await;
    let replacement = live_session_fixture("127.0.0.1").await;
    *replacement
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let slot = inner.slot("acct").await;
    slot.state.lock().await.session = Some(Arc::clone(&old));

    let sink = Arc::new(RecordingSink::default());
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let transfer = AttachmentTransferMetadata {
        kind: AttachmentKind::Image,
        index: 0,
        pos: 0,
        hash: Vec::new(),
        file_name: "fixture.png".encode_utf16().collect(),
        file_size: LOOPBACK_IMAGE.len() as u32,
        trans_type: 1,
        fseq: 1,
        fid: LOOPBACK_FID.encode_utf16().collect(),
        file_server_ip: std::net::Ipv4Addr::LOCALHOST,
        file_server_port: peer.port,
        fs_domain: Vec::new(),
    };
    inner.defer_live_attachments(
        "acct",
        0,
        "127.0.0.1",
        STORED_ROW,
        vec![("fixture-key".encode_utf16().collect(), transfer)],
        sink_dyn,
    );

    // The original session has no auth record: the descriptor waits.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("image lookup")
            .is_none(),
        "the descriptor waits for a usable session"
    );

    old.mark_dead();
    slot.state.lock().await.session = Some(Arc::clone(&replacement));
    let stored = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        stored.is_ok(),
        "the descriptor fetched on the replacement session"
    );
    assert!(
        sink.ready.load(Ordering::Acquire) >= 1,
        "the replacement session announced the image"
    );
    replacement.mark_dead();
}

pub(super) fn deferred_transfer(port: u16) -> AttachmentTransferMetadata {
    AttachmentTransferMetadata {
        kind: AttachmentKind::Image,
        index: 0,
        pos: 0,
        hash: Vec::new(),
        file_name: "fixture.png".encode_utf16().collect(),
        file_size: LOOPBACK_IMAGE.len() as u32,
        trans_type: 1,
        fseq: 1,
        fid: LOOPBACK_FID.encode_utf16().collect(),
        file_server_ip: std::net::Ipv4Addr::LOCALHOST,
        file_server_port: port,
        fs_domain: Vec::new(),
    }
}

/// A deferred descriptor is never fetched against a different configured
/// host: its per-transfer key belonged to the original binding.
#[tokio::test]
async fn a_deferred_live_image_is_not_fetched_after_the_host_changes() {
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;

    let replacement = live_session_fixture("127.0.0.2").await;
    *replacement
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let slot = inner.slot("acct").await;
    slot.state.lock().await.session = Some(Arc::clone(&replacement));

    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    inner.defer_live_attachments(
        "acct",
        0,
        "127.0.0.1",
        STORED_ROW,
        vec![(
            "fixture-key".encode_utf16().collect(),
            deferred_transfer(peer.port),
        )],
        sink,
    );

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("image lookup")
            .is_none(),
        "a stale key is not sent to the replacement host"
    );
    let empty = {
        let map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get("acct")
            .map(|backlog| backlog.items.is_empty())
            .unwrap_or(true)
    };
    assert!(empty, "the stale descriptor was dropped");
    replacement.mark_dead();
}

/// A deferred fetch obeys the session's shared image-slot budget: it waits
/// while every slot is occupied and proceeds only after one frees.
#[tokio::test]
async fn a_deferred_live_image_waits_for_an_occupied_image_slot() {
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;

    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let slot = inner.slot("acct").await;
    slot.state.lock().await.session = Some(Arc::clone(&session));
    // Occupy every transfer slot, exactly as live transfers would.
    session
        .attachment_active
        .store(MAX_ATTACHMENT_TASKS_PER_SESSION, Ordering::Release);

    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    inner.defer_live_attachments(
        "acct",
        0,
        "127.0.0.1",
        STORED_ROW,
        vec![(
            "fixture-key".encode_utf16().collect(),
            deferred_transfer(peer.port),
        )],
        sink,
    );

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("image lookup")
            .is_none(),
        "the deferred fetch waits for an image slot"
    );

    session.attachment_active.fetch_sub(1, Ordering::AcqRel);
    let stored = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(stored.is_ok(), "the fetch runs once a slot frees");
    session.mark_dead();
}

/// A deferred fetch also obeys the session's shared byte budget, not just
/// its slot count.
#[tokio::test]
async fn a_deferred_live_image_waits_for_the_shared_byte_budget() {
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;

    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let slot = inner.slot("acct").await;
    slot.state.lock().await.session = Some(Arc::clone(&session));
    // All slots free, but the byte budget is already reserved.
    session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .reserved_bytes = MAX_ATTACHMENT_BYTES_PER_SESSION;

    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    inner.defer_live_attachments(
        "acct",
        0,
        "127.0.0.1",
        STORED_ROW,
        vec![(
            "fixture-key".encode_utf16().collect(),
            deferred_transfer(peer.port),
        )],
        sink,
    );

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("image lookup")
            .is_none(),
        "the deferred fetch waits for the byte budget"
    );
    session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .reserved_bytes = 0;

    let stored = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(stored.is_ok(), "the fetch runs once the bytes free");
    session.mark_dead();
}

/// A descriptor that resolves to an already-dead session is skipped without
/// burning an attempt, so the death-subscription race cannot lose it.
#[tokio::test]
async fn a_deferred_live_image_skips_an_already_dead_session() {
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;

    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    session.mark_dead();
    let slot = inner.slot("acct").await;
    slot.state.lock().await.session = Some(Arc::clone(&session));

    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    inner.defer_live_attachments(
        "acct",
        0,
        "127.0.0.1",
        STORED_ROW,
        vec![(
            "fixture-key".encode_utf16().collect(),
            deferred_transfer(peer.port),
        )],
        sink,
    );

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("image lookup")
            .is_none(),
        "a dead session is not used"
    );
    let map = inner
        .live_attachments
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let item = map
        .get("acct")
        .and_then(|backlog| backlog.items.front())
        .expect("the descriptor is retained");
    assert_eq!(
        item.sessions_tried, 0,
        "a skipped dead session is not an attempt"
    );
    assert_eq!(item.same_session_failures, 0);
}

/// A live image whose store succeeded but whose refresh failed is retried
/// in place, without another 8003 download.
#[tokio::test]
async fn a_live_image_announcement_is_retried_without_redownload() {
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;
    let session = live_session_fixture("127.0.0.1").await;
    let sink = Arc::new(FlakyReadySink::new(Arc::clone(&inner.image_coord.store), 2));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();

    let transfer = AttachmentTransferMetadata {
        kind: AttachmentKind::Image,
        index: 0,
        pos: 0,
        hash: Vec::new(),
        file_name: "fixture.png".encode_utf16().collect(),
        file_size: LOOPBACK_IMAGE.len() as u32,
        trans_type: 1,
        fseq: 1,
        fid: LOOPBACK_FID.encode_utf16().collect(),
        file_server_ip: std::net::Ipv4Addr::LOCALHOST,
        file_server_port: peer.port,
        fs_domain: Vec::new(),
    };
    let stored = inner
        .image_coord
        .fetch_live(
            "acct".to_string(),
            STORED_ROW.to_string(),
            sink_dyn,
            vec![("fixture-key".encode_utf16().collect(), transfer)],
            "127.0.0.1",
            LOOPBACK_TOKEN.to_vec(),
            LOOPBACK_TOKEN_KCS,
            None,
            &session,
        )
        .await;

    assert!(stored, "the image is stored after the announcement retries");
    assert_eq!(
        sink.attempts(),
        3,
        "the refresh is retried a bounded number of times"
    );
    assert_eq!(sink.delivered(), 1, "the refresh is published once");
    assert_eq!(
        peer.connections.load(Ordering::Acquire),
        1,
        "retries never download the stored image again"
    );
    assert_eq!(peer.served.load(Ordering::Acquire), 1);
    session.mark_dead();
}

/// The 8003 handshake challenge is the live session's `0x0400` first
/// `BE32`, never a constant: a replacement session's fetch carries its own
/// value.
#[tokio::test]
async fn a_live_image_handshake_carries_the_sessions_opaque_dword() {
    use modern_rtx_legacy_protocol::image_service::IMAGE_HANDSHAKE_COMMAND;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind challenge loopback");
    let port = listener.local_addr().expect("address").port();
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                return;
            };
            let Some(handshake) = read_packet(&mut stream).await else {
                return;
            };
            let body = &handshake[13..handshake.len() - 1];
            let token_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
            let (challenge_at, challenge_len) = {
                let at = 2 + token_len;
                (
                    at,
                    usize::from(u16::from_be_bytes([body[at], body[at + 1]])),
                )
            };
            let opened = modern_rtx_legacy_protocol::info_server::symmetry::decrypt2(
                &body[challenge_at + 2..challenge_at + 2 + challenge_len],
                &LOOPBACK_TOKEN_KCS,
            )
            .expect("open the challenge");
            let x = u32::from_be_bytes([opened[4], opened[5], opened[6], opened[7]]);
            let _ = seen_tx.send(x);
            // A plaintext status refusal ends the fetch before `cmd 4`.
            let _ = write_packet(
                &mut stream,
                IMAGE_HANDSHAKE_COMMAND,
                &(-1_i32).to_be_bytes(),
            )
            .await;
        }
    });

    for x in [0x1020_3040_u32, 0x5060_7080] {
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        let session = live_session_fixture_opaque("127.0.0.1", x).await;
        let transfer = AttachmentTransferMetadata {
            kind: AttachmentKind::Image,
            index: 0,
            pos: 0,
            hash: Vec::new(),
            file_name: "fixture.png".encode_utf16().collect(),
            file_size: LOOPBACK_IMAGE.len() as u32,
            trans_type: 1,
            fseq: 1,
            fid: LOOPBACK_FID.encode_utf16().collect(),
            file_server_ip: std::net::Ipv4Addr::LOCALHOST,
            file_server_port: port,
            fs_domain: Vec::new(),
        };
        let stored = inner
            .image_coord
            .fetch_live(
                "acct".to_string(),
                STORED_ROW.to_string(),
                Arc::new(RecordingSink::default()),
                vec![("fixture-key".encode_utf16().collect(), transfer)],
                "127.0.0.1",
                LOOPBACK_TOKEN.to_vec(),
                LOOPBACK_TOKEN_KCS,
                None,
                &session,
            )
            .await;
        assert!(!stored, "a plaintext refusal stores nothing");
        assert_eq!(
            seen_rx.recv_timeout(Duration::from_secs(5)),
            Ok(x),
            "the handshake must carry this session's opaque dword"
        );
        session.mark_dead();
    }
}

/// A cancelled session stops the announcement retries instead of running
/// out the whole budget.
#[tokio::test]
async fn a_cancelled_live_announcement_retry_stops() {
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;
    let session = live_session_fixture("127.0.0.1").await;
    let sink = Arc::new(FlakyReadySink::new(
        Arc::clone(&inner.image_coord.store),
        100,
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let transfer = AttachmentTransferMetadata {
        kind: AttachmentKind::Image,
        index: 0,
        pos: 0,
        hash: Vec::new(),
        file_name: "fixture.png".encode_utf16().collect(),
        file_size: LOOPBACK_IMAGE.len() as u32,
        trans_type: 1,
        fseq: 1,
        fid: LOOPBACK_FID.encode_utf16().collect(),
        file_server_ip: std::net::Ipv4Addr::LOCALHOST,
        file_server_port: peer.port,
        fs_domain: Vec::new(),
    };
    let coordinator = Arc::clone(&inner.image_coord);
    let session_for_task = Arc::clone(&session);
    let handle = tokio::spawn(async move {
        coordinator
            .fetch_live(
                "acct".to_string(),
                STORED_ROW.to_string(),
                sink_dyn,
                vec![("fixture-key".encode_utf16().collect(), transfer)],
                "127.0.0.1",
                LOOPBACK_TOKEN.to_vec(),
                LOOPBACK_TOKEN_KCS,
                None,
                &session_for_task,
            )
            .await
    });
    for _ in 0..200 {
        if sink.attempts() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    session.mark_dead();
    let stored = tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("cancellation stops the announcement retries promptly")
        .expect("the fetch task joins");
    assert!(!stored, "the announcement did not succeed");
    assert!(
        sink.attempts() < MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS as usize,
        "cancellation stops the retry loop before its budget is exhausted"
    );
    assert_eq!(peer.connections.load(Ordering::Acquire), 1);
}

/// A deferred image exhausted on the current session does not block a later
/// one: the pump rotates past it and fetches the next runnable descriptor.
#[tokio::test]
async fn a_deferred_image_rotates_past_one_exhausted_on_the_current_session() {
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;

    let session = live_session_fixture("127.0.0.1").await;
    *session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let slot = inner.slot("acct").await;
    slot.state.lock().await.session = Some(Arc::clone(&session));

    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    {
        let mut map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.entry("acct".to_string()).or_default();
        backlog.items.push_back(DeferredLiveAttachment {
            queue_id: 200,
            message_id: "exhausted-id".to_string(),
            transfers: Vec::new(),
            sink: Arc::clone(&sink),
            declared_bytes: 0,
            queued_at: tokio::time::Instant::now(),
            generation: 0,
            host: "127.0.0.1".to_string(),
            sessions_tried: 1,
            same_session_failures: MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES,
            last_session: Some(session.id),
        });
        backlog.items.push_back(DeferredLiveAttachment {
            queue_id: 201,
            message_id: STORED_ROW.to_string(),
            transfers: vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(peer.port),
            )],
            sink: Arc::clone(&sink),
            declared_bytes: LOOPBACK_IMAGE.len(),
            queued_at: tokio::time::Instant::now(),
            generation: 0,
            host: "127.0.0.1".to_string(),
            sessions_tried: 0,
            same_session_failures: 0,
            last_session: None,
        });
        backlog.bytes = LOOPBACK_IMAGE.len();
        let (cancel, cancel_rx) = watch::channel(false);
        backlog.cancel = Some(cancel);
        backlog.join = Some(inner.spawn_live_attachment_pump("acct".to_string(), cancel_rx));
    }

    let stored = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        stored.is_ok(),
        "the later descriptor runs past an exhausted one"
    );
    let ids: Vec<String> = inner
        .live_attachments
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get("acct")
        .map(|backlog| {
            backlog
                .items
                .iter()
                .map(|item| item.message_id.clone())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        ids,
        vec!["exhausted-id".to_string()],
        "the exhausted descriptor is retained for a replacement"
    );
    session.mark_dead();
}

/// A pump that snapshotted generation 0 must not delete a backlog that a
/// rebind installed at generation 1 between the snapshot and the selection.
#[tokio::test]
async fn a_stale_deferred_pump_snapshot_keeps_a_newer_generation_backlog() {
    let inner = Arc::new(resolver_inner());
    let session = live_session_fixture("127.0.0.1").await;
    {
        let mut map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.entry("acct".to_string()).or_default();
        for (id, sessions_tried) in [
            ("new", 0_u32),
            ("spent", MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS),
        ] {
            backlog.items.push_back(DeferredLiveAttachment {
                queue_id: if id == "new" { 300 } else { 301 },
                message_id: id.to_string(),
                transfers: Vec::new(),
                sink: Arc::new(RecordingSink::default()),
                declared_bytes: 0,
                queued_at: tokio::time::Instant::now(),
                generation: 1,
                host: "127.0.0.1".to_string(),
                sessions_tried,
                same_session_failures: 0,
                last_session: None,
            });
        }
    }

    // The stale snapshot (generation 0) may neither select nor delete the
    // newer generation's descriptors, even the one whose budget is spent.
    assert!(inner.next_deferred("acct", 0, Some(&session)).is_none());
    let ids: Vec<String> = inner
        .live_attachments
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get("acct")
        .map(|backlog| {
            backlog
                .items
                .iter()
                .map(|item| item.message_id.clone())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        ids,
        vec!["new".to_string(), "spent".to_string()],
        "a stale snapshot never deletes a newer generation's backlog"
    );

    // The current snapshot selects the live descriptor and only then
    // discards the spent one of its own generation.
    let chosen = inner
        .next_deferred("acct", 1, Some(&session))
        .expect("the current generation selects its descriptor");
    assert_eq!(chosen.message_id, "new");
    let ids: Vec<String> = inner
        .live_attachments
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get("acct")
        .map(|backlog| {
            backlog
                .items
                .iter()
                .map(|item| item.message_id.clone())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(ids, vec!["new".to_string()]);
}

/// Deferred-image attempts count distinct sessions, so repeated failures on
/// one session do not burn the replacement budget, while both are bounded.
#[tokio::test]
async fn deferred_image_attempts_separate_same_session_failures() {
    let inner = Arc::new(resolver_inner());
    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    let insert = |inner: &Arc<Inner>| {
        let item = DeferredLiveAttachment {
            queue_id: 400,
            message_id: STORED_ROW.to_string(),
            transfers: Vec::new(),
            sink: Arc::clone(&sink),
            declared_bytes: 0,
            queued_at: tokio::time::Instant::now(),
            generation: 0,
            host: "127.0.0.1".to_string(),
            sessions_tried: 0,
            same_session_failures: 0,
            last_session: None,
        };
        let mut map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.entry("acct".to_string()).or_default();
        backlog.items.clear();
        backlog.items.push_back(item);
        backlog.bytes = 0;
    };

    insert(&inner);
    for _ in 0..MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES {
        inner.record_deferred_outcome("acct", 400, 7, false);
    }
    {
        let map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let item = &map["acct"].items[0];
        assert_eq!(item.sessions_tried, 1, "one distinct session tried");
        assert_eq!(
            item.same_session_failures, MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES,
            "this session's retries are spent"
        );
        assert_eq!(
            map["acct"].items.len(),
            1,
            "the descriptor is retained for a replacement session"
        );
    }
    // A replacement session starts the same-session counter over and
    // consumes one distinct-session attempt.
    inner.record_deferred_outcome("acct", 400, 8, false);
    {
        let map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let item = &map["acct"].items[0];
        assert_eq!(item.sessions_tried, 2);
        assert_eq!(item.same_session_failures, 1);
    }

    insert(&inner);
    for session_id in [1_u64, 2, 3] {
        inner.record_deferred_outcome("acct", 400, session_id, false);
    }
    {
        let map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(
            map["acct"].items.is_empty(),
            "three distinct sessions spend the replacement budget"
        );
    }
}

/// A descriptor that exhausted its retries on one session is kept, not
/// dropped, and is fetched by the next replacement session.
#[tokio::test]
async fn a_deferred_image_waits_for_a_replacement_after_same_session_exhaustion() {
    let peer = spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;

    let first = live_session_fixture("127.0.0.1").await;
    *first
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let replacement = live_session_fixture("127.0.0.1").await;
    *replacement
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    let slot = inner.slot("acct").await;
    slot.state.lock().await.session = Some(Arc::clone(&first));

    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    {
        let mut map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.entry("acct".to_string()).or_default();
        backlog.items.push_back(DeferredLiveAttachment {
            queue_id: 500,
            message_id: STORED_ROW.to_string(),
            transfers: vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(peer.port),
            )],
            sink: Arc::clone(&sink),
            declared_bytes: LOOPBACK_IMAGE.len(),
            queued_at: tokio::time::Instant::now(),
            generation: 0,
            host: "127.0.0.1".to_string(),
            sessions_tried: 1,
            same_session_failures: MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES,
            last_session: Some(first.id),
        });
        backlog.bytes = LOOPBACK_IMAGE.len();
        let (cancel, cancel_rx) = watch::channel(false);
        backlog.cancel = Some(cancel);
        backlog.join = Some(inner.spawn_live_attachment_pump("acct".to_string(), cancel_rx));
    }

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("image lookup")
            .is_none(),
        "the exhausted session is not retried"
    );
    assert!(
        inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get("acct")
            .is_some(),
        "the descriptor is retained"
    );

    first.mark_dead();
    slot.state.lock().await.session = Some(Arc::clone(&replacement));
    let stored = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        stored.is_ok(),
        "the replacement session fetches the retained descriptor"
    );
    replacement.mark_dead();
}
