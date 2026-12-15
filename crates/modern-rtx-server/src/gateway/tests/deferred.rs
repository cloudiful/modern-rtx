use super::live_images::deferred_transfer;
use super::*;

/// A loopback 8003 peer that accepts a connection, records it and closes
/// without answering. Every fetch attempt therefore fails at the first
/// reply read, which is the shape the retry policy must bound.
struct DeadImagePeer {
    port: u16,
    connections: Arc<AtomicUsize>,
    accepts: Arc<std::sync::Mutex<Vec<tokio::time::Instant>>>,
}

async fn spawn_dead_image_loopback() -> DeadImagePeer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the dead 8003 loopback");
    let port = listener.local_addr().expect("8003 address").port();
    let connections = Arc::new(AtomicUsize::new(0));
    let accepts = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let connections = Arc::clone(&connections);
        let accepts = Arc::clone(&accepts);
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                connections.fetch_add(1, Ordering::AcqRel);
                accepts
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(tokio::time::Instant::now());
                // EOF where the handshake reply belongs.
                drop(stream);
            }
        });
    }
    DeadImagePeer {
        port,
        connections,
        accepts,
    }
}

/// Installs a live, auth-ready session for `acct`.
async fn install_deferred_session(inner: &Inner) -> Arc<LiveSession> {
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
    session
}

fn deferred_backlog_len(inner: &Inner) -> usize {
    let map = inner
        .live_attachments
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    map.get("acct")
        .map(|backlog| backlog.items.len())
        .unwrap_or(0)
}

fn deferred_front(inner: &Inner) -> Option<(u32, u32)> {
    let map = inner
        .live_attachments
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    map.get("acct")
        .and_then(|backlog| backlog.items.front())
        .map(|item| (item.sessions_tried, item.same_session_failures))
}

async fn wait_for_connections(peer: &DeadImagePeer, count: usize) {
    let waited = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if peer.connections.load(Ordering::Acquire) >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "expected at least {count} connections");
}

async fn wait_for_backlog_empty(inner: &Inner) {
    let waited = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if deferred_backlog_len(inner) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "the backlog must drain");
}

async fn wait_for_front(inner: &Inner, expected: (u32, u32)) {
    let waited = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if deferred_front(inner) == Some(expected) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        waited.is_ok(),
        "the descriptor never reached {expected:?}, last {:?}",
        deferred_front(inner)
    );
}

/// Even if two descriptors for the same message are present, an attempt's
/// outcome lands on the descriptor it actually ran on, never on the first
/// one with that message id. Otherwise the attempted descriptor would never
/// reach its cap and the pump would retry it forever.
#[tokio::test]
async fn an_attempt_outcome_lands_on_the_descriptor_that_ran() {
    let inner = resolver_inner();
    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    let make = |queue_id: u64| DeferredLiveAttachment {
        queue_id,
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
    {
        let mut map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.entry("acct".to_string()).or_default();
        backlog.items.push_back(make(1));
        backlog.items.push_back(make(2));
    }

    inner.record_deferred_outcome("acct", 2, 7, false);

    let map = inner
        .live_attachments
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let backlog = &map["acct"];
    assert_eq!(
        (
            backlog.items[0].sessions_tried,
            backlog.items[0].same_session_failures
        ),
        (0, 0),
        "the untouched duplicate keeps its counters"
    );
    assert_eq!(
        (
            backlog.items[1].sessions_tried,
            backlog.items[1].same_session_failures
        ),
        (1, 1),
        "the attempt updated the descriptor it ran on"
    );
}

/// A redelivered chat message returns the stored row and queues the same
/// descriptor again. The backlog must keep one descriptor per message; and
/// even if a duplicate slipped in, its attempt counters must never be
/// applied to a different copy.
#[tokio::test]
async fn a_redelivered_deferred_image_is_kept_once() {
    let peer = spawn_dead_image_loopback().await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;
    let session = install_deferred_session(&inner).await;
    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());

    for _ in 0..3 {
        inner.defer_live_attachments(
            "acct",
            0,
            "127.0.0.1",
            STORED_ROW,
            vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(peer.port),
            )],
            Arc::clone(&sink),
        );
    }

    assert_eq!(
        deferred_backlog_len(&inner),
        1,
        "one message must have at most one pending descriptor"
    );

    // Three attempts on one session, then the descriptor is held without
    // any further connection: no busy retry.
    wait_for_connections(&peer, MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES as usize).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        peer.connections.load(Ordering::Acquire),
        MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES as usize,
        "the same-session cap stops the fetch and nothing retries in a loop"
    );
    assert_eq!(
        deferred_front(&inner),
        Some((1, MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES)),
        "the descriptor recorded its own attempts and is held"
    );

    session.mark_dead();
}

/// Each retry waits for the backoff: consecutive accepts are spaced by at
/// least the configured delay, not issued back to back.
#[tokio::test]
async fn deferred_image_retries_are_spaced_by_the_backoff() {
    let peer = spawn_dead_image_loopback().await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;
    let session = install_deferred_session(&inner).await;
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

    wait_for_connections(&peer, MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES as usize).await;
    let accepts = peer
        .accepts
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    assert!(accepts.len() >= 2, "at least two attempts were made");
    for pair in accepts.windows(2) {
        let gap = pair[1] - pair[0];
        assert!(
            gap >= LIVE_ATTACHMENT_RETRY_BACKOFF.mul_f32(0.75),
            "attempts are spaced by the backoff, observed {gap:?}"
        );
    }
    session.mark_dead();
}

/// The distinct-session budget bounds the total: three attempts on the
/// first session, three on the second, and the third session's first
/// failure spends the budget. The descriptor is then abandoned.
#[tokio::test]
async fn a_deferred_image_is_bounded_by_the_distinct_session_budget() {
    let peer = spawn_dead_image_loopback().await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;

    let first = install_deferred_session(&inner).await;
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

    wait_for_connections(&peer, 3).await;
    wait_for_front(&inner, (1, 3)).await;
    first.mark_dead();

    let second = live_session_fixture("127.0.0.1").await;
    *second
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    inner.slot("acct").await.state.lock().await.session = Some(Arc::clone(&second));

    wait_for_connections(&peer, 6).await;
    wait_for_front(&inner, (2, 3)).await;
    second.mark_dead();

    let third = live_session_fixture("127.0.0.1").await;
    *third
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
        token_kcs: LOOPBACK_TOKEN_KCS,
        token: LOOPBACK_TOKEN.to_vec(),
    });
    inner.slot("acct").await.state.lock().await.session = Some(Arc::clone(&third));

    wait_for_backlog_empty(&inner).await;
    assert_eq!(
        peer.connections.load(Ordering::Acquire),
        7,
        "3 + 3 + the third session's first failure, then the descriptor is abandoned"
    );
    third.mark_dead();
}

/// Cancelling the pump stops further connections and leaves no detached
/// retry behind.
#[tokio::test]
async fn a_cancelled_deferred_pump_stops_retrying() {
    let peer = spawn_dead_image_loopback().await;
    let inner = Arc::new(resolver_inner_with_ports(
        Duration::from_millis(50),
        peer.port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    ));
    insert_stored_row(&inner).await;
    let session = install_deferred_session(&inner).await;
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
    wait_for_connections(&peer, 1).await;

    let cancel = inner
        .live_attachments
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get("acct")
        .and_then(|backlog| backlog.cancel.clone())
        .expect("the pump has a cancel handle");
    cancel.send(true).expect("cancel the pump");

    tokio::time::sleep(Duration::from_millis(600)).await;
    let after_cancel = peer.connections.load(Ordering::Acquire);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        peer.connections.load(Ordering::Acquire),
        after_cancel,
        "a cancelled pump opens no further connection"
    );
    session.mark_dead();
}

/// A descriptor that outlives its lifetime is dropped before it is ever
/// attempted again.
#[tokio::test]
async fn a_deferred_image_expires_after_its_lifetime() {
    let inner = resolver_inner();
    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    let queued_at = tokio::time::Instant::now()
        .checked_sub(LIVE_ATTACHMENT_DEFER_LIFETIME + Duration::from_secs(1))
        .expect("the test instant stays in range");
    {
        let mut map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.entry("acct".to_string()).or_default();
        backlog.items.push_back(DeferredLiveAttachment {
            queue_id: 999,
            message_id: STORED_ROW.to_string(),
            transfers: vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(IMAGE_SERVER_PORT),
            )],
            sink,
            declared_bytes: LOOPBACK_IMAGE.len(),
            queued_at,
            generation: 0,
            host: "127.0.0.1".to_string(),
            sessions_tried: 0,
            same_session_failures: 0,
            last_session: None,
        });
        backlog.bytes = LOOPBACK_IMAGE.len();
    }

    assert!(
        inner.next_deferred("acct", 0, None).is_none(),
        "an expired descriptor is not selected"
    );
    assert_eq!(
        deferred_backlog_len(&inner),
        0,
        "the expired descriptor is dropped from the backlog"
    );
}
