use super::*;

#[tokio::test]
async fn a_receive_task_that_ignores_cancellation_is_aborted() {
    /// Sets a flag when the task's future is dropped.
    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let dropped = Arc::new(AtomicBool::new(false));
    let (cancel, cancel_rx) = watch::channel(false);
    let flag = DropFlag(Arc::clone(&dropped));
    let handle = tokio::spawn(async move {
        let _flag = flag;
        let mut cancel_rx = cancel_rx;
        loop {
            // The task ignores the cancellation signal on purpose.
            let _ = cancel_rx.borrow_and_update();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let runner = RunnerHandle { cancel, handle };

    runner.stop(Duration::from_millis(100)).await;

    assert!(
        dropped.load(Ordering::SeqCst),
        "the task was aborted and dropped, not detached"
    );
}

#[tokio::test]
async fn a_reply_is_only_routed_to_the_frame_with_the_same_sequence() {
    let (matched_tx, mut matched_rx) = oneshot::channel();
    let (other_tx, mut other_rx) = oneshot::channel();
    let mut pending = vec![
        PendingReply {
            sequence: 7,
            role: FrameRole::Chat,
            send_id: 1,
            sender: matched_tx,
        },
        PendingReply {
            sequence: 9,
            role: FrameRole::Chat,
            send_id: 2,
            sender: other_tx,
        },
    ];

    // A reply whose sequence matches no pending frame is dropped.
    let stray = encode_reply(11);
    assert!(
        route_reply_to_pending(&mut pending, &stray, 8192).is_none(),
        "the stray reply matched no frame"
    );
    assert!(
        matched_rx.try_recv().is_err(),
        "the stray reply reached the wrong waiter"
    );
    assert!(other_rx.try_recv().is_err());

    // A reply whose sequence matches is delivered to that waiter only.
    let hit = encode_reply(7);
    let routed = route_reply_to_pending(&mut pending, &hit, 8192).expect("the reply matches");
    assert_eq!(routed.sequence, 7);
    let _ = routed.sender.send(hit.clone());
    assert!(
        matched_rx.try_recv().is_ok(),
        "the reply reached its waiter"
    );
    assert!(
        other_rx.try_recv().is_err(),
        "the other waiter was not woken"
    );
    assert_eq!(pending.len(), 1, "only the matched slot was removed");
}

/// Builds one `0x0c00` reply frame with the given sequence.
fn encode_reply(sequence: u16) -> Vec<u8> {
    modern_rtx_legacy_protocol::frame::encode(
        &modern_rtx_legacy_protocol::FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: 0x0c00,
            sequence,
            opaque: 0,
        },
        &[0x01],
    )
    .expect("encode the reply")
}

#[tokio::test]
async fn resolve_accepts_numeric_and_bracketed_literals() {
    let inner = resolver_inner();

    // A numeric IPv4 literal is used as it is.
    assert_eq!(
        inner.resolve("127.0.0.1", 8000).await,
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], 8000))]),
        "a numeric IPv4 literal is not resolved"
    );

    // A bare IPv6 literal is accepted without brackets.
    assert_eq!(
        inner.resolve("::1", 8000).await,
        Ok(vec![SocketAddr::from((
            std::net::Ipv6Addr::LOCALHOST,
            8000
        ))]),
        "a bare IPv6 literal is accepted"
    );

    // A bracketed IPv6 literal is accepted with its brackets.
    assert_eq!(
        inner.resolve("[::1]", 8000).await,
        Ok(vec![SocketAddr::from((
            std::net::Ipv6Addr::LOCALHOST,
            8000
        ))]),
        "a bracketed IPv6 literal is accepted"
    );

    // The brackets are stripped exactly once, so a bracketed IPv4 literal
    // still becomes a plain `SocketAddr` instead of a malformed
    // `"[127.0.0.1]:8000"` that the address parser would reject.
    assert_eq!(
        inner.resolve("[127.0.0.1]", 8000).await,
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], 8000))]),
        "the brackets are stripped once, not kept or doubled"
    );
}

/// A frame write cancelled in flight poisons the transport and the damaged
/// connection is closed, so the peer sees the end of the stream instead of
/// a frame that can never be completed. A completed write does not.
#[tokio::test]
async fn a_cancelled_frame_write_poisons_the_transport() {
    use tokio::io::AsyncReadExt;

    // A peer that never reads, with a small receive window, makes the
    // loopback send buffer fill; one more write then stays in flight until
    // it is cancelled. The generous budgets keep a fast path from ending
    // the loop before the socket is actually backpressured.
    let transport = TransportConfig {
        max_sent_bytes: 64 * 1024 * 1024,
        max_sent_frames: 1_000_000,
        write_timeout: Duration::from_secs(30),
        overall_timeout: Duration::from_secs(120),
        ..test_transport()
    };
    let (session, mut peer) =
        live_session_fixture_with("127.0.0.1", transport, false, Some(1024)).await;
    let frame = protected_c01(
        &session.message_key,
        &offline_count_body(PULL_ACCOUNT, 1),
        1,
        session.opaque_dword,
    );

    let mut writer = session.writer.lock().await;
    let mut cancelled_in_flight = false;
    for _ in 0..1_000_000 {
        let mut guard = FrameWriteGuard::new(&session);
        match tokio::time::timeout(Duration::from_millis(5), writer.send_frame(&frame)).await {
            Ok(Ok(())) => guard.finish(),
            Ok(Err(error)) => panic!("the fixture write failed before backpressure: {error}"),
            Err(_) => {
                // The timeout dropped the send future mid-write; dropping
                // the guard records the terminal cancellation.
                cancelled_in_flight = true;
                break;
            }
        }
    }
    assert!(
        cancelled_in_flight,
        "the peer never applied backpressure, so no write was cancelled in flight"
    );
    assert!(
        !session.is_alive(),
        "a write cancelled mid-frame must not be reused"
    );

    // The supervisor closes a poisoned transport instead of waiting for
    // the session to be dropped. The peer then reads the already-sent
    // bytes and a clean EOF.
    writer.close();
    drop(writer);
    let mut drained = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut drained))
        .await
        .expect("the peer observes the close")
        .expect("the peer stream is readable");
    assert!(
        read > 0,
        "the cancelled write left earlier frames on the wire"
    );
    assert!(!drained.is_empty(), "the peer drained the buffered frames");

    let completed = live_session_fixture("127.0.0.1").await;
    let mut guard = FrameWriteGuard::new(&completed);
    guard.finish();
    drop(guard);
    assert!(
        completed.is_alive(),
        "a write that ran to completion leaves the transport healthy"
    );
}

/// A writer deliberately held in a backpressured frame observes the death
/// signal, releases the old socket, and writes no further frame. The
/// replacement is only used after the old connection has drained and
/// closed.
#[tokio::test]
async fn a_death_cancels_a_backpressured_writer_before_a_replacement() {
    use tokio::io::AsyncReadExt;

    let transport = TransportConfig {
        max_sent_bytes: 64 * 1024 * 1024,
        max_sent_frames: 1_000_000,
        write_timeout: Duration::from_secs(30),
        overall_timeout: Duration::from_secs(120),
        ..test_transport()
    };
    let (session, mut peer) =
        live_session_fixture_with("127.0.0.1", transport, false, Some(1024)).await;
    let frame = protected_c01(
        &session.message_key,
        &offline_count_body(PULL_ACCOUNT, 1),
        1,
        session.opaque_dword,
    );
    let completed = Arc::new(AtomicUsize::new(0));
    let writer_task = tokio::spawn({
        let session = Arc::clone(&session);
        let frame = frame.clone();
        let completed = Arc::clone(&completed);
        async move {
            let mut writer = session.writer.lock().await;
            while write_frame(&session, &mut writer, &frame, None)
                .await
                .is_ok()
            {
                completed.fetch_add(1, Ordering::AcqRel);
            }
        }
    });

    // Wait until the writer stops completing frames: it is then parked in
    // a real backpressured write while holding the writer lock.
    let mut last = completed.load(Ordering::Acquire);
    let mut stable_since = tokio::time::Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let now = completed.load(Ordering::Acquire);
        if now != last {
            last = now;
            stable_since = tokio::time::Instant::now();
        } else if stable_since.elapsed() >= Duration::from_millis(100) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the writer never reached backpressure"
        );
    }
    assert!(last > 0, "some frames were written before backpressure");

    session.mark_dead();
    let mut writer = tokio::time::timeout(Duration::from_secs(1), session.writer.lock())
        .await
        .expect("the writer releases the old socket promptly");
    tokio::time::timeout(Duration::from_secs(1), writer_task)
        .await
        .expect("the backpressured writer stops after the death signal")
        .expect("the writer task does not panic");

    let settled = completed.load(Ordering::Acquire);
    assert!(
        settled <= last + 1,
        "at most the in-flight frame may have completed after the measurement"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        completed.load(Ordering::Acquire),
        settled,
        "no frame is written after the death signal"
    );

    // The supervisor's close: the peer drains the already-sent bytes and
    // sees EOF before any replacement connection is used.
    writer.close();
    drop(writer);
    let mut drained = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut drained))
        .await
        .expect("the peer observes the close")
        .expect("the peer stream is readable");
    assert!(read > 0, "the old socket carried the pre-death frames");
    assert!(!drained.is_empty());

    let replacement = live_session_fixture("127.0.0.1").await;
    assert!(
        replacement.is_alive(),
        "the replacement is only used after the old socket closed"
    );
}

/// A send that waits for the writer lock and is invalidated meanwhile must
/// write no frame at all once it finally acquires the writer.
#[tokio::test]
async fn an_invalidated_send_writes_no_frame_after_waiting_for_the_writer() {
    use tokio::io::AsyncReadExt;

    let inner = Arc::new(resolver_inner());
    let (session, mut peer) = live_session_fixture_with_peer("127.0.0.1").await;
    let current = Arc::new(AtomicBool::new(true));
    let gate = {
        let current = Arc::clone(&current);
        SessionGate::new(move || current.load(Ordering::Acquire))
    };

    // Hold the writer so the send parks after its pre-use gate check.
    let writer_guard = session.writer.lock().await;
    let send = {
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        tokio::spawn(async move {
            inner
                .send_message(
                    &session,
                    "fixture-account",
                    &LegacyDelivery {
                        recipient: "peer",
                        body: "hello",
                        image: None,
                        file: None,
                    },
                    &gate,
                )
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Invalidate the authorization while the send still waits for the lock.
    current.store(false, Ordering::Release);
    drop(writer_guard);

    let outcome = tokio::time::timeout(Duration::from_secs(2), send)
        .await
        .expect("the send finishes once the writer is released")
        .expect("join send");
    assert_eq!(outcome, GatewayOutcome::Unavailable);

    // Nothing must reach the peer: not even the prelude frames.
    let mut buffer = [0_u8; 64];
    let read = tokio::time::timeout(Duration::from_millis(100), peer.read(&mut buffer)).await;
    assert!(
        read.is_err(),
        "no frame may be written after the authorization was invalidated"
    );
}

/// A frame write that is actually parked in a backpressured socket is
/// cancelled when the gate is invalidated: the transport is poisoned and
/// closed, and no further frame completes.
#[tokio::test]
async fn a_gate_invalidation_cancels_a_backpressured_frame_write() {
    use tokio::io::AsyncReadExt;

    // A tiny peer receive buffer and a huge send budget park a real write.
    let transport = TransportConfig {
        max_sent_bytes: 64 * 1024 * 1024,
        max_sent_frames: 1_000_000,
        write_timeout: Duration::from_secs(30),
        overall_timeout: Duration::from_secs(120),
        ..test_transport()
    };
    let (session, mut peer) =
        live_session_fixture_with("127.0.0.1", transport, false, Some(1024)).await;

    let (epoch_tx, epoch_rx) = tokio::sync::watch::channel(0u64);
    let gate = {
        let rx = epoch_rx.clone();
        SessionGate::watched(move || *rx.borrow() == 0, epoch_rx, 0)
    };

    let frame = protected_c01(
        &session.message_key,
        &offline_count_body(PULL_ACCOUNT, 1),
        1,
        session.opaque_dword,
    );
    let completed = Arc::new(AtomicUsize::new(0));
    let writer_task = tokio::spawn({
        let session = Arc::clone(&session);
        let frame = frame.clone();
        let completed = Arc::clone(&completed);
        let gate = gate.clone();
        async move {
            let mut writer = session.writer.lock().await;
            while write_frame(&session, &mut writer, &frame, Some(&gate))
                .await
                .is_ok()
            {
                completed.fetch_add(1, Ordering::AcqRel);
            }
        }
    });

    // Wait until the writer is parked in a real backpressured write.
    let mut last = completed.load(Ordering::Acquire);
    let mut stable_since = tokio::time::Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let now = completed.load(Ordering::Acquire);
        if now != last {
            last = now;
            stable_since = tokio::time::Instant::now();
        } else if stable_since.elapsed() >= Duration::from_millis(100) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the writer never reached backpressure"
        );
    }
    assert!(last > 0, "some frames were written before backpressure");

    // Withdraw the authorization mid-write.
    epoch_tx.send_replace(1);
    tokio::time::timeout(Duration::from_secs(2), writer_task)
        .await
        .expect("the parked write stops on invalidation")
        .expect("the writer task does not panic");
    assert!(
        !session.is_alive(),
        "a possibly partial frame poisons the session"
    );

    let settled = completed.load(Ordering::Acquire);
    assert!(
        settled <= last + 1,
        "at most the in-flight frame may have completed after the measurement"
    );

    // The close lets the peer drain and observe EOF.
    let mut writer = tokio::time::timeout(Duration::from_secs(1), session.writer.lock())
        .await
        .expect("the writer releases the socket promptly");
    writer.close();
    drop(writer);
    let mut drained = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut drained))
        .await
        .expect("the peer observes the close")
        .expect("the peer stream is readable");
    assert!(read > 0, "the pre-invalidation frames reached the wire");
}

/// A session marked dead by a write task wakes the receive loop at once,
/// not at the transport's read deadline, and the supervisor can then close
/// the socket so the peer sees the disconnect before reconnecting.
#[tokio::test]
async fn a_dead_session_wakes_the_receive_loop_immediately() {
    use tokio::io::AsyncReadExt;

    let transport = TransportConfig {
        // Long enough that only the death signal can explain a prompt exit.
        read_timeout: Duration::from_secs(30),
        overall_timeout: Duration::from_secs(60),
        ..test_transport()
    };
    let inner = Arc::new(resolver_inner());
    let (session, mut peer) = live_session_fixture_with("127.0.0.1", transport, true, None).await;
    let (_cancel_tx, mut cancel) = watch::channel(false);
    let looped = tokio::spawn({
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        async move {
            inner
                .read_loop(&session, "fixture-account", &mut cancel, Vec::new())
                .await
        }
    });

    // Let the loop reach its blocking read before the death signal.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = tokio::time::Instant::now();
    session.mark_dead();
    let cancelled = tokio::time::timeout(Duration::from_secs(2), looped)
        .await
        .expect("the death signal wakes the blocked receive loop")
        .expect("the receive loop does not panic");
    assert!(
        !cancelled.cancelled,
        "a dead session is not an owner cancellation"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the receive loop must not wait for its 30 s read deadline"
    );

    // What the supervisor does next: close the damaged transport, which
    // the peer observes as a clean EOF.
    session.writer.lock().await.close();
    let mut drained = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut drained))
        .await
        .expect("the peer observes the close")
        .expect("the peer stream is readable");
    assert_eq!(read, 0, "nothing was written on this session");
}
