use super::*;

/// The delivery queue is bounded, accounts for every accepted job, and
/// drains after the sink is released.
#[tokio::test]
async fn the_inbound_delivery_queue_is_bounded_and_drains() {
    let inner = Arc::new(resolver_inner());
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let admission = inner.test_delivery_admission("acct", 0).await;

    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        0,
        Arc::clone(&sink_dyn)
    )));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the worker took the first job"
    );
    let bound = MAX_PENDING_INBOUND_DELIVERIES;
    let mut accepted = 0_usize;
    while accepted < bound
        && admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            accepted + 1,
            Arc::clone(&sink_dyn),
        ))
    {
        accepted += 1;
    }
    assert_eq!(admission.depth(), bound);
    assert!(
        !admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            bound + 2,
            Arc::clone(&sink_dyn)
        )),
        "the queue and overflow are a hard bound"
    );
    assert_eq!(
        inner.inbound_delivery_pending.load(Ordering::Acquire),
        bound + 1,
        "every accepted job is accounted for"
    );

    sink.open();
    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(drained.is_ok(), "the queue drains after the sink opens");
}

/// A stalled sink for one account does not block another account, and the
/// workers hold no strong gateway reference, so shutdown does not wait on
/// them.
#[tokio::test]
async fn a_stalled_account_delivery_does_not_block_another_account_or_shutdown() {
    let inner = Arc::new(resolver_inner());
    let store = Arc::clone(&inner.image_coord.store);
    let stalled = Arc::new(StallingAccountSink::new(Arc::clone(&store), "acct-a"));
    let other = Arc::new(StoringSink::new(Arc::clone(&store)));
    let stalled_dyn: Arc<dyn InboundSink> = stalled.clone();
    let other_dyn: Arc<dyn InboundSink> = other.clone();
    let admission_a = inner.test_delivery_admission("acct-a", 0).await;
    let admission_b = inner.test_delivery_admission("acct-b", 0).await;
    assert!(admission_a.accept(delivery_job(
        &inner,
        "acct-a",
        0,
        "127.0.0.1",
        0,
        stalled_dyn
    )));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while stalled.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "A is parked in its sink"
    );
    assert!(admission_b.accept(delivery_job(&inner, "acct-b", 0, "127.0.0.1", 1, other_dyn)));
    let delivered = tokio::time::timeout(Duration::from_secs(2), async {
        while other.ids().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(delivered.is_ok(), "B delivers while A is stalled");
    assert_eq!(other.ids().len(), 1);

    let weak = Arc::downgrade(&inner);
    drop(inner);
    drop(admission_a);
    drop(admission_b);
    assert!(
        weak.upgrade().is_none(),
        "a stalled worker must not keep the gateway alive"
    );
    stalled.open();
}

/// Dropping the gateway cancels a delivery parked in an arbitrarily stalled
/// sink instead of detaching it to finish later.
#[tokio::test]
async fn a_gateway_drop_cancels_a_stalled_delivery() {
    let inner = Arc::new(resolver_inner());
    let sink = Arc::new(CancelSink::default());
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let admission = inner.test_delivery_admission("acct", 0).await;
    assert!(admission.accept(delivery_job(&inner, "acct", 0, "127.0.0.1", 0, sink_dyn)));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the delivery is parked in the sink"
    );

    let weak = Arc::downgrade(&inner);
    drop(inner);
    drop(admission);
    let cancelled = tokio::time::timeout(Duration::from_secs(2), async {
        while !sink.cancelled() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(cancelled.is_ok(), "a dropped gateway cancels the delivery");
    assert!(
        weak.upgrade().is_none(),
        "the worker holds no strong gateway"
    );
}

/// A parsed chat that cannot be admitted because the queue is full is
/// barrier-held (bounded backpressure), and when the session dies the held
/// frame is returned for handoff instead of being dropped.
#[tokio::test]
async fn a_full_queue_keeps_an_already_read_frame_across_death() {
    let inner = Arc::new(resolver_inner());
    let session = live_session_fixture("127.0.0.1").await;
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let admission = inner.test_delivery_admission("acct", 0).await;

    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        0,
        Arc::clone(&sink_dyn)
    )));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the worker picked up the parked delivery"
    );
    let mut next = 1_usize;
    while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            next,
            Arc::clone(&sink_dyn)
        )));
        next += 1;
    }
    assert_eq!(admission.depth(), MAX_PENDING_INBOUND_DELIVERIES);

    // A parsed chat cannot be admitted; it parks in the bounded barrier.
    let held = delivery_job(&inner, "acct", 0, "127.0.0.1", next, Arc::clone(&sink_dyn));
    let (_cancel_tx, mut cancel) = watch::channel(false);
    let mut death = session.death_watch();
    let admit_session = Arc::clone(&session);
    let waiting = tokio::spawn({
        let admission = admission.clone();
        async move {
            Inner::admit_delivery(&admission, held, &mut cancel, &mut death, &admit_session).await
        }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!waiting.is_finished(), "a full queue holds the reader");

    session.mark_dead();
    let outcome = tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .expect("the barrier observes the death")
        .expect("the admit task does not panic");
    let carried = match outcome {
        AdmitOutcome::Dead(job) => job,
        _ => panic!("a dead session must hand the held frame back"),
    };

    // The held frame is still accounted for and can be admitted as soon as
    // the sink frees room; nothing was dropped.
    sink.open();
    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        while admission.depth() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(drained.is_ok(), "the queue drains");
    assert!(
        matches!(admission.try_push(*carried), AdmissionPush::Pushed),
        "the held frame is admitted once there is room"
    );
    let settled = tokio::time::timeout(Duration::from_secs(5), async {
        while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(settled.is_ok(), "the surviving actor drains the queue");
    assert_eq!(
        sink.ids().len(),
        MAX_PENDING_INBOUND_DELIVERIES + 2,
        "every admitted frame is delivered exactly once"
    );
}

/// Ordering survives `>4` reconnect resolutions: the same binding generation
/// reuses one queue, so frames stay in read order.
#[tokio::test]
async fn account_delivery_survives_many_reconnects_and_keeps_order() {
    let inner = Arc::new(resolver_inner());
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let admission = inner.test_delivery_admission("acct", 0).await;

    let total = 10_usize;
    for index in 0..total {
        let again = inner.test_delivery_admission("acct", 0).await;
        assert!(
            std::ptr::eq(Arc::as_ptr(&again.queue), Arc::as_ptr(&admission.queue)),
            "a reconnect reuses the account queue"
        );
        assert!(again.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            index,
            Arc::clone(&sink_dyn)
        )));
    }
    assert_eq!(admission.depth(), total, "all {} frames queued", total);

    sink.open();
    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(drained.is_ok(), "the queue drains after the sink opens");

    let expected: Vec<String> = (0..total)
        .map(|index| {
            InboundMessageId::Chat([u8::try_from(index % 251).expect("small index"); 16]).key_text()
        })
        .collect();
    assert_eq!(sink.ids(), expected, "every frame is delivered in order");
}

/// A full delivery queue does not starve a control frame: the read loop
/// keeps reading and processes a heartbeat immediately.
#[tokio::test]
async fn a_full_delivery_queue_does_not_starve_a_control_frame() {
    use tokio::io::AsyncWriteExt;

    let inner = Arc::new(resolver_inner());
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    inner.sink.set(Arc::clone(&sink_dyn)).ok();
    let (session, mut peer) =
        live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;

    let admission = inner.test_delivery_admission("acct", 0).await;
    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        0,
        Arc::clone(&sink_dyn)
    )));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the sink is parked"
    );
    while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
        let index = admission.depth();
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            index,
            Arc::clone(&sink_dyn)
        )));
    }

    let (_cancel_tx, mut cancel) = watch::channel(false);
    let looped = tokio::spawn({
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        async move {
            inner
                .read_loop(&session, "acct", &mut cancel, Vec::new())
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    peer.write_all(&heartbeat_frame(1, 0))
        .await
        .expect("write a heartbeat");
    let acked = tokio::time::timeout(Duration::from_secs(2), async {
        while session.heartbeat_acks.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        acked.is_ok(),
        "a control frame is processed while the queue is full"
    );

    session.mark_dead();
    let _ = tokio::time::timeout(Duration::from_secs(1), looped).await;
    sink.open();
}

/// Coalesced frames are dispatched one by one before the session ends: a
/// burst is not lost when the connection closes right after it.
#[tokio::test]
async fn coalesced_frames_are_dispatched_before_the_session_dies() {
    use tokio::io::AsyncWriteExt;

    let inner = Arc::new(resolver_inner());
    let (session, mut peer) =
        live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;
    let (_cancel_tx, mut cancel) = watch::channel(false);
    let looped = tokio::spawn({
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        async move {
            inner
                .read_loop(&session, "acct", &mut cancel, Vec::new())
                .await
        }
    });

    let mut burst = heartbeat_frame(1, 0);
    burst.extend(heartbeat_frame(2, 0));
    peer.write_all(&burst).await.expect("write a frame burst");
    peer.shutdown().await.expect("close the peer");

    let acked = tokio::time::timeout(Duration::from_secs(2), async {
        while session.heartbeat_acks.load(Ordering::Relaxed) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        acked.is_ok(),
        "both coalesced frames were dispatched before EOF"
    );
    let ended = tokio::time::timeout(Duration::from_secs(1), looped)
        .await
        .expect("the loop ends on EOF")
        .expect("the loop task does not panic");
    assert!(!ended.cancelled, "the session ended on its own");
}

/// Two chat frames arrive in one coalesced read. The first is parsed and
/// parks on a full delivery queue; the session then dies (not EOF). Both
/// frames must survive in the carry, in order, for the next session.
#[tokio::test]
async fn coalesced_chat_frames_survive_a_death_after_the_first_dispatch() {
    use tokio::io::AsyncWriteExt;

    let inner = Arc::new(resolver_inner());
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    inner.sink.set(Arc::clone(&sink_dyn)).ok();
    let (session, mut peer) =
        live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;

    // Fill the queue so the first parsed chat parks in the barrier.
    let admission = inner.test_delivery_admission("acct", 0).await;
    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        0,
        Arc::clone(&sink_dyn)
    )));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the sink is parked"
    );
    while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
        let index = admission.depth();
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            index,
            Arc::clone(&sink_dyn)
        )));
    }

    let (_cancel_tx, mut cancel) = watch::channel(false);
    let looped = tokio::spawn({
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        async move {
            inner
                .read_loop(&session, "acct", &mut cancel, Vec::new())
                .await
        }
    });

    let mut burst = synthetic_chat_frame(&session.message_key, 0, 1, "one", [1_u8; 16]);
    burst.extend(synthetic_chat_frame(
        &session.message_key,
        0,
        2,
        "two",
        [2_u8; 16],
    ));
    peer.write_all(&burst).await.expect("write a chat burst");
    // Let the loop parse the first chat and park on the full queue.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !looped.is_finished(),
        "the first chat is held by the full queue"
    );
    session.mark_dead();

    let outcome = tokio::time::timeout(Duration::from_secs(2), looped)
        .await
        .expect("the peer barrier observes the death")
        .expect("the read loop does not panic");
    assert!(!outcome.cancelled, "a session death is not a cancellation");
    let texts: Vec<String> = outcome
        .carry
        .iter()
        .map(|job| job.message.text.clone())
        .collect();
    assert_eq!(
        texts,
        vec!["one".to_string(), "two".to_string()],
        "the held chat and the buffered coalesced chat survive in order"
    );
}

/// An owner cancellation (a same-binding replacement) while the first
/// coalesced chat is blocked on a full queue must still carry that blocked
/// frame **and** the frame the transport already parsed behind it.
#[tokio::test]
async fn coalesced_chat_frames_survive_owner_cancellation_after_the_first_dispatch() {
    use tokio::io::AsyncWriteExt;

    let inner = Arc::new(resolver_inner());
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    inner.sink.set(Arc::clone(&sink_dyn)).ok();
    let (session, mut peer) =
        live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;

    let admission = inner.test_delivery_admission("acct", 0).await;
    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        0,
        Arc::clone(&sink_dyn)
    )));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the sink is parked"
    );
    while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
        let index = admission.depth();
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            index,
            Arc::clone(&sink_dyn)
        )));
    }

    let (cancel_tx, mut cancel) = watch::channel(false);
    let looped = tokio::spawn({
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        async move {
            inner
                .read_loop(&session, "acct", &mut cancel, Vec::new())
                .await
        }
    });

    let mut burst = synthetic_chat_frame(&session.message_key, 0, 1, "one", [0xB1; 16]);
    burst.extend(synthetic_chat_frame(
        &session.message_key,
        0,
        2,
        "two",
        [0xB2; 16],
    ));
    peer.write_all(&burst).await.expect("write a chat burst");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !looped.is_finished(),
        "the first chat is held by the full queue and the second is buffered"
    );

    // Owner cancellation only: the session stays alive.
    cancel_tx.send(true).expect("signal the owner cancellation");
    let outcome = tokio::time::timeout(Duration::from_secs(2), looped)
        .await
        .expect("the cancelled reader stops")
        .expect("the read loop does not panic");
    assert!(outcome.cancelled, "the owner cancelled this supervisor");
    let texts: Vec<String> = outcome
        .carry
        .iter()
        .map(|job| job.message.text.clone())
        .collect();
    assert_eq!(
        texts,
        vec!["one".to_string(), "two".to_string()],
        "the blocked frame and the transport-buffered frame both survive"
    );
}

/// A same-binding replacement stops the supervisor under a deadline and
/// aborts it when cleanup blocks. The recovered carry must already be in
/// the generation's actor at that point, in read order, not lost with the
/// aborted task.
#[tokio::test]
async fn an_aborted_replacement_cleanup_keeps_the_recovered_carry_in_order() {
    use tokio::io::AsyncWriteExt;

    let inner = Arc::new(resolver_inner());
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    inner.sink.set(Arc::clone(&sink_dyn)).ok();
    let (session, mut peer) =
        live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;

    let admission = inner.test_delivery_admission("acct", 0).await;
    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        0,
        Arc::clone(&sink_dyn)
    )));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the sink is parked"
    );
    while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
        let index = admission.depth();
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            index,
            Arc::clone(&sink_dyn)
        )));
    }

    // Block the writer so the supervisor's cleanup cannot finish before
    // the replacement's stop deadline. The carry must be transferred
    // *before* this point.
    let writer_guard = session.writer.lock().await;
    let (cancel_tx, cancel) = watch::channel(false);
    let supervised = tokio::spawn({
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        async move { inner.supervise(session, "acct".to_string(), cancel).await }
    });

    let mut burst = synthetic_chat_frame(&session.message_key, 0, 1, "one", [0xC1; 16]);
    burst.extend(synthetic_chat_frame(
        &session.message_key,
        0,
        2,
        "two",
        [0xC2; 16],
    ));
    peer.write_all(&burst).await.expect("write a chat burst");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !supervised.is_finished(),
        "the first chat is held by the full queue"
    );

    // Owner cancellation begins replacement cleanup.
    cancel_tx.send(true).expect("signal the owner cancellation");
    let stashed = tokio::time::timeout(Duration::from_secs(1), async {
        while admission.carry_len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        stashed.is_ok(),
        "the carry reaches the generation-scoped actor before cleanup"
    );
    assert!(
        !supervised.is_finished(),
        "cleanup is still blocked on the held writer"
    );

    // The parent aborts the supervisor at its deadline; the carry was
    // already safe, so aborting must not lose it.
    supervised.abort();
    let _ = supervised.await;
    session.mark_dead();
    drop(writer_guard);

    sink.open();
    let settled = tokio::time::timeout(Duration::from_secs(5), async {
        while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(settled.is_ok(), "the actor drains the queue and the carry");

    let ids = sink.ids();
    assert_eq!(
        &ids[ids.len() - 2..],
        &[
            InboundMessageId::Chat([0xC1; 16]).key_text(),
            InboundMessageId::Chat([0xC2; 16]).key_text(),
        ],
        "the recovered carry keeps read order after the abort"
    );
}

/// A same-binding supervisor replacement cancels the reader while its
/// queue is full. The frame it had already read must survive in the
/// generation's handoff slot, and the replacement must deliver it before
/// any frame the new session reads.
#[tokio::test]
async fn a_replacement_preserves_a_held_frame_before_reading_again() {
    use tokio::io::AsyncWriteExt;

    let inner = Arc::new(resolver_inner());
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    inner.sink.set(Arc::clone(&sink_dyn)).ok();
    let (session, mut peer) =
        live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;

    let admission = inner.test_delivery_admission("acct", 0).await;
    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        0,
        Arc::clone(&sink_dyn)
    )));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the sink is parked"
    );
    while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
        let index = admission.depth();
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            index,
            Arc::clone(&sink_dyn)
        )));
    }

    let (cancel_tx, mut cancel) = watch::channel(false);
    let looped = tokio::spawn({
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        async move {
            inner
                .read_loop(&session, "acct", &mut cancel, Vec::new())
                .await
        }
    });
    peer.write_all(&synthetic_chat_frame(
        &session.message_key,
        0,
        1,
        "held",
        [0xA1; 16],
    ))
    .await
    .expect("write the held frame");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!looped.is_finished(), "the full queue holds the reader");

    // Same-binding replacement: the owner cancels, and the session dies at
    // the same time. Either signal may win; both must hand the frame back.
    cancel_tx.send(true).expect("signal the owner cancellation");
    session.mark_dead();
    let outcome = tokio::time::timeout(Duration::from_secs(2), looped)
        .await
        .expect("the cancelled reader stops")
        .expect("the read loop does not panic");
    assert!(outcome.cancelled, "the owner cancelled this supervisor");
    let texts: Vec<String> = outcome
        .carry
        .iter()
        .map(|job| job.message.text.clone())
        .collect();
    assert_eq!(texts, vec!["held".to_string()], "the held frame is carried");

    // The supervisor's replacement policy: same generation, so stash it
    // for the actor; the replacement reader adopts it first.
    inner.stash_carry("acct", 0, outcome.carry).await;
    assert_eq!(admission.carry_len(), 1);

    let (replacement, mut peer2) =
        live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;
    let (_cancel2_tx, mut cancel2) = watch::channel(false);
    let replaced = tokio::spawn({
        let inner = Arc::clone(&inner);
        let replacement = Arc::clone(&replacement);
        async move {
            inner
                .read_loop(&replacement, "acct", &mut cancel2, Vec::new())
                .await
        }
    });
    peer2
        .write_all(&synthetic_chat_frame(
            &replacement.message_key,
            0,
            2,
            "after",
            [0xA2; 16],
        ))
        .await
        .expect("write the later frame");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !replaced.is_finished(),
        "the replacement waits for the carried frame to drain before reading"
    );

    sink.open();
    let ended = tokio::time::timeout(Duration::from_secs(5), replaced)
        .await
        .expect("the replacement reads after the carry drains")
        .expect("the replacement loop does not panic");
    assert!(!ended.cancelled);
    let settled = tokio::time::timeout(Duration::from_secs(5), async {
        while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(settled.is_ok(), "the actor drains the queue and the carry");

    let ids = sink.ids();
    assert_eq!(
        &ids[ids.len() - 2..],
        &[
            InboundMessageId::Chat([0xA1; 16]).key_text(),
            InboundMessageId::Chat([0xA2; 16]).key_text(),
        ],
        "the held frame is delivered before the replacement's frame"
    );
}

/// A supervisor that ended with a carry (its reconnect budget was spent)
/// while the queue was full keeps it only for its own generation: an
/// unbind or rebind retires the carry with the actor, even under load.
#[tokio::test]
async fn a_pending_carry_is_retired_with_its_generation_while_the_queue_is_full() {
    let inner = Arc::new(resolver_inner());
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    let admission = inner.test_delivery_admission("acct", 0).await;

    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        0,
        Arc::clone(&sink_dyn)
    )));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the sink is parked"
    );
    while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
        let index = admission.depth();
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            index,
            Arc::clone(&sink_dyn)
        )));
    }
    assert_eq!(
        inner.inbound_delivery_pending.load(Ordering::Acquire),
        MAX_PENDING_INBOUND_DELIVERIES + 1
    );

    // The exhausted supervisor left one frame behind.
    inner
        .stash_carry(
            "acct",
            0,
            vec![delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                900,
                Arc::clone(&sink_dyn),
            )],
        )
        .await;
    assert_eq!(admission.carry_len(), 1);
    // The test's own admission clone must not keep the retired carry alive;
    // production drops it when the read loop returns.
    drop(admission);

    // Disconnect/rebind bumps the slot generation first, then retires the
    // old actor, while the queue and handoff are still full.
    {
        let slot = inner.slot("acct").await;
        slot.state.lock().await.generation = 1;
    }
    inner.remove_inbound_delivery("acct", 0).await;
    assert_eq!(
        inner.inbound_delivery_pending.load(Ordering::Acquire),
        0,
        "the retired queue and carry release every delivery key"
    );
    assert!(
        sink.ids().is_empty(),
        "no frame of the retired generation reached the sink"
    );

    let fresh = inner.test_delivery_admission("acct", 1).await;
    assert_eq!(fresh.depth(), 0, "a new generation starts empty");
    assert_eq!(fresh.carry_len(), 0, "and inherits no handoff carry");

    // A late stash tagged with the retired generation cannot resurrect it.
    inner
        .stash_carry(
            "acct",
            0,
            vec![delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                901,
                Arc::clone(&sink_dyn),
            )],
        )
        .await;
    assert_eq!(fresh.carry_len(), 0);
    assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
}

/// A generation bump before the old session dies retires the old session's
/// in-flight chat, and the still-open connection cannot feed the new
/// generation: the supervisor keys its read loop to the generation bound
/// to the session, never to a fresh read of the bumped slot.
#[tokio::test]
async fn a_generation_bump_before_session_death_retires_the_old_sessions_chat() {
    use tokio::io::AsyncWriteExt;

    let inner = Arc::new(resolver_inner());
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    inner.sink.set(Arc::clone(&sink_dyn)).ok();
    let (session, mut peer) =
        live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;
    assert_eq!(session.binding_generation(), 0);

    // A chat of the old generation is in flight and parked in the sink.
    let admission = inner.test_delivery_admission("acct", 0).await;
    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        0,
        Arc::clone(&sink_dyn)
    )));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.entered() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the old chat is parked in the sink"
    );
    drop(admission);

    // The account is rebound while the old session is still usable: the
    // slot generation moves, and the old actor is retired with its
    // generation before the session dies on its own.
    {
        let slot = inner.slot("acct").await;
        slot.state.lock().await.generation = 1;
    }
    inner.remove_inbound_delivery("acct", 0).await;
    assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
    assert!(
        sink.ids().is_empty(),
        "the in-flight chat is retired, not delivered"
    );

    // The supervisor of the still-open old session starts after the bump.
    let (cancel_tx, cancel) = watch::channel(false);
    let supervised = tokio::spawn({
        let inner = Arc::clone(&inner);
        let session = Arc::clone(&session);
        async move { inner.supervise(session, "acct".to_string(), cancel).await }
    });

    // The old connection still carries a frame. Its session-bound
    // generation is retired, so the reader must stop instead of feeding a
    // generation-1 actor.
    peer.write_all(&synthetic_chat_frame(
        &session.message_key,
        0,
        1,
        "old",
        [0xD1; 16],
    ))
    .await
    .expect("write the old session's chat");
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
    assert!(
        sink.ids().is_empty(),
        "nothing from the retired connection is delivered"
    );
    assert!(
        inner
            .inbound_deliveries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get("acct")
            .is_none(),
        "the old session never installs a newer-generation actor"
    );

    cancel_tx.send(true).expect("stop the supervisor");
    let _ = tokio::time::timeout(Duration::from_secs(5), supervised).await;
    session.mark_dead();
}
