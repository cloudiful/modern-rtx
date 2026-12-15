use super::*;

async fn wait_for_entered(sink: &StallingAccountSink) {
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
}

/// A rebind retires the old generation's queued and handed-off work even
/// when the account has no live session at all, so nothing leaks into the
/// binding that replaces it.
#[tokio::test]
async fn a_rebind_retires_queued_and_carried_work_with_no_session() {
    let inner = Arc::new(resolver_inner());
    store_legacy_binding(&inner, "acct", fixture_config(), fixture_binding(1)).await;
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
    wait_for_entered(&sink).await;
    inner
        .stash_carry(
            "acct",
            0,
            vec![delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                1,
                Arc::clone(&sink_dyn),
            )],
        )
        .await;
    assert_eq!(admission.carry_len(), 1);
    assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 2);

    // A different binding is stored while the slot holds no session.
    store_legacy_binding(&inner, "acct", fixture_config(), fixture_binding(2)).await;
    inner.rebind_binding("acct").await;

    assert_eq!(
        inner.inbound_delivery_pending.load(Ordering::Acquire),
        0,
        "the retired queue and carry release every delivery key"
    );
    assert!(
        sink.ids().is_empty(),
        "no frame of the replaced generation is delivered"
    );
    let fresh = inner.test_delivery_admission("acct", 1).await;
    assert_eq!(fresh.depth(), 0, "the new generation starts empty");
    assert_eq!(fresh.carry_len(), 0);
}

/// A credential-only replacement on the same host, port and account still
/// retires the old connection and its generation.
#[tokio::test]
async fn a_credential_only_rebind_replaces_the_old_session_and_generation() {
    let inner = Arc::new(resolver_inner());
    let old_binding = fixture_binding(1);
    store_legacy_binding(&inner, "acct", fixture_config(), old_binding).await;
    let (session, _peer) = live_session_fixture_full(
        "127.0.0.1",
        8000,
        "fixture-account",
        old_binding,
        0,
        test_transport(),
        false,
        None,
        0,
    )
    .await;
    {
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&session));
    }
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let admission = inner.test_delivery_admission("acct", 0).await;
    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        0,
        Arc::clone(&sink) as Arc<dyn InboundSink>
    )));
    wait_for_entered(&sink).await;

    // Same host, port and account; only the credentials change.
    store_legacy_binding(&inner, "acct", fixture_config(), fixture_binding(2)).await;
    inner.rebind_binding("acct").await;

    assert!(
        !session.is_alive(),
        "the old-credential connection is closed"
    );
    assert!(
        sink.ids().is_empty(),
        "the old credential session delivered nothing"
    );
    assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
    let slot = inner.slot("acct").await;
    let state = slot.state.lock().await;
    assert!(state.session.is_none(), "the replaced session is removed");
    assert_eq!(state.generation, 1);
}

/// A stored address row can never move the gateway's target: the effective
/// configuration and the session match use this process's runtime endpoint.
#[tokio::test]
async fn a_stale_stored_address_cannot_move_the_effective_endpoint_or_the_match() {
    let inner = Arc::new(resolver_inner());
    let stale = LegacyConfig {
        rtx_host: "stale.example".to_string(),
        rtx_port: 9999,
        rtx_account: "fixture-account".to_string(),
    };
    let effective = inner.effective_config(stale.clone());
    assert_eq!(effective.rtx_host, "127.0.0.1");
    assert_eq!(effective.rtx_port, 8000);
    assert_eq!(effective.rtx_account, stale.rtx_account);

    // The match a probe and a directory download ride is taken against the
    // effective endpoint, so a stale row cannot retire the live session.
    let binding = fixture_binding(1);
    store_legacy_binding(&inner, "acct", stale, binding).await;
    let (session, _peer) = live_session_fixture_full(
        "127.0.0.1",
        8000,
        "fixture-account",
        binding,
        0,
        test_transport(),
        false,
        None,
        0,
    )
    .await;
    {
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&session));
    }
    assert!(
        inner.live_session("acct").await.is_some(),
        "the runtime endpoint, not the stored row, decides the match"
    );
    session.mark_dead();
}

/// A session already serving the stored binding is adopted into the new
/// generation instead of being torn down, but the old actor is retired.
#[tokio::test]
async fn a_rebind_adopts_a_session_that_already_serves_the_stored_binding() {
    let inner = Arc::new(resolver_inner());
    let binding = fixture_binding(1);
    store_legacy_binding(&inner, "acct", fixture_config(), binding).await;
    let (session, _peer) = live_session_fixture_full(
        "127.0.0.1",
        8000,
        "fixture-account",
        binding,
        0,
        test_transport(),
        false,
        None,
        0,
    )
    .await;
    {
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&session));
    }
    let older = inner.test_delivery_admission("acct", 0).await;

    inner.rebind_binding("acct").await;

    assert!(session.is_alive(), "the serving connection is kept");
    assert_eq!(
        session.binding_generation(),
        1,
        "the adopted connection moves to the new generation"
    );
    {
        let slot = inner.slot("acct").await;
        let state = slot.state.lock().await;
        assert_eq!(state.generation, 1);
        assert!(
            state
                .session
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &session)),
            "the same connection remains installed"
        );
    }
    let fresh = inner.test_delivery_admission("acct", 1).await;
    assert_eq!(fresh.depth(), 0);
    assert_eq!(fresh.carry_len(), 0);
    assert!(
        older.is_retired(),
        "the old generation's actor is retired, not reused"
    );
    assert!(
        inner.delivery_admission("acct", 0).await.is_none(),
        "the old generation can no longer obtain an actor"
    );
}

/// A new actor installation racing a rebind never leaves the replaced
/// generation installed; the new generation always starts fresh.
#[tokio::test]
async fn an_actor_install_racing_a_rebind_never_leaves_the_old_generation() {
    for round in 0..48_u32 {
        let inner = Arc::new(resolver_inner());
        store_legacy_binding(&inner, "acct", fixture_config(), fixture_binding(1)).await;
        let install = {
            let inner = Arc::clone(&inner);
            async move { inner.delivery_admission("acct", 0).await }
        };
        let rebind = {
            let inner = Arc::clone(&inner);
            async move {
                store_legacy_binding(&inner, "acct", fixture_config(), fixture_binding(2)).await;
                inner.rebind_binding("acct").await;
            }
        };
        if round % 2 == 0 {
            let _ = tokio::join!(rebind, install);
        } else {
            let _ = tokio::join!(install, rebind);
        }
        let installed = {
            let map = inner
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.get("acct").map(|actor| actor.admission.generation)
        };
        assert_eq!(
            installed, None,
            "the replaced generation's actor must not survive the rebind"
        );
        assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
        let fresh = inner.test_delivery_admission("acct", 1).await;
        assert_eq!(fresh.depth(), 0, "the new generation starts empty");
    }
}

/// A failed admission is a restart when the same connection was adopted,
/// and a stop only when its generation is truly retired.
#[tokio::test]
async fn a_read_admission_restarts_after_adoption_but_not_retirement() {
    let inner = Arc::new(resolver_inner());
    let (session, _peer) = live_session_fixture_full(
        "127.0.0.1",
        8000,
        "fixture-account",
        fixture_binding(1),
        0,
        test_transport(),
        true,
        None,
        0,
    )
    .await;

    // The slot moved to generation 1 and adopted this very connection.
    {
        let slot = inner.slot("acct").await;
        slot.state.lock().await.generation = 1;
    }
    session.adopt_generation(1);
    assert!(
        matches!(
            inner.read_admission(&session, "acct", 0).await,
            ReadAdmission::Relabeled
        ),
        "a stale read of an adopted connection must restart, not retire"
    );
    assert!(matches!(
        inner.read_admission(&session, "acct", 1).await,
        ReadAdmission::Ready(_)
    ));

    // The slot moves on again without adopting this connection: its own
    // generation is now truly retired.
    {
        let slot = inner.slot("acct").await;
        slot.state.lock().await.generation = 2;
    }
    assert!(
        matches!(
            inner.read_admission(&session, "acct", 1).await,
            ReadAdmission::Retired
        ),
        "an unchanged generation is true retirement"
    );
}

/// An adoption that lands while the old runner was taken out (before its
/// replacement was spawned) must leave the installed session with a
/// functioning supervisor.
#[tokio::test]
async fn an_adopted_session_gets_a_supervisor_when_the_old_runner_was_taken() {
    use tokio::io::AsyncWriteExt;

    let inner = Arc::new(resolver_inner());
    let binding = fixture_binding(1);
    store_legacy_binding(&inner, "acct", fixture_config(), binding).await;
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    inner.sink.set(Arc::clone(&sink_dyn)).ok();
    let (session, mut peer) = live_session_fixture_full(
        "127.0.0.1",
        8000,
        "fixture-account",
        binding,
        0,
        test_transport(),
        true,
        None,
        0,
    )
    .await;
    let slot = inner.slot("acct").await;
    // The installer has put this session in the slot and taken the old
    // runner out, but has not spawned its replacement yet.
    {
        let mut state = slot.state.lock().await;
        state.session = Some(Arc::clone(&session));
        assert!(state.runner.take().is_none());
    }

    inner.rebind_binding("acct").await;

    {
        let state = slot.state.lock().await;
        assert_eq!(state.generation, 1);
        assert!(
            state
                .runner
                .as_ref()
                .is_some_and(|runner| runner.is_running()),
            "the adopted session must get a supervisor"
        );
    }
    peer.write_all(&synthetic_chat_frame(
        &session.message_key,
        0,
        1,
        "after adoption",
        [0xE1; 16],
    ))
    .await
    .expect("write the adopted session's chat");
    wait_for_entered(&sink).await;
    sink.open();
    assert!(
        tokio::time::timeout(Duration::from_secs(5), async {
            while sink.ids().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the spawned supervisor reads the adopted session"
    );
    assert_eq!(
        sink.ids(),
        vec![InboundMessageId::Chat([0xE1; 16]).key_text()],
        "the frame is delivered under the adopted generation"
    );

    if let Some(runner) = slot.state.lock().await.runner.take() {
        runner.stop(Duration::from_secs(2)).await;
    }
    session.mark_dead();
}

/// A supervisor already stalled in `recv_frame` wakes when the connection
/// is adopted and continues reading under the new generation.
#[tokio::test]
async fn a_stalled_runner_wakes_on_adoption_and_reads_under_the_new_generation() {
    use tokio::io::AsyncWriteExt;

    let inner = Arc::new(resolver_inner());
    let binding = fixture_binding(1);
    store_legacy_binding(&inner, "acct", fixture_config(), binding).await;
    let sink = Arc::new(StallingAccountSink::new(
        Arc::clone(&inner.image_coord.store),
        "acct",
    ));
    let sink_dyn: Arc<dyn InboundSink> = sink.clone();
    inner.sink.set(Arc::clone(&sink_dyn)).ok();
    let (session, mut peer) = live_session_fixture_full(
        "127.0.0.1",
        8000,
        "fixture-account",
        binding,
        0,
        test_transport(),
        true,
        None,
        0,
    )
    .await;
    let slot = inner.slot("acct").await;
    let runner = inner.spawn_supervisor("acct", Arc::clone(&session));
    {
        let mut state = slot.state.lock().await;
        state.session = Some(Arc::clone(&session));
        state.runner = Some(runner);
    }
    // Let the read loop reach the blocking frame read.
    tokio::time::sleep(Duration::from_millis(50)).await;

    inner.rebind_binding("acct").await;
    assert_eq!(session.binding_generation(), 1);

    peer.write_all(&synthetic_chat_frame(
        &session.message_key,
        0,
        1,
        "stalled then adopted",
        [0xE2; 16],
    ))
    .await
    .expect("write the chat");
    wait_for_entered(&sink).await;
    sink.open();
    assert!(
        tokio::time::timeout(Duration::from_secs(5), async {
            while sink.ids().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok(),
        "the stalled reader wakes on the adoption and reads again"
    );
    assert_eq!(
        sink.ids(),
        vec![InboundMessageId::Chat([0xE2; 16]).key_text()]
    );

    if let Some(runner) = slot.state.lock().await.runner.take() {
        runner.stop(Duration::from_secs(2)).await;
    }
    session.mark_dead();
}

/// Disconnect joins the account actor and drops its queued frames (and
/// their transfer keys); a new generation starts from an empty queue.
#[tokio::test]
async fn a_disconnect_joins_the_actor_and_isolates_the_next_generation() {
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
        "the first frame is parked in the sink"
    );
    assert!(admission.accept(delivery_job(
        &inner,
        "acct",
        0,
        "127.0.0.1",
        1,
        Arc::clone(&sink_dyn)
    )));
    assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 2);

    let joined = tokio::time::timeout(
        Duration::from_secs(5),
        inner.remove_inbound_delivery("acct", 0),
    )
    .await;
    assert!(joined.is_ok(), "the account actor is joined, not detached");
    assert_eq!(
        inner.inbound_delivery_pending.load(Ordering::Acquire),
        0,
        "queued frames and their keys are dropped on disconnect"
    );
    assert!(
        sink.ids().is_empty(),
        "no stale queued frame reached the sink"
    );

    let fresh = inner.test_delivery_admission("acct", 1).await;
    assert_eq!(fresh.generation, 1);
    assert_eq!(fresh.depth(), 0);
    assert!(
        !std::ptr::eq(Arc::as_ptr(&fresh.queue), Arc::as_ptr(&admission.queue)),
        "a new generation gets a new actor"
    );
}

/// A paused old reader must fail its admission request after a newer actor
/// is installed (and after the slot generation is bumped), rather than
/// obtaining the newer queue. The queue/job invariant is enforced at both
/// the admission and worker boundaries.
#[tokio::test]
async fn a_paused_stale_reader_never_obtains_the_newer_generation_actor() {
    let inner = Arc::new(resolver_inner());
    let slot = inner.slot("acct").await;
    let old_generation = slot.state.lock().await.generation;

    // The old reader is paused here. A newer generation installs its actor.
    let newer = inner.test_delivery_admission("acct", 1).await;
    assert_eq!(newer.generation, 1);

    // While the slot has not been bumped yet, the map alone must reject
    // the stale request (a newer actor already exists).
    assert!(
        inner
            .delivery_admission("acct", old_generation)
            .await
            .is_none(),
        "a stale reader must not receive the newer actor"
    );

    // The rebind bumps the slot generation; the stale request still fails.
    slot.state.lock().await.generation = 1;
    assert!(
        inner
            .delivery_admission("acct", old_generation)
            .await
            .is_none()
    );

    // The newer actor was not replaced or clobbered.
    let installed = inner.test_delivery_admission("acct", 1).await;
    assert!(
        std::ptr::eq(Arc::as_ptr(&installed.queue), Arc::as_ptr(&newer.queue)),
        "the newer actor keeps its queue"
    );

    // Admission boundary: a stale job is rejected before entering the
    // queue, and its delivery reservation is released.
    let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    let stale = delivery_job(&inner, "acct", old_generation, "127.0.0.1", 700, sink);
    let session = live_session_fixture("127.0.0.1").await;
    let (_cancel_tx, mut cancel) = watch::channel(false);
    let mut death = tokio::sync::watch::channel(false).1;
    let outcome = Inner::admit_delivery(&installed, stale, &mut cancel, &mut death, &session).await;
    let AdmitOutcome::Retired(job) = outcome else {
        panic!("a stale job must be retired");
    };
    drop(job);
    assert_eq!(installed.depth(), 0);
    assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);

    // Worker boundary: even a stale job force-inserted into the newer
    // queue is dropped instead of delivered.
    let stale: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
    let stale = delivery_job(&inner, "acct", old_generation, "127.0.0.1", 701, stale);
    installed
        .queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push_back(stale);
    installed.work.notify_one();
    let drained = tokio::time::timeout(Duration::from_secs(2), async {
        while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(drained.is_ok(), "the worker drops the stale job");
    assert!(
        installed.depth() == 0,
        "nothing stale remains in the newer queue"
    );
}

/// A race between two generations never leaves the older actor installed.
#[tokio::test]
async fn a_generation_race_does_not_install_a_stale_actor() {
    for _ in 0..32 {
        let inner = Arc::new(resolver_inner());
        let older = {
            let inner = Arc::clone(&inner);
            // The older request may legitimately fail once the newer actor
            // is installed; either outcome is allowed, but it must never
            // replace the newer actor.
            async move { inner.delivery_admission("acct", 1).await }
        };
        let newer = {
            let inner = Arc::clone(&inner);
            async move { inner.test_delivery_admission("acct", 2).await }
        };
        let _ = tokio::join!(older, newer);
        let installed = {
            let map = inner
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.get("acct").map(|actor| actor.admission.generation)
        };
        assert_eq!(
            installed,
            Some(2),
            "a stale actor must not replace the newer one"
        );
    }
}

/// Generation validation and actor installation are atomic with
/// retirement: a paused reader and a rebind cleanup never leave the retired
/// generation's actor installed, whichever of them wins the slot lock.
#[tokio::test]
async fn a_retirement_never_interleaves_with_an_actor_install() {
    for round in 0..64_u32 {
        let inner = Arc::new(resolver_inner());
        let stale = {
            let inner = Arc::clone(&inner);
            // A reader that passed the generation check before the rebind.
            async move { inner.delivery_admission("acct", 0).await }
        };
        let rebind = {
            let inner = Arc::clone(&inner);
            async move {
                {
                    let slot = inner.slot("acct").await;
                    let mut state = slot.state.lock().await;
                    state.generation = state.generation.wrapping_add(1);
                }
                inner.remove_inbound_delivery("acct", 0).await;
            }
        };
        // Alternate which future is polled first so both orders of the
        // same atomic section are exercised.
        if round % 2 == 0 {
            let _ = tokio::join!(rebind, stale);
        } else {
            let _ = tokio::join!(stale, rebind);
        }

        let installed = {
            let map = inner
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.get("acct").map(|actor| actor.admission.generation)
        };
        assert_eq!(
            installed, None,
            "the retired generation's actor must not survive the rebind"
        );
        assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
        let fresh = inner.test_delivery_admission("acct", 1).await;
        assert_eq!(fresh.generation, 1);
        assert_eq!(fresh.depth(), 0, "the new generation starts empty");
    }
}

/// Retiring one generation leaves a newer generation's actor and deferred
/// backlog untouched, whatever order the two cleanups run in.
#[tokio::test]
async fn a_generation_cleanup_removes_only_the_retiring_generation() {
    let inner = Arc::new(resolver_inner());
    let _older = inner.test_delivery_admission("acct", 1).await;
    let newer = inner.test_delivery_admission("acct", 2).await;
    {
        let mut map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.entry("acct".to_string()).or_default();
        for (id, generation) in [("old", 1_u64), ("new", 2_u64)] {
            backlog.items.push_back(DeferredLiveAttachment {
                queue_id: 100 + generation,
                message_id: id.to_string(),
                transfers: Vec::new(),
                sink: Arc::new(RecordingSink::default()),
                declared_bytes: 0,
                queued_at: tokio::time::Instant::now(),
                generation,
                host: "127.0.0.1".to_string(),
                sessions_tried: 0,
                same_session_failures: 0,
                last_session: None,
            });
        }
    }

    // A late cleanup of generation 1 must not touch generation 2.
    inner.remove_inbound_delivery("acct", 1).await;
    let (installed, same_queue, ids) = {
        let map = inner
            .inbound_deliveries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let actor = map.get("acct").expect("the newer actor remains");
        (
            actor.admission.generation,
            std::ptr::eq(
                Arc::as_ptr(&actor.admission.queue),
                Arc::as_ptr(&newer.queue),
            ),
            {
                let backlogs = inner
                    .live_attachments
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                backlogs
                    .get("acct")
                    .map(|backlog| {
                        backlog
                            .items
                            .iter()
                            .map(|item| item.message_id.clone())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            },
        )
    };
    assert_eq!(installed, 2, "the newer actor is not retired");
    assert!(same_queue, "the newer actor keeps its queue");
    assert_eq!(
        ids,
        vec!["new".to_string()],
        "only the retiring backlog goes"
    );
}
