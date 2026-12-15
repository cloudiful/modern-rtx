use super::*;

fn offline_relay(store: Arc<dyn Store>) -> InboundRelay {
    let (events, _rx) = broadcast::channel(BROADCAST_CAPACITY);
    InboundRelay {
        store,
        events,
        capacity: DEFAULT_MESSAGE_CAPACITY,
        announced: std::sync::Mutex::new(AnnouncedInbound::default()),
        delivery_gate: None,
    }
}

async fn wait_for_gate(
    counter: &std::sync::atomic::AtomicUsize,
    expected: usize,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if counter.load(std::sync::atomic::Ordering::Acquire) >= expected {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn gated_relay(
    store: Arc<dyn Store>,
    gate: Arc<DeliveryGate>,
) -> (Arc<InboundRelay>, broadcast::Receiver<ServerEvent>) {
    let (events, rx) = broadcast::channel(BROADCAST_CAPACITY);
    (
        Arc::new(InboundRelay {
            store,
            events,
            capacity: DEFAULT_MESSAGE_CAPACITY,
            announced: std::sync::Mutex::new(AnnouncedInbound::default()),
            delivery_gate: Some(gate),
        }),
        rx,
    )
}

#[test]
fn the_announced_inbound_set_is_bounded() {
    let mut announced = AnnouncedInbound::default();
    for index in 0..MAX_ANNOUNCED_INBOUND + 32 {
        assert!(announced.claim(&format!("id-{index}")));
    }
    assert_eq!(announced.ids.len(), MAX_ANNOUNCED_INBOUND);
    assert_eq!(announced.order.len(), MAX_ANNOUNCED_INBOUND);
    // The newest id is still deduplicated.
    let newest = format!("id-{}", MAX_ANNOUNCED_INBOUND + 31);
    assert!(!announced.claim(&newest));
}

#[tokio::test]
async fn a_delivery_cancelled_before_insert_is_announced_once_on_retry() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let gate = Arc::new(DeliveryGate {
        before_insert: tokio::sync::watch::channel(false).0,
        after_insert: tokio::sync::watch::channel(true).0,
        before_reached: std::sync::atomic::AtomicUsize::new(0),
        after_reached: std::sync::atomic::AtomicUsize::new(0),
    });
    let (relay, mut events) = gated_relay(Arc::clone(&store), Arc::clone(&gate));
    let message = offline_message(None, "before-insert");

    let first = tokio::spawn({
        let relay = Arc::clone(&relay);
        let message = message.clone();
        async move { relay.deliver_inbound(message).await }
    });
    assert!(
        wait_for_gate(&gate.before_reached, 1, Duration::from_secs(2)).await,
        "the delivery reached the pre-insert pause"
    );
    first.abort();
    let _ = first.await;
    assert_eq!(
        store.message_count().await.expect("count"),
        0,
        "a delivery cancelled before the insert has no row"
    );
    assert!(events.try_recv().is_err(), "nothing was announced");

    gate.before_insert.send_replace(true);
    let id = relay
        .deliver_inbound(message.clone())
        .await
        .expect("the retry stores the message");
    assert_eq!(store.message_count().await.expect("count"), 1);
    assert!(matches!(
        events.recv().await.expect("announced once"),
        ServerEvent::Message(_)
    ));
    assert!(events.try_recv().is_err(), "one event only");

    let again = relay
        .deliver_inbound(message)
        .await
        .expect("a repeated delivery is idempotent");
    assert_eq!(again, id);
    assert_eq!(store.message_count().await.expect("count"), 1);
    assert!(
        events.try_recv().is_err(),
        "a repeated delivery emits no second event"
    );
}

#[tokio::test]
async fn a_delivery_cancelled_after_insert_is_announced_once_on_retry() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let gate = Arc::new(DeliveryGate {
        before_insert: tokio::sync::watch::channel(true).0,
        after_insert: tokio::sync::watch::channel(false).0,
        before_reached: std::sync::atomic::AtomicUsize::new(0),
        after_reached: std::sync::atomic::AtomicUsize::new(0),
    });
    let (relay, mut events) = gated_relay(Arc::clone(&store), Arc::clone(&gate));
    let message = offline_message(None, "after-insert");

    let first = tokio::spawn({
        let relay = Arc::clone(&relay);
        let message = message.clone();
        async move { relay.deliver_inbound(message).await }
    });
    assert!(
        wait_for_gate(&gate.after_reached, 1, Duration::from_secs(2)).await,
        "the delivery reached the post-insert pause"
    );
    first.abort();
    let _ = first.await;
    assert_eq!(
        store.message_count().await.expect("count"),
        1,
        "the row was persisted before the broadcast"
    );
    assert!(
        events.try_recv().is_err(),
        "the cancelled delivery did not announce"
    );

    gate.after_insert.send_replace(true);
    let id = relay
        .deliver_inbound(message.clone())
        .await
        .expect("the retry finds the stored row");
    assert_eq!(store.message_count().await.expect("count"), 1);
    assert!(matches!(
        events.recv().await.expect("the retry announces the row"),
        ServerEvent::Message(_)
    ));
    assert!(events.try_recv().is_err(), "one event only");

    let again = relay
        .deliver_inbound(message)
        .await
        .expect("a repeated delivery is idempotent");
    assert_eq!(again, id);
    assert!(
        events.try_recv().is_err(),
        "the retry did not emit a duplicate event"
    );
}

fn offline_message(create_time: Option<u32>, title: &str) -> InboundMessage {
    InboundMessage {
        account_id: "acct".to_string(),
        peer: "peer".to_string(),
        text: title.to_string(),
        message_id: crate::gateway::InboundMessageId::Offline {
            msg_id: "{THREAD}".to_string(),
            create_time,
            title: title.to_string(),
        },
        prefix: None,
    }
}

#[tokio::test]
async fn two_messages_of_one_offline_thread_are_stored_separately() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let relay = offline_relay(Arc::clone(&store));

    let first = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "one"))
        .await
        .expect("first record");
    let second = relay
        .deliver_inbound(offline_message(Some(1_700_000_050), "two"))
        .await
        .expect("second record");

    assert_ne!(
        first, second,
        "a shared MsgID must not collapse two queued messages"
    );
    assert_eq!(store.message_count().await.unwrap(), 2);
}

#[tokio::test]
async fn two_messages_of_one_thread_in_one_second_are_separated_by_title() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let relay = offline_relay(Arc::clone(&store));

    let first = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "<图片: one.png>"))
        .await
        .expect("first record");
    let second = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "<图片: two.png>"))
        .await
        .expect("second record");

    assert_ne!(
        first, second,
        "the same second and thread id must not collapse two different titles"
    );
    assert_eq!(store.message_count().await.unwrap(), 2);
}

#[tokio::test]
async fn an_identical_offline_record_is_the_only_indistinguishable_case() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let relay = offline_relay(Arc::clone(&store));

    let first = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "same"))
        .await
        .expect("first delivery");
    let second = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "same"))
        .await
        .expect("identical delivery");

    assert_eq!(
        first, second,
        "id, second and title are all equal: nothing on the wire separates them"
    );
    assert_eq!(store.message_count().await.unwrap(), 1);
}

#[tokio::test]
async fn a_repeated_offline_delivery_stores_one_row() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let relay = offline_relay(Arc::clone(&store));

    let first = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "one"))
        .await
        .expect("first delivery");
    let second = relay
        .deliver_inbound(offline_message(Some(1_700_000_000), "one"))
        .await
        .expect("repeated delivery");

    assert_eq!(
        first, second,
        "a re-pulled record is the same message, not a new one"
    );
    assert_eq!(store.message_count().await.unwrap(), 1);
}

#[tokio::test]
async fn a_record_without_a_timestamp_falls_back_to_its_title() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let relay = offline_relay(Arc::clone(&store));

    assert!(
        relay
            .deliver_inbound(offline_message(None, "one"))
            .await
            .is_some()
    );
    assert!(
        relay
            .deliver_inbound(offline_message(None, "two"))
            .await
            .is_some()
    );
    assert_eq!(store.message_count().await.unwrap(), 2);

    // The residual ambiguity is real: with no timestamp and the same title,
    // nothing on the wire separates the two records.
    assert!(
        relay
            .deliver_inbound(offline_message(None, "one"))
            .await
            .is_some()
    );
    assert_eq!(store.message_count().await.unwrap(), 2);
}

#[tokio::test]
async fn an_image_refresh_without_subscribers_is_still_published() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    // `offline_relay` drops its only receiver, so the broadcast has no
    // live subscriber at all.
    let relay = offline_relay(Arc::clone(&store));
    let id = relay
        .deliver_inbound(offline_message(None, "with-image"))
        .await
        .expect("message stored");
    store
        .save_message_image(&id, "image/png", b"png", OffsetDateTime::now_utc())
        .await
        .expect("image stored");

    assert_eq!(
        relay.attachment_ready("acct", &id).await,
        AttachmentAnnouncement::Published,
        "no live recipient is not a publication failure"
    );
}

#[tokio::test]
async fn an_image_refresh_is_published_to_an_unrelated_subscriber() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let (events, mut rx) = broadcast::channel(BROADCAST_CAPACITY);
    let relay = InboundRelay {
        store: Arc::clone(&store),
        events,
        capacity: DEFAULT_MESSAGE_CAPACITY,
        announced: std::sync::Mutex::new(AnnouncedInbound::default()),
        delivery_gate: None,
    };
    let id = relay
        .deliver_inbound(offline_message(None, "with-image"))
        .await
        .expect("message stored");
    store
        .save_message_image(&id, "image/png", b"png", OffsetDateTime::now_utc())
        .await
        .expect("image stored");
    while rx.try_recv().is_ok() {}

    assert_eq!(
        relay.attachment_ready("acct", &id).await,
        AttachmentAnnouncement::Published
    );
    let event = rx.try_recv().expect("the refresh was published");
    match event {
        ServerEvent::Message(message) => assert_eq!(message.message_id, id),
        _ => panic!("an image refresh publishes the refreshed message"),
    }
}
