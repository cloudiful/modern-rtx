use super::*;

#[tokio::test]
async fn accept_message_rejects_invalid_inputs() {
    let state = state();
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "alice", "hi"))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "bob", "   "))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    assert!(matches!(
        state
            .accept_message_for_account("alice", request("nope", "bob", "hi"))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "bad;name", "hi"))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "", "hi"))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "bad\0name", "hi"))
            .await,
        Err(ApiError::InvalidRequest(_))
    ));
    let big = "x".repeat(MAX_BODY_BYTES + 1);
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "bob", &big))
            .await,
        Err(ApiError::PayloadTooLarge(_))
    ));
}

#[tokio::test]
async fn accept_message_is_idempotent_and_detects_conflict() {
    let state = state();
    let first = state
        .accept_message_for_account("alice", request(UUID_A, "bob", "hi"))
        .await
        .unwrap();
    let retry = state
        .accept_message_for_account("alice", request(UUID_A, "bob", "hi"))
        .await
        .unwrap();
    assert_eq!(first.message_id, retry.message_id);
    assert_eq!(first.route, retry.route);
    assert_eq!(first.gateway_outcome, retry.gateway_outcome);
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_A, "bob", "changed"))
            .await,
        Err(ApiError::Conflict(_))
    ));
}

#[tokio::test]
async fn an_accepted_dispatch_is_not_repeated_after_a_failed_outcome_write() {
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nsynthetic-outbound-image";
    let store = Arc::new(MemoryStore::new());
    let gateway = Arc::new(CountingGateway::new(GatewayOutcome::Accepted, false));
    let state =
        AppState::with_store_and_components(runtime_config(), store.clone(), gateway.clone());

    // The dispatch succeeds; storing its result fails. The evidence must
    // already be durable, so the retry below is idempotent.
    store.fail_next_outcome_writes(1);
    let first = state
        .accept_message_for_account("alice", image_request(UUID_A, "bob", "with image", PNG))
        .await
        .expect("the durable row is accepted even when the outcome write fails");
    assert_eq!(gateway.dispatches(), 1);
    assert_eq!(
        first.gateway_outcome,
        GatewayOutcome::Pending,
        "a result that could not be stored must not be reported as accepted"
    );
    assert!(first.image.is_some(), "the image was stored with the row");

    let retry = state
        .accept_message_for_account("alice", image_request(UUID_A, "bob", "with image", PNG))
        .await
        .expect("the retry returns the stored row");
    assert_eq!(retry.message_id, first.message_id);
    assert_eq!(
        gateway.dispatches(),
        1,
        "the retry must not send a second frame"
    );
    assert_eq!(state.messages().await.unwrap().len(), 1);
    assert_eq!(
        store
            .message_image(&first.message_id)
            .await
            .unwrap()
            .expect("image")
            .bytes,
        PNG
    );
}

#[tokio::test]
async fn a_cancelled_dispatch_leaves_a_durable_pending_row_and_no_stuck_lock() {
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nsynthetic-cancelled-image";
    let store = Arc::new(MemoryStore::new());
    let gateway = Arc::new(CountingGateway::new(GatewayOutcome::Accepted, true));
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        store.clone(),
        gateway.clone(),
    ));
    let key = send_lock_key("alice", UUID_A);

    let task = tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            state
                .accept_message_for_account("alice", image_request(UUID_A, "bob", "in flight", PNG))
                .await
        }
    });
    gateway.wait_entered().await;
    task.abort();
    assert!(task.await.is_err(), "the task was cancelled");

    // The row and its image were durable before the dispatch, so the
    // cancellation cannot erase them.
    let rows = state.messages().await.unwrap();
    assert_eq!(rows.len(), 1, "the pre-dispatch row survived");
    assert_eq!(
        rows[0].gateway_outcome,
        GatewayOutcome::Pending,
        "the interrupted dispatch claims nothing about the wire"
    );
    assert!(
        store
            .message_image(&rows[0].message_id)
            .await
            .unwrap()
            .is_some(),
        "the image was stored with the row"
    );
    wait_until(|| send_lock_entries(&state) == 0).await;
    assert_eq!(send_lock_refs(&state, &key), 0);

    // The retry is the ambiguous outcome: the frames may be on the wire, so
    // it returns the pending row instead of dispatching again.
    let retry = state
        .accept_message_for_account("alice", image_request(UUID_A, "bob", "in flight", PNG))
        .await
        .expect("the retry returns the pending row");
    assert_eq!(retry.message_id, rows[0].message_id);
    assert_eq!(retry.gateway_outcome, GatewayOutcome::Pending);
    assert_eq!(
        gateway.dispatches(),
        1,
        "an ambiguous dispatch is never re-sent automatically"
    );
    assert_eq!(send_lock_entries(&state), 0);
}

#[tokio::test]
async fn a_cancelled_waiter_leaves_no_stuck_send_lock() {
    let gateway = Arc::new(CountingGateway::new(GatewayOutcome::Accepted, true));
    let state = Arc::new(AppState::with_store_and_components(
        runtime_config(),
        Arc::new(MemoryStore::new()),
        gateway.clone(),
    ));
    let key = send_lock_key("alice", UUID_A);

    let first = tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            state
                .accept_message_for_account("alice", request(UUID_A, "bob", "one"))
                .await
        }
    });
    gateway.wait_entered().await;
    assert_eq!(send_lock_entries(&state), 1);

    // A second request for the same key waits on the gate; cancelling it
    // must not keep the entry alive after the holder finishes. Reference
    // counts here are the map entry, the holder's guard and its owned gate
    // guard (three), plus the waiter's guard while it waits (four).
    let second = tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            state
                .accept_message_for_account("alice", request(UUID_A, "bob", "one"))
                .await
        }
    });
    wait_until(|| send_lock_refs(&state, &key) >= 4).await;
    second.abort();
    assert!(second.await.is_err(), "the waiter was cancelled");
    wait_until(|| send_lock_refs(&state, &key) == 3).await;

    gateway.release();
    let first = first
        .await
        .expect("the holder finishes")
        .expect("the first send is accepted");
    assert_eq!(first.gateway_outcome, GatewayOutcome::Accepted);
    wait_until(|| send_lock_entries(&state) == 0).await;

    // The key is free again: a new send with a fresh id works normally.
    let next = state
        .accept_message_for_account("alice", request(UUID_B, "bob", "two"))
        .await
        .expect("a new send after cleanup");
    assert_eq!(next.gateway_outcome, GatewayOutcome::Accepted);
    assert_eq!(send_lock_entries(&state), 0);
}

#[tokio::test]
async fn message_capacity_is_rejected_not_evicted() {
    let state = AppState::new(Config {
        message_capacity: 1,
        ..runtime_config()
    });
    state
        .accept_message_for_account("alice", request(UUID_A, "bob", "one"))
        .await
        .unwrap();
    assert!(matches!(
        state
            .accept_message_for_account("alice", request(UUID_B, "bob", "two"))
            .await,
        Err(ApiError::CapacityExceeded(_))
    ));
    assert_eq!(state.messages().await.unwrap().len(), 1);
}

#[tokio::test]
async fn conversation_requires_distinct_known_peer() {
    let state = state();
    assert!(state.conversation("alice", "alice").await.is_err());
    assert!(state.conversation("alice", "mallory").await.is_err());
    state
        .accept_message_for_account("alice", request(UUID_A, "bob", "hi"))
        .await
        .unwrap();
    assert_eq!(state.conversation("alice", "bob").await.unwrap().len(), 1);
    assert_eq!(state.conversation("bob", "alice").await.unwrap().len(), 1);
}
