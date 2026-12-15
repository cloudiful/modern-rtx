use modern_rtx_protocol::{GatewayOutcome, Realm, Route};

use super::*;
use crate::store::{MAX_DIRECTORY_ENTRY_PAGE, NewMessageFile, NewMessageImage};

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_700_000_000 + seconds).expect("valid instant")
}

async fn insert(
    store: &MemoryStore,
    message_id: &str,
    sender_id: &str,
    recipient_id: &str,
    body: &str,
    created_at: OffsetDateTime,
) {
    store
        .insert_message(
            NewMessage {
                message_id,
                sender_id,
                recipient_id,
                client_message_id: message_id,
                body,
                route: Route::LegacyGateway,
                gateway_outcome: GatewayOutcome::Accepted,
                created_at,
            },
            100,
        )
        .await
        .expect("insert message");
}

#[tokio::test]
async fn a_file_attachment_round_trips_and_does_not_merge_with_an_image() {
    let store = MemoryStore::new();
    let now = at(0);
    let message = |message_id: &'static str| NewMessage {
        message_id,
        sender_id: "me",
        recipient_id: "peer",
        client_message_id: "key-1",
        body: "see attached",
        route: Route::Native,
        gateway_outcome: GatewayOutcome::NotApplicable,
        created_at: now,
    };

    let stored = store
        .insert_message_with_attachment(
            message("m1"),
            Some(NewMessageAttachment::File(NewMessageFile {
                file_name: "quarterly report.pdf",
                bytes: b"synthetic",
            })),
            10,
        )
        .await
        .expect("store the file message");
    assert_eq!(
        stored.file,
        Some(modern_rtx_protocol::MessageFileInfo {
            file_name: "quarterly report.pdf".to_string(),
            byte_len: 9,
        })
    );
    assert!(stored.image.is_none());

    let read = store.message_file("m1").await.unwrap().expect("file");
    assert_eq!(read.file_name, "quarterly report.pdf");
    assert_eq!(read.bytes, b"synthetic");

    // The same idempotency key with a different kind is a conflict, never a
    // silent replacement.
    assert!(matches!(
        store
            .insert_message_with_attachment(
                message("m1"),
                Some(NewMessageAttachment::Image(NewMessageImage {
                    content_type: "image/png",
                    bytes: b"png",
                })),
                10,
            )
            .await,
        Err(StoreError::IdempotencyConflict)
    ));
}

#[tokio::test]
async fn recent_conversations_group_by_peer_and_order_newest_first() {
    let store = MemoryStore::new();
    store
        .upsert_account("me", "Me", Realm::Rtx, at(0))
        .await
        .unwrap();
    insert(&store, "m1", "me", "peer-a", "first", at(10)).await;
    insert(&store, "m2", "me", "peer-b", "other", at(20)).await;
    insert(&store, "m3", "peer-a", "me", "reply", at(30)).await;

    let summaries = store.recent_conversations("me", 10).await.unwrap();
    let ids: Vec<&str> = summaries
        .iter()
        .map(|summary| summary.peer_id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["peer-a", "peer-b"],
        "one row per peer, newest first"
    );
    assert_eq!(summaries[0].last_body, "reply");
    assert_eq!(summaries[0].last_route, Route::LegacyGateway);
    assert!(!summaries[0].native);
}

#[tokio::test]
async fn a_peer_with_only_inbound_messages_appears() {
    let store = MemoryStore::new();
    insert(&store, "m1", "peer-in", "me", "hello", at(10)).await;

    let summaries = store.recent_conversations("me", 10).await.unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].peer_id, "peer-in");
}

#[tokio::test]
async fn recent_conversations_clamp_the_limit() {
    let store = MemoryStore::new();
    for index in 0..5 {
        let peer = format!("peer-{index}");
        let id = format!("m{index}");
        insert(&store, &id, "me", &peer, "x", at(index)).await;
    }
    assert_eq!(store.recent_conversations("me", 2).await.unwrap().len(), 2);
    assert!(
        store
            .recent_conversations("me", 0)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .recent_conversations("me", MAX_RECENT_CONVERSATIONS + 50)
            .await
            .unwrap()
            .len(),
        5
    );
}

#[tokio::test]
async fn legacy_peers_are_per_owner_and_upserted() {
    let store = MemoryStore::new();
    store
        .upsert_account("me", "Me", Realm::Rtx, at(0))
        .await
        .unwrap();
    store
        .upsert_legacy_peer("me", "peer-a", Some("peer-a"), at(1))
        .await
        .unwrap();
    store
        .upsert_legacy_peer("me", "peer-a", Some("peer-a"), at(2))
        .await
        .unwrap();
    store
        .upsert_legacy_peer("me", "peer-b", None, at(3))
        .await
        .unwrap();

    let peers = store.legacy_peers("me").await.unwrap();
    assert_eq!(peers.len(), 2);
    assert_eq!(peers[0].peer_id, "peer-a");
    assert_eq!(peers[0].updated_at, at(2));
    assert!(store.legacy_peers("someone-else").await.unwrap().is_empty());
}

#[tokio::test]
async fn a_manual_contact_survives_traffic_and_alone_is_deletable() {
    let store = MemoryStore::new();
    store
        .upsert_account("me", "Me", Realm::Rtx, at(0))
        .await
        .unwrap();
    store
        .add_manual_contact("me", "peer-a", Some("备注"), at(1))
        .await
        .unwrap();
    // Traffic mentions the same name: the manual row and its remark stay.
    store
        .upsert_legacy_peer("me", "peer-a", Some("peer-a"), at(2))
        .await
        .unwrap();
    store
        .upsert_legacy_peer("me", "traffic-peer", Some("traffic-peer"), at(3))
        .await
        .unwrap();

    let peers = store.legacy_peers("me").await.unwrap();
    assert_eq!(peers.len(), 2, "one peer is always one row");
    let manual = peers.iter().find(|row| row.peer_id == "peer-a").unwrap();
    assert_eq!(manual.source, ContactSource::Manual);
    assert_eq!(manual.remark.as_deref(), Some("备注"));

    let cleared = store
        .set_contact_remark("me", "peer-a", None, at(4))
        .await
        .unwrap();
    assert_eq!(cleared.remark, None);
    assert_eq!(
        store
            .set_contact_remark("me", "peer-a", Some("客户"), at(5))
            .await
            .unwrap()
            .remark
            .as_deref(),
        Some("客户")
    );

    assert!(matches!(
        store
            .set_contact_remark("me", "traffic-peer", Some("x"), at(6))
            .await,
        Err(StoreError::ContactReadOnly)
    ));
    assert!(matches!(
        store.delete_contact("me", "traffic-peer").await,
        Err(StoreError::ContactReadOnly)
    ));
    assert!(store.delete_contact("me", "peer-a").await.unwrap());
    assert_eq!(store.legacy_peers("me").await.unwrap().len(), 1);
}

#[tokio::test]
async fn deleting_a_conversation_removes_only_the_callers_rows() {
    let store = MemoryStore::new();
    for account in ["me", "other-caller"] {
        store
            .upsert_account(account, account, Realm::Rtx, at(0))
            .await
            .unwrap();
    }
    insert(&store, "m1", "me", "shared-peer", "one", at(1)).await;
    insert(&store, "m2", "other-caller", "shared-peer", "two", at(2)).await;

    assert_eq!(
        store
            .delete_conversation("me", "shared-peer")
            .await
            .unwrap(),
        1
    );
    assert!(
        store
            .conversation("me", "shared-peer")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .conversation("other-caller", "shared-peer")
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn logout_revokes_only_sessions_created_at_or_before_the_cutoff() {
    let store = MemoryStore::new();
    store
        .upsert_account("me", "Me", Realm::Rtx, at(0))
        .await
        .unwrap();
    let expiry = at(10_000);
    store
        .create_session(TokenDigest::of("before"), "me", at(10), expiry, 8, false)
        .await
        .unwrap();
    // A sign-in that completed after the logout request arrived: its
    // session is newer than the cutoff and must survive.
    store
        .create_session(TokenDigest::of("after"), "me", at(30), expiry, 8, false)
        .await
        .unwrap();

    let outcome = store.logout_account("me", at(20), at(40)).await.unwrap();

    assert_eq!(outcome.revoked_sessions, 1);
    assert!(
        !outcome.suppressed,
        "a live session survived the cutoff, so the account is not signed out"
    );
    assert!(
        store
            .session(&TokenDigest::of("before"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .session(&TokenDigest::of("after"))
            .await
            .unwrap()
            .is_some(),
        "a stale logout cannot defeat a later sign-in"
    );
    assert!(!store.is_session_suppressed("me").await.unwrap());
}

#[tokio::test]
async fn a_logout_with_no_live_session_is_suppressed_until_cleared() {
    let store = MemoryStore::new();
    store
        .upsert_account("me", "Me", Realm::Rtx, at(0))
        .await
        .unwrap();
    store
        .create_session(TokenDigest::of("only"), "me", at(10), at(1_000), 8, false)
        .await
        .unwrap();

    let outcome = store.logout_account("me", at(20), at(30)).await.unwrap();

    assert_eq!(outcome.revoked_sessions, 1);
    assert!(outcome.suppressed);
    assert!(store.is_session_suppressed("me").await.unwrap());
    assert!(
        !store.is_session_suppressed("someone-else").await.unwrap(),
        "suppression is per account"
    );

    store.clear_session_suppressed("me", at(40)).await.unwrap();
    assert!(
        !store.is_session_suppressed("me").await.unwrap(),
        "only an explicit sign-in clears the suppression"
    );
}

fn directory_snapshot(
    departments: &[(&str, &str)],
    members: &[(u32, &str, &str, &[&str])],
) -> modern_rtx_legacy_protocol::DirectorySnapshot {
    modern_rtx_legacy_protocol::DirectorySnapshot {
        pro_version: "11".to_string(),
        dept_version: "22".to_string(),
        departments: departments
            .iter()
            .map(
                |(id, version)| modern_rtx_legacy_protocol::DirectoryDepartment {
                    id: (*id).to_string(),
                    version: (*version).to_string(),
                },
            )
            .collect(),
        members: members
            .iter()
            .map(
                |(uin, nick, name, departments)| modern_rtx_legacy_protocol::DirectoryMember {
                    uin: *uin,
                    nick: (*nick).to_string(),
                    name: (*name).to_string(),
                    gender: "1".to_string(),
                    departments: departments
                        .iter()
                        .map(|department| (*department).to_string())
                        .collect(),
                },
            )
            .collect(),
    }
}

fn sample_snapshot() -> modern_rtx_legacy_protocol::DirectorySnapshot {
    directory_snapshot(
        &[("root", "3"), ("ops", "4")],
        &[
            (1002, "Bob", "Bob Li", &["root"]),
            (1001, "Alice", "Alice Chen", &["root", "ops"]),
        ],
    )
}

#[tokio::test]
async fn a_directory_snapshot_is_paged_searched_and_account_isolated() {
    let store = MemoryStore::new();
    for account in ["me", "someone-else"] {
        store
            .upsert_account(account, account, Realm::Rtx, at(0))
            .await
            .unwrap();
    }
    store
        .replace_directory("me", &sample_snapshot(), at(1))
        .await
        .unwrap();

    let first_page = store.directory_entries("me", 0, 1).await.unwrap();
    assert_eq!(first_page.len(), 1);
    assert_eq!(first_page[0].uin, 1001);
    assert_eq!(first_page[0].account, "Alice");
    assert_eq!(first_page[0].display_name, "Alice Chen");

    let second_page = store.directory_entries("me", 1, 1).await.unwrap();
    assert_eq!(second_page[0].uin, 1002);
    assert!(
        store
            .directory_entries("me", 2, 1)
            .await
            .unwrap()
            .is_empty(),
        "paging stops at the end of the snapshot"
    );

    // The account name and the display name are both searchable, and the
    // match ignores ASCII case while keeping the stored casing.
    assert_eq!(
        store.search_directory("me", "alice", 0, 10).await.unwrap()[0].account,
        "Alice"
    );
    assert_eq!(
        store.search_directory("me", "CHEN", 0, 10).await.unwrap()[0].display_name,
        "Alice Chen"
    );
    assert!(
        store
            .search_directory("me", "nobody", 0, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .search_directory("me", "", 0, 10)
            .await
            .unwrap()
            .is_empty(),
        "an empty query matches nothing instead of everything"
    );

    assert_eq!(
        store.directory_departments("me", 1001).await.unwrap(),
        vec!["root".to_string(), "ops".to_string()]
    );
    assert!(
        store
            .directory_entries("someone-else", 0, 10)
            .await
            .unwrap()
            .is_empty(),
        "a snapshot is never visible to another account"
    );
}

#[tokio::test]
async fn directory_search_treats_like_wildcards_as_literals() {
    let store = MemoryStore::new();
    store
        .upsert_account("me", "Me", Realm::Rtx, at(0))
        .await
        .unwrap();
    store
        .replace_directory(
            "me",
            &directory_snapshot(
                &[("root", "1")],
                &[
                    (1, "a%b", "A", &["root"]),
                    (2, "axb", "B", &["root"]),
                    (3, "a_b", "C", &["root"]),
                ],
            ),
            at(1),
        )
        .await
        .unwrap();

    let accounts: Vec<String> = store
        .search_directory("me", "%b", 0, 10)
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.account)
        .collect();
    assert_eq!(accounts, vec!["a%b".to_string()]);
    assert_eq!(
        store.search_directory("me", "a_", 0, 10).await.unwrap()[0].account,
        "a_b"
    );
    assert!(
        matches!(
            store
                .search_directory("me", "x", 0, MAX_DIRECTORY_ENTRY_PAGE + 1)
                .await,
            Err(StoreError::DirectoryPageTooLarge { .. })
        ),
        "a page larger than the fixed bound is refused"
    );
    assert!(matches!(
        store.search_directory("me", &"x".repeat(65), 0, 10).await,
        Err(StoreError::InvalidDirectoryQuery)
    ));
}

#[tokio::test]
async fn a_rejected_snapshot_and_a_failed_sync_keep_the_previous_directory() {
    let store = MemoryStore::new();
    store
        .upsert_account("me", "Me", Realm::Rtx, at(0))
        .await
        .unwrap();
    store
        .replace_directory("me", &sample_snapshot(), at(1))
        .await
        .unwrap();

    let mut broken = sample_snapshot();
    broken.members[0].departments = vec!["nowhere".to_string()];
    assert!(matches!(
        store.replace_directory("me", &broken, at(2)).await,
        Err(StoreError::InvalidDirectorySnapshot(
            "membership of an unknown department"
        ))
    ));
    assert_eq!(
        store.directory_entries("me", 0, 10).await.unwrap().len(),
        2,
        "a rejected snapshot leaves the old rows in place"
    );

    store
        .record_directory_failure("me", DirectoryFailureCode::Timeout, at(3))
        .await
        .unwrap();
    let status = store.directory_status("me").await.unwrap().unwrap();
    assert_eq!(status.state, DirectorySyncState::Failed);
    assert_eq!(status.failure, Some(DirectoryFailureCode::Timeout));
    assert_eq!(status.pro_version.as_deref(), Some("11"));
    assert_eq!(status.member_count, 2);
    assert_eq!(status.synced_at, Some(at(1)));
    assert_eq!(status.last_attempt_at, at(3));
    assert_eq!(
        store.directory_entries("me", 0, 10).await.unwrap().len(),
        2,
        "a failed sync keeps the previous snapshot readable"
    );

    // A successful sync clears the failure and replaces the snapshot whole:
    // the old members are gone, not merged into the new one.
    store
        .replace_directory(
            "me",
            &directory_snapshot(&[("root", "9")], &[(7, "Carol", "Carol Wu", &["root"])]),
            at(4),
        )
        .await
        .unwrap();
    let status = store.directory_status("me").await.unwrap().unwrap();
    assert_eq!(status.state, DirectorySyncState::Synced);
    assert_eq!(status.failure, None);
    assert_eq!(status.member_count, 1);
    assert_eq!(status.department_count, 1);
    assert_eq!(
        store.directory_entries("me", 0, 10).await.unwrap()[0].account,
        "Carol"
    );
    assert!(matches!(
        store.directory_departments("me", 1001).await,
        Err(StoreError::NotFound { .. })
    ));
}

#[tokio::test]
async fn a_directory_write_requires_a_known_account() {
    let store = MemoryStore::new();
    assert!(matches!(
        store
            .replace_directory("ghost", &sample_snapshot(), at(1))
            .await,
        Err(StoreError::NotFound { entity: "account" })
    ));
    assert!(matches!(
        store
            .record_directory_failure("ghost", DirectoryFailureCode::Transport, at(1))
            .await,
        Err(StoreError::NotFound { entity: "account" })
    ));
    assert!(store.directory_status("ghost").await.unwrap().is_none());
}
