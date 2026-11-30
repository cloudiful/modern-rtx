use std::sync::Arc;

use modern_rtx_protocol::Realm;
use modern_rtx_server::store::{PostgresStore, Store, postgres};
use sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection, TransactionTrait};

/// An isolated attachment root for one regression.
///
/// The directory is removed when the guard is dropped, so a failed run leaves
/// no staged file and no scratch behind.
struct AttachmentRoot(std::path::PathBuf);

impl AttachmentRoot {
    fn new() -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "modern-rtx-pg-attachments-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&path).expect("create attachment root");
        Self(path)
    }

    fn images(&self) -> std::path::PathBuf {
        self.0.join("images")
    }

    /// The stored files of one kind, sorted by name.
    fn stored(&self, kind: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.0.join(kind))
            .expect("read attachment directory")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for AttachmentRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Connect to the dedicated test database named by
/// `MODERN_RTX_TEST_DATABASE_URL` after verifying its identity and ownership.
///
/// There is no fallback to the runtime `DATABASE_URL`. Only a database whose
/// name is a task/CI test identifier and whose comment declares it owned by
/// modern-rtx is accepted, so the focused regressions cannot silently write
/// into a runtime or production database.
async fn connect_owned_test_database() -> (String, DatabaseConnection) {
    let url = std::env::var("MODERN_RTX_TEST_DATABASE_URL")
        .expect("MODERN_RTX_TEST_DATABASE_URL is required for focused PostgreSQL regressions");
    let mut opts = ConnectOptions::new(url.clone());
    opts.sqlx_logging(false);
    let admin = Database::connect(opts)
        .await
        .unwrap_or_else(|_| panic!("test database connection failed"));
    let row = admin
        .query_one_raw(sea_orm::Statement::from_string(
            sea_orm::DbBackend::Postgres,
            "SELECT current_database() AS name, \
             shobj_description(oid, 'pg_database') AS owner \
             FROM pg_database WHERE datname = current_database()",
        ))
        .await
        .unwrap_or_else(|_| panic!("test database identity query failed"))
        .unwrap_or_else(|| panic!("test database identity query returned no row"));
    let name: String = row
        .try_get("", "name")
        .unwrap_or_else(|_| panic!("test database name is missing"));
    let owner: Option<String> = row.try_get("", "owner").ok().flatten();
    if !is_test_database_name(&name) {
        panic!("MODERN_RTX_TEST_DATABASE_URL must name a dedicated modern-rtx test database");
    }
    let owns_database = owner
        .as_deref()
        .is_some_and(|owner| owner.starts_with("Owned by modern-rtx"));
    if !owns_database {
        panic!("MODERN_RTX_TEST_DATABASE_URL database is not owned by modern-rtx");
    }
    (url, admin)
}

/// Removes a connection string from a driver error text.
///
/// The diagnostic is only useful without the credentials, so anything that
/// looks like a URL is replaced before the text is printed.
fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("://") {
        out.push_str(&rest[..start]);
        out.push_str("://<redacted>");
        let tail = &rest[start + 3..];
        match tail.find(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
            Some(end) => rest = &tail[end..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The accepted dedicated test-database name shapes.
///
/// `modern_rtx_issue_<digits>` is the per-issue developer database,
/// `modern_rtx_task_<safe-id>` is any other task-owned database, and
/// `modern_rtx_ci_<run>_<attempt>` is the ephemeral release-verification
/// database. The ownership comment is checked separately.
fn is_test_database_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("modern_rtx_issue_") {
        return !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit());
    }
    if let Some(rest) = name.strip_prefix("modern_rtx_task_") {
        return !rest.is_empty()
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    }
    if let Some(rest) = name.strip_prefix("modern_rtx_ci_") {
        let parts: Vec<&str> = rest.split('_').collect();
        return parts.len() == 2
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()));
    }
    false
}

#[tokio::test]
#[ignore = "requires MODERN_RTX_TEST_DATABASE_URL for an owned modern-rtx test database"]
async fn attachments_survive_a_reconnect_and_respect_ownership() {
    let (url, admin) = connect_owned_test_database().await;
    let name = format!("p1f_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {name}"))
        .await
        .expect("test schema creation failed");
    let root = AttachmentRoot::new();
    let result = async {
        let mut opts = ConnectOptions::new(url.clone());
        opts.sqlx_logging(false).set_schema_search_path(&name);
        let db = Database::connect(opts.clone())
            .await
            .map_err(|_| "schema connection failed")?;
        postgres::migrate(&db)
            .await
            .map_err(|_| "initial migration failed")?;
        let store = PostgresStore::from_connection_with_attachments(db.clone(), &root.0)
            .await
            .map_err(|_| "store init failed")?;
        // A second, independent pool over the same schema and the same
        // attachment root.
        let other = Database::connect(opts.clone())
            .await
            .map_err(|_| "second connection failed")?;
        let other = PostgresStore::from_connection_with_attachments(other, &root.0)
            .await
            .map_err(|_| "second store failed")?;
        let now = time::OffsetDateTime::UNIX_EPOCH;
        check_attachments(&store, &other, now, &root, &url, &name).await
    }
    .await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {name} CASCADE"))
        .await
        .expect("test schema cleanup failed");
    result.expect("attachment regression failed");
}

async fn check_attachments(
    a: &PostgresStore,
    b: &PostgresStore,
    now: time::OffsetDateTime,
    root: &AttachmentRoot,
    url: &str,
    schema: &str,
) -> Result<(), &'static str> {
    use modern_rtx_protocol::{GatewayOutcome, Route};
    use modern_rtx_server::store::{NewMessage, NewMessageAttachment, NewMessageImage, StoreError};
    fn message<'a>(
        id: &'a str,
        key: &'a str,
        body: &'a str,
        now: time::OffsetDateTime,
    ) -> NewMessage<'a> {
        NewMessage {
            message_id: id,
            client_message_id: key,
            sender_id: "alice",
            recipient_id: "bob",
            body,
            created_at: now,
            route: Route::Native,
            gateway_outcome: GatewayOutcome::NotApplicable,
        }
    }
    let image_bytes = b"png-bytes";
    let stored = a
        .insert_message_with_attachment(
            message("m-image", "key-image", "with image", now),
            Some(NewMessageAttachment::Image(NewMessageImage {
                content_type: "image/png",
                bytes: image_bytes,
            })),
            10,
        )
        .await
        .map_err(|_| "attachment insert failed")?;
    if stored.image.is_none() {
        return Err("the stored message does not announce its image");
    }
    // The bytes are read back through an independent pool.
    let read = b
        .message_image("m-image")
        .await
        .map_err(|_| "image read failed")?
        .ok_or("the image is missing")?;
    if read.bytes != image_bytes || read.content_type != "image/png" {
        return Err("the image bytes or media type changed");
    }
    // An identical retry returns the stored message and creates no second
    // file.
    let retry = a
        .insert_message_with_attachment(
            message("m-image-again", "key-image", "with image", now),
            Some(NewMessageAttachment::Image(NewMessageImage {
                content_type: "image/png",
                bytes: image_bytes,
            })),
            10,
        )
        .await
        .map_err(|_| "retry failed")?;
    if retry.message_id != stored.message_id || retry.image != stored.image {
        return Err("the retry did not return the stored message");
    }
    if root.stored("images").len() != 1 {
        return Err("the retry wrote a second image file");
    }
    // A different account cannot read or overwrite the attachment.
    if b.message_image_for("mallory", "m-image")
        .await
        .map_err(|_| "owner read failed")?
        .is_some()
    {
        return Err("a foreign account read the image");
    }
    if !matches!(
        b.save_message_image_for("mallory", "m-image", "image/png", b"other-bytes", now,)
            .await,
        Err(StoreError::NotFound { .. })
    ) {
        return Err("a foreign account overwrote the image");
    }
    // A changed body under the same idempotency key conflicts and leaves no
    // staged file and no metadata behind.
    if !matches!(
        a.insert_message_with_attachment(
            message("m-image-third", "key-image", "changed", now),
            Some(NewMessageAttachment::Image(NewMessageImage {
                content_type: "image/png",
                bytes: b"third-bytes",
            })),
            10,
        )
        .await,
        Err(StoreError::IdempotencyConflict)
    ) {
        return Err("the changed body did not conflict");
    }
    if root.stored("images").len() != 1 {
        return Err("the conflict left a staged image file behind");
    }
    // The capacity bound is checked before anything is staged.
    if !matches!(
        a.insert_message_with_attachment(
            message("m-over-capacity", "key-over-capacity", "over capacity", now),
            Some(NewMessageAttachment::Image(NewMessageImage {
                content_type: "image/png",
                bytes: b"never-stored",
            })),
            0,
        )
        .await,
        Err(StoreError::MessageCapacity { max: 0 })
    ) {
        return Err("the capacity bound did not reject the insert");
    }
    if root.stored("images").len() != 1 {
        return Err("the rejected insert left a staged image file behind");
    }
    // An ordinary file travels the same path.
    a.insert_message_with_attachment(
        message("m-file", "key-file", "with file", now),
        Some(NewMessageAttachment::File(
            modern_rtx_server::store::NewMessageFile {
                file_name: "notes.txt",
                bytes: b"file-bytes",
            },
        )),
        10,
    )
    .await
    .map_err(|_| "file insert failed")?;
    let file = b
        .message_file("m-file")
        .await
        .map_err(|_| "file read failed")?
        .ok_or("the file is missing")?;
    if file.bytes != b"file-bytes" || file.file_name != "notes.txt" {
        return Err("the file bytes or name changed");
    }
    if root.stored("files").len() != 1 {
        return Err("the file was not stored exactly once");
    }
    // A message without an attachment reads as none.
    a.insert_message(message("m-plain", "key-plain", "plain", now), 10)
        .await
        .map_err(|_| "plain insert failed")?;
    if b.message_image("m-plain")
        .await
        .map_err(|_| "plain read failed")?
        .is_some()
        || b.message_file("m-plain")
            .await
            .map_err(|_| "plain file read failed")?
            .is_some()
    {
        return Err("a message without an attachment reported one");
    }
    // A second conversation with its own attachment is not touched by the
    // deletion of the first one.
    a.insert_message_with_attachment(
        NewMessage {
            message_id: "m-carol",
            client_message_id: "key-carol",
            sender_id: "alice",
            recipient_id: "carol",
            body: "with carol",
            created_at: now,
            route: Route::Native,
            gateway_outcome: GatewayOutcome::NotApplicable,
        },
        Some(NewMessageAttachment::Image(NewMessageImage {
            content_type: "image/png",
            bytes: b"carol-bytes",
        })),
        10,
    )
    .await
    .map_err(|_| "the second conversation insert failed")?;
    if root.stored("images").len() != 2 {
        return Err("the second image file was not stored");
    }
    // The bytes survive a completely fresh connection over the same schema.
    let mut fresh_opts = ConnectOptions::new(url.to_string());
    fresh_opts
        .sqlx_logging(false)
        .set_schema_search_path(schema.to_string());
    let fresh = Database::connect(fresh_opts)
        .await
        .map_err(|_| "fresh connection failed")?;
    let fresh = PostgresStore::from_connection_with_attachments(fresh, &root.0)
        .await
        .map_err(|_| "fresh store failed")?;
    let reread = fresh
        .message_image("m-image")
        .await
        .map_err(|_| "fresh image read failed")?
        .ok_or("the image is missing after a reconnect")?;
    if reread.bytes != image_bytes {
        return Err("the image bytes changed across a reconnect");
    }
    // The deletion removes the metadata and the files of the deleted messages
    // only: the second conversation keeps its own attachment.
    if a.delete_conversation("alice", "bob")
        .await
        .map_err(|_| "deletion failed")?
        != 3
    {
        return Err("the deletion did not remove the expected messages");
    }
    if root.stored("images").len() != 1 || !root.stored("files").is_empty() {
        return Err("the deletion did not remove exactly its own files");
    }
    if b.message_image("m-image")
        .await
        .map_err(|_| "deleted read failed")?
        .is_some()
        || b.message_file("m-file")
            .await
            .map_err(|_| "deleted file read failed")?
            .is_some()
    {
        return Err("a deleted message still reports an attachment");
    }
    if b.message_image("m-carol")
        .await
        .map_err(|_| "kept read failed")?
        .is_none()
    {
        return Err("the surviving conversation lost its attachment");
    }
    // A missing file on disk is a typed failure, and the row stays.
    let image_path = root
        .images()
        .join(root.stored("images").first().expect("the image file"));
    std::fs::remove_file(&image_path).expect("remove the image file");
    if !matches!(
        b.message_image("m-carol").await,
        Err(StoreError::ImageUnavailable)
    ) {
        return Err("the missing image file was not reported as unavailable");
    }
    // A file of the wrong length is refused the same way.
    std::fs::write(&image_path, b"short").expect("write a short image file");
    if !matches!(
        b.message_image("m-carol").await,
        Err(StoreError::ImageUnavailable)
    ) {
        return Err("the corrupt image file was not reported as unavailable");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires MODERN_RTX_TEST_DATABASE_URL for an owned modern-rtx test database"]
async fn the_store_trait_serves_the_whole_contract() {
    let (url, admin) = connect_owned_test_database().await;
    let name = format!("p1g_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {name}"))
        .await
        .expect("test schema creation failed");
    let root = AttachmentRoot::new();
    let result = async {
        let mut opts = ConnectOptions::new(url.clone());
        opts.sqlx_logging(false).set_schema_search_path(&name);
        let db = Database::connect(opts.clone())
            .await
            .map_err(|_| "schema connection failed")?;
        postgres::migrate(&db)
            .await
            .map_err(|_| "initial migration failed")?;
        // The backend is used through the trait, as the runtime uses it.
        let store: Arc<dyn Store> = Arc::new(
            PostgresStore::from_connection_with_attachments(db.clone(), &root.0)
                .await
                .map_err(|_| "store init failed")?,
        );
        let other: Arc<dyn Store> = Arc::new(
            PostgresStore::from_connection_with_attachments(
                Database::connect(opts.clone())
                    .await
                    .map_err(|_| "second connection failed")?,
                &root.0,
            )
            .await
            .map_err(|_| "second store failed")?,
        );
        check_the_trait(&store, &other, time::OffsetDateTime::UNIX_EPOCH).await
    }
    .await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {name} CASCADE"))
        .await
        .expect("test schema cleanup failed");
    result.expect("store trait regression failed");
}

/// Exercises the whole `Store` contract through `dyn Store`.
///
/// Every read goes through the second, independent connection, so a value that
/// only exists in the writer's memory cannot satisfy an assertion.
async fn check_the_trait(
    store: &Arc<dyn Store>,
    other: &Arc<dyn Store>,
    now: time::OffsetDateTime,
) -> Result<(), &'static str> {
    use modern_rtx_protocol::{GatewayOutcome, Route};
    use modern_rtx_server::store::{
        LegacyBinding, LegacyConfig, NewMessage, NewMessageAttachment, NewMessageImage, StoreError,
        TokenDigest,
    };
    fn message<'a>(
        id: &'a str,
        key: &'a str,
        body: &'a str,
        now: time::OffsetDateTime,
    ) -> NewMessage<'a> {
        NewMessage {
            message_id: id,
            client_message_id: key,
            sender_id: "alice",
            recipient_id: "bob",
            body,
            created_at: now,
            route: Route::LegacyGateway,
            gateway_outcome: GatewayOutcome::Pending,
        }
    }

    // Accounts and enrollment survive an independent connection.
    store
        .upsert_account("alice", "Alice", Realm::Rtx, now)
        .await
        .map_err(|_| "account insert failed")?;
    store
        .set_enrolled("alice", now)
        .await
        .map_err(|_| "enroll failed")?;
    let account = other
        .account("alice")
        .await
        .map_err(|_| "account lookup failed")?
        .ok_or("the account is missing")?;
    if account.display_name != "Alice" || !account.native_enrolled {
        return Err("the account did not survive the independent connection");
    }
    // A repeated upsert keeps the enrollment.
    store
        .upsert_account("alice", "Alice again", Realm::Rtx, now)
        .await
        .map_err(|_| "account refresh failed")?;
    if !other
        .is_enrolled("alice")
        .await
        .map_err(|_| "enrollment lookup failed")?
    {
        return Err("the repeated upsert reset the enrollment");
    }

    // Sessions.
    let token = TokenDigest::of("p1g-session");
    let expires = now + time::Duration::seconds(60);
    store
        .create_session(token, "alice", now, expires, 4, true)
        .await
        .map_err(|_| "session insert failed")?;
    if other
        .session(&token)
        .await
        .map_err(|_| "session lookup failed")?
        .is_none()
    {
        return Err("the session did not survive the independent connection");
    }
    if !store
        .consume_provisional_session(&token, now)
        .await
        .map_err(|_| "activation failed")?
    {
        return Err("the provisional session was not activated");
    }

    // Contacts. Both accounts must exist, exactly as the foreign keys of the
    // temporary SQLite backend require.
    store
        .upsert_account("bob", "Bob", Realm::Rtx, now)
        .await
        .map_err(|_| "peer account insert failed")?;
    store
        .upsert_contact("alice", "bob", Some("Bob"), now)
        .await
        .map_err(|_| "contact insert failed")?;
    if other
        .contacts("alice")
        .await
        .map_err(|_| "contact lookup failed")?
        .len()
        != 1
    {
        return Err("the contact did not survive the independent connection");
    }

    // Legacy binding and configuration.
    let config = LegacyConfig {
        rtx_host: "localhost".into(),
        rtx_port: 8000,
        rtx_account: "alice-rtx".into(),
    };
    store
        .bind_legacy(
            "alice",
            LegacyBinding::new([7; 16], None, None),
            config.clone(),
            now,
        )
        .await
        .map_err(|_| "bind failed")?;
    if other
        .legacy_config_owner("alice-rtx")
        .await
        .map_err(|_| "owner lookup failed")?
        .as_deref()
        != Some("alice")
        || !matches!(
            other.legacy_binding_and_config("alice").await,
            Ok(Some((_, Some(_))))
        )
    {
        return Err("the binding did not survive the independent connection");
    }

    // A message, its idempotency and its gateway outcome.
    let stored = store
        .insert_message(message("m-pending", "key-pending", "hello", now), 100)
        .await
        .map_err(|_| "message insert failed")?;
    if stored.gateway_outcome != GatewayOutcome::Pending {
        return Err("the pre-dispatch row does not carry the pending outcome");
    }
    // The same key with another message id returns the stored row.
    let retry = other
        .insert_message(message("m-pending-again", "key-pending", "hello", now), 100)
        .await
        .map_err(|_| "retry failed")?;
    if retry.message_id != stored.message_id || retry.gateway_outcome != GatewayOutcome::Pending {
        return Err("the retry did not return the stored row");
    }
    // The same key with another body conflicts.
    if !matches!(
        store
            .insert_message(
                message("m-pending-third", "key-pending", "changed", now),
                100
            )
            .await,
        Err(StoreError::IdempotencyConflict)
    ) {
        return Err("the changed body did not conflict");
    }
    // The outcome transitions once, and only from the pending state.
    let accepted = other
        .record_gateway_outcome(&stored.message_id, GatewayOutcome::Accepted)
        .await
        .map_err(|_| "outcome transition failed")?;
    if accepted.gateway_outcome != GatewayOutcome::Accepted {
        return Err("the outcome did not transition");
    }
    let refused = store
        .record_gateway_outcome(&stored.message_id, GatewayOutcome::Refused)
        .await
        .map_err(|_| "second outcome transition failed")?;
    if refused.gateway_outcome != GatewayOutcome::Accepted {
        return Err("a settled outcome was overwritten");
    }
    // Every stored outcome spelling round-trips, including the upload
    // failures the durable backend must be able to report.
    let upload = store
        .insert_message(message("m-upload", "key-upload", "upload", now), 100)
        .await
        .map_err(|_| "upload message insert failed")?;
    let failed = other
        .record_gateway_outcome(&upload.message_id, GatewayOutcome::FileUploadFailed)
        .await
        .map_err(|_| "upload failure outcome failed")?;
    if failed.gateway_outcome != GatewayOutcome::FileUploadFailed {
        return Err("the upload failure outcome was not stored");
    }

    // An inbound message is stored under the peer's key and is deduplicated
    // the same way.
    let inbound = store
        .insert_message(
            NewMessage {
                message_id: "m-inbound",
                client_message_id: "offline:key-inbound",
                sender_id: "bob",
                recipient_id: "alice",
                body: "from bob",
                created_at: now,
                route: Route::LegacyInbound,
                gateway_outcome: GatewayOutcome::Received,
            },
            100,
        )
        .await
        .map_err(|_| "inbound insert failed")?;
    let inbound_retry = other
        .insert_message(
            NewMessage {
                message_id: "m-inbound-again",
                client_message_id: "offline:key-inbound",
                sender_id: "bob",
                recipient_id: "alice",
                body: "from bob",
                created_at: now,
                route: Route::LegacyInbound,
                gateway_outcome: GatewayOutcome::Received,
            },
            100,
        )
        .await
        .map_err(|_| "inbound retry failed")?;
    if inbound_retry.message_id != inbound.message_id
        || inbound_retry.gateway_outcome != GatewayOutcome::Received
    {
        return Err("the inbound message was not deduplicated");
    }

    // The directory snapshot survives the independent connection.
    let snapshot = modern_rtx_legacy_protocol::DirectorySnapshot {
        pro_version: "v1".into(),
        dept_version: "d1".into(),
        departments: vec![modern_rtx_legacy_protocol::DirectoryDepartment {
            id: "engineering".into(),
            version: "1".into(),
        }],
        members: vec![modern_rtx_legacy_protocol::DirectoryMember {
            uin: 7,
            nick: "Carol_".into(),
            name: "Carol".into(),
            gender: "1".into(),
            departments: vec!["engineering".into()],
        }],
    };
    store
        .replace_directory("alice", &snapshot, now)
        .await
        .map_err(|_| "directory replacement failed")?;
    if other
        .search_directory("alice", "carol_", 0, 10)
        .await
        .map_err(|_| "directory search failed")?
        .len()
        != 1
        || other
            .directory_departments("alice", 7)
            .await
            .map_err(|_| "department lookup failed")?
            != ["engineering"]
    {
        return Err("the directory did not survive the independent connection");
    }

    // An attachment written through the trait is read through the trait.
    let attached = store
        .insert_message_with_attachment(
            message("m-image", "key-image", "with image", now),
            Some(NewMessageAttachment::Image(NewMessageImage {
                content_type: "image/png",
                bytes: b"trait-image",
            })),
            100,
        )
        .await
        .map_err(|_| "attachment insert failed")?;
    if attached.image.is_none() {
        return Err("the stored message does not announce its image");
    }
    let image = other
        .message_image("m-image")
        .await
        .map_err(|_| "image read failed")?
        .ok_or("the image is missing")?;
    if image.bytes != b"trait-image" {
        return Err("the image bytes changed");
    }

    // The capacity bound is enforced through the trait.
    if !matches!(
        store
            .insert_message(message("m-full", "key-full", "over capacity", now), 0)
            .await,
        Err(StoreError::MessageCapacity { max: 0 })
    ) {
        return Err("the capacity bound did not reject the insert");
    }

    // The deletion removes every message of the pair and their attachments.
    if store
        .delete_conversation("alice", "bob")
        .await
        .map_err(|_| "deletion failed")?
        != 4
    {
        return Err("the deletion did not remove the pair");
    }
    if other
        .message_image("m-image")
        .await
        .map_err(|_| "deleted read failed")?
        .is_some()
    {
        return Err("a deleted message still reports its attachment");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires MODERN_RTX_TEST_DATABASE_URL for an owned modern-rtx test database"]
async fn the_dev_mock_owns_only_its_own_schema() {
    let (url, admin) = connect_owned_test_database().await;
    let mock_schema = format!("p2g_mock_{}", uuid::Uuid::new_v4().simple());
    let foreign_schema = format!("p2g_foreign_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {mock_schema}"))
        .await
        .expect("test schema creation failed");
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {foreign_schema}"))
        .await
        .expect("test schema creation failed");
    use modern_rtx_server::store::StoreError;
    let result = async {
        let mock = connect_in(&url, &mock_schema).await?;
        // A fresh schema is claimed, and the claim is visible as the exact
        // ownership marker.
        postgres::claim_dev_mock_schema(&mock)
            .await
            .map_err(|_| "claiming a fresh schema failed")?;
        if postgres::read_owner(&mock)
            .await
            .map_err(|_| "reading the marker failed")?
            .as_deref()
            != Some(postgres::DEV_MOCK_SCHEMA_MARKER)
        {
            return Err("the ownership marker was not written");
        }
        // A restart on the same schema is allowed.
        postgres::claim_dev_mock_schema(&mock)
            .await
            .map_err(|_| "the restart of an owned schema was refused")?;
        // The ordinary runtime refuses the dev mock's schema.
        if !matches!(
            postgres::ensure_not_dev_mock(&mock).await,
            Err(StoreError::DevMockDatabaseOwnership(_))
        ) {
            return Err("the ordinary runtime accepted the dev mock's schema");
        }
        // A foreign schema is refused, and neither the schema nor its data is
        // touched.
        let foreign = connect_in(&url, &foreign_schema).await?;
        foreign
            .execute_unprepared("CREATE TABLE foreign_data (id INTEGER NOT NULL)")
            .await
            .map_err(|_| "foreign table creation failed")?;
        foreign
            .execute_unprepared("INSERT INTO foreign_data (id) VALUES (7)")
            .await
            .map_err(|_| "foreign row insert failed")?;
        if !matches!(
            postgres::claim_dev_mock_schema(&foreign).await,
            Err(StoreError::DevMockDatabaseOwnership(_))
        ) {
            return Err("a foreign schema was not refused");
        }
        let rows = foreign
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                "SELECT id FROM foreign_data",
            ))
            .await
            .map_err(|_| "foreign row read failed")?;
        if rows.len() != 1 {
            return Err("the refused schema lost its data");
        }
        let tables = foreign
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                "SELECT table_name FROM information_schema.tables \
                 WHERE table_schema = current_schema()",
            ))
            .await
            .map_err(|_| "table listing failed")?;
        if tables.len() != 1 {
            return Err("the refused schema was modified");
        }
        // The ordinary runtime accepts a schema without the marker.
        postgres::ensure_not_dev_mock(&foreign)
            .await
            .map_err(|_| "the ordinary runtime refused a plain schema")?;
        Ok::<(), &'static str>(())
    }
    .await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {mock_schema} CASCADE"))
        .await
        .expect("test schema cleanup failed");
    admin
        .execute_unprepared(&format!("DROP SCHEMA {foreign_schema} CASCADE"))
        .await
        .expect("test schema cleanup failed");
    result.expect("dev-mock ownership regression failed");
}

/// Counts the base tables of the selected schema.
async fn base_table_count(db: &DatabaseConnection) -> Result<usize, &'static str> {
    let rows = db
        .query_all_raw(sea_orm::Statement::from_string(
            sea_orm::DbBackend::Postgres,
            "SELECT table_name FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
        ))
        .await
        .map_err(|_| "table listing failed")?;
    Ok(rows.len())
}

/// A foreign schema that holds only non-table objects is refused.
///
/// A view, a sequence, a user type and a routine are somebody else's data as
/// much as a table is, so the dev mock must refuse such a schema before it
/// claims it, migrates it or seeds it.
#[tokio::test]
#[ignore = "requires MODERN_RTX_TEST_DATABASE_URL for an owned modern-rtx test database"]
async fn the_dev_mock_refuses_a_foreign_schema_of_non_table_objects() {
    let (url, admin) = connect_owned_test_database().await;
    let view_schema = format!("r6_view_{}", uuid::Uuid::new_v4().simple());
    let routine_schema = format!("r6_routine_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {view_schema}"))
        .await
        .expect("test schema creation failed");
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {routine_schema}"))
        .await
        .expect("test schema creation failed");
    admin
        .execute_unprepared(&format!(
            "CREATE VIEW {view_schema}.foreign_view AS SELECT 1 AS foreign_value"
        ))
        .await
        .expect("foreign view creation failed");
    admin
        .execute_unprepared(&format!(
            "CREATE SEQUENCE {routine_schema}.foreign_sequence"
        ))
        .await
        .expect("foreign sequence creation failed");
    admin
        .execute_unprepared(&format!(
            "CREATE TYPE {routine_schema}.foreign_type AS (a INTEGER)"
        ))
        .await
        .expect("foreign type creation failed");
    admin
        .execute_unprepared(&format!(
            "CREATE FUNCTION {routine_schema}.foreign_function() RETURNS INTEGER \
             LANGUAGE sql AS 'SELECT 1'"
        ))
        .await
        .expect("foreign function creation failed");
    use modern_rtx_server::store::StoreError;
    let result = async {
        // A schema that holds only a view is refused.
        let view = connect_in(&url, &view_schema).await?;
        if !matches!(
            postgres::claim_dev_mock_schema(&view).await,
            Err(StoreError::DevMockDatabaseOwnership(_))
        ) {
            return Err("a foreign view schema was not refused");
        }
        let rows = view
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                "SELECT foreign_value FROM foreign_view",
            ))
            .await
            .map_err(|_| "foreign view read failed")?;
        if rows.len() != 1 {
            return Err("the refused view schema lost its view");
        }
        // No marker table and no other table was written into it.
        if base_table_count(&view).await? != 0 {
            return Err("the refused view schema gained a table");
        }
        // A schema that holds a sequence, a user type and a routine is
        // refused as well.
        let routine = connect_in(&url, &routine_schema).await?;
        if !matches!(
            postgres::claim_dev_mock_schema(&routine).await,
            Err(StoreError::DevMockDatabaseOwnership(_))
        ) {
            return Err("a foreign routine schema was not refused");
        }
        if base_table_count(&routine).await? != 0 {
            return Err("the refused routine schema gained a table");
        }
        // The refused objects are all still present and unchanged.
        let objects = routine
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                "SELECT c.relname AS name FROM pg_class c \
                 WHERE c.relnamespace = (SELECT oid FROM pg_namespace \
                 WHERE nspname = current_schema()) \
                 UNION ALL \
                 SELECT t.typname AS name FROM pg_type t \
                 WHERE t.typnamespace = (SELECT oid FROM pg_namespace \
                 WHERE nspname = current_schema()) \
                 AND t.typtype = 'c' \
                 UNION ALL \
                 SELECT p.proname AS name FROM pg_proc p \
                 WHERE p.pronamespace = (SELECT oid FROM pg_namespace \
                 WHERE nspname = current_schema())",
            ))
            .await
            .map_err(|_| "foreign object listing failed")?;
        let mut names: Vec<String> = objects
            .iter()
            .map(|row| row.try_get::<String>("", "name").unwrap_or_default())
            .collect();
        names.sort();
        for expected in ["foreign_sequence", "foreign_function"] {
            if !names.iter().any(|name| name == expected) {
                return Err("the refused routine schema lost an object");
            }
        }
        // The ordinary runtime still accepts a schema without the marker.
        postgres::ensure_not_dev_mock(&view)
            .await
            .map_err(|_| "the ordinary runtime refused a plain schema")?;
        Ok::<(), &'static str>(())
    }
    .await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {view_schema} CASCADE"))
        .await
        .expect("test schema cleanup failed");
    admin
        .execute_unprepared(&format!("DROP SCHEMA {routine_schema} CASCADE"))
        .await
        .expect("test schema cleanup failed");
    result.expect("dev-mock non-table ownership regression failed");
}

/// Opens one connection whose search path names `schema`.
async fn connect_in(url: &str, schema: &str) -> Result<DatabaseConnection, &'static str> {
    let mut opts = ConnectOptions::new(url.to_string());
    opts.sqlx_logging(false)
        .set_schema_search_path(schema.to_string());
    Database::connect(opts)
        .await
        .map_err(|_| "schema connection failed")
}

#[tokio::test]
#[ignore = "requires MODERN_RTX_TEST_DATABASE_URL for an owned modern-rtx test database"]
async fn a_failed_commit_keeps_the_published_bytes() {
    let (url, admin) = connect_owned_test_database().await;
    let name = format!("p2r1c_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {name}"))
        .await
        .expect("test schema creation failed");
    let root = AttachmentRoot::new();
    let result = async {
        let mut opts = ConnectOptions::new(url.clone());
        opts.sqlx_logging(false).set_schema_search_path(&name);
        let db = Database::connect(opts.clone())
            .await
            .map_err(|_| "schema connection failed")?;
        postgres::migrate(&db)
            .await
            .map_err(|_| "initial migration failed")?;
        // A trigger that raises at COMMIT time: the server refuses the commit
        // after the statement succeeded, so the failure happens exactly where
        // the commit outcome is reported.
        db.execute_unprepared(
            "CREATE FUNCTION p2r1_reject_at_commit() RETURNS trigger \
             LANGUAGE plpgsql AS $$ BEGIN \
             IF NEW.content_type = 'image/png' THEN \
             RAISE EXCEPTION 'rejected at commit time'; \
             END IF; \
             RETURN NULL; \
             END $$",
        )
        .await
        .map_err(|error| {
            eprintln!("trigger function creation failed: {error}");
            "trigger function creation failed"
        })?;
        db.execute_unprepared(
            "CREATE CONSTRAINT TRIGGER reject_png AFTER INSERT ON message_images \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW \
             EXECUTE FUNCTION p2r1_reject_at_commit()",
        )
        .await
        .map_err(|error| {
            eprintln!("constraint trigger creation failed: {error}");
            "constraint trigger creation failed"
        })?;
        // A trigger that raises at statement time: the failure happens before
        // the commit is submitted.
        db.execute_unprepared(
            "CREATE FUNCTION p2r1_reject_at_statement() RETURNS trigger \
             LANGUAGE plpgsql AS $$ BEGIN \
             IF NEW.content_type = 'image/jpeg' THEN \
             RAISE EXCEPTION 'rejected at statement time'; \
             END IF; \
             RETURN NEW; \
             END $$",
        )
        .await
        .map_err(|error| {
            eprintln!("trigger function creation failed: {error}");
            "trigger function creation failed"
        })?;
        db.execute_unprepared(
            "CREATE TRIGGER reject_jpeg BEFORE INSERT ON message_images \
             FOR EACH ROW EXECUTE FUNCTION p2r1_reject_at_statement()",
        )
        .await
        .map_err(|error| {
            eprintln!("trigger creation failed: {error}");
            "trigger creation failed"
        })?;
        let store = PostgresStore::from_connection_with_attachments(db.clone(), &root.0)
            .await
            .map_err(|_| "store init failed")?;
        let now = time::OffsetDateTime::UNIX_EPOCH;
        store
            .insert_message(
                modern_rtx_server::store::NewMessage {
                    message_id: "m-commit",
                    client_message_id: "key-commit",
                    sender_id: "alice",
                    recipient_id: "bob",
                    body: "committed",
                    created_at: now,
                    route: modern_rtx_protocol::Route::Native,
                    gateway_outcome: modern_rtx_protocol::GatewayOutcome::NotApplicable,
                },
                100,
            )
            .await
            .map_err(|_| "message insert failed")?;
        // The commit fails: the bytes stay on disk, because the driver cannot
        // tell a refused commit from a lost commit reply.
        let refused = store
            .save_message_image("m-commit", "image/png", b"committed-bytes", now)
            .await;
        if refused.is_ok() {
            return Err("the refused commit was reported as a success");
        }
        if root.stored("images").is_empty() {
            return Err("the published bytes were removed after a failed commit");
        }
        // The driver reports a refused commit like any other commit error, so
        // the error value cannot tell a rollback from a lost commit reply.
        let tx = db.begin().await.map_err(|_| "probe transaction failed")?;
        tx.execute_unprepared(
            "INSERT INTO message_images \
             (message_id, content_type, byte_len, storage_key, created_at) \
             VALUES ('m-commit', 'image/png', 3, 'probe-key', now())",
        )
        .await
        .map_err(|_| "probe insert failed")?;
        let probe = tx.commit().await;
        match probe {
            Err(sea_orm::DbErr::Query(_)) => {}
            Err(other) => {
                eprintln!("the refused commit reported another error: {other}");
                return Err("the refused commit was not reported as a query error");
            }
            Ok(()) => return Err("the refused commit was accepted"),
        }
        // The row was not committed, so the retained file is an orphan.
        let rows = db
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                "SELECT message_id FROM message_images",
            ))
            .await
            .map_err(|_| "image row inspection failed")?;
        if !rows.is_empty() {
            return Err("the refused commit left an image row behind");
        }
        // A failure before the commit removes the staged file instead.
        let before = root.stored("images").len();
        let rejected = store
            .save_message_image("m-commit", "image/jpeg", b"rejected-bytes", now)
            .await;
        if rejected.is_ok() {
            return Err("the rejected statement was reported as a success");
        }
        if root.stored("images").len() != before {
            return Err("a pre-commit failure left a staged file behind");
        }
        Ok(())
    }
    .await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {name} CASCADE"))
        .await
        .expect("test schema cleanup failed");
    result.expect("commit failure regression failed");
}

#[tokio::test]
#[ignore = "requires MODERN_RTX_TEST_DATABASE_URL for an owned modern-rtx test database"]
async fn attachment_saves_are_serialised_against_conversation_deletion() {
    let (url, admin) = connect_owned_test_database().await;
    let name = format!("p2r1_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {name}"))
        .await
        .expect("test schema creation failed");
    let root = AttachmentRoot::new();
    let result = async {
        let mut opts = ConnectOptions::new(url.clone());
        opts.sqlx_logging(false).set_schema_search_path(&name);
        let db = Database::connect(opts.clone())
            .await
            .map_err(|_| "schema connection failed")?;
        postgres::migrate(&db)
            .await
            .map_err(|_| "initial migration failed")?;
        let store = PostgresStore::from_connection_with_attachments(db.clone(), &root.0)
            .await
            .map_err(|_| "store init failed")?;
        let other = PostgresStore::from_connection_with_attachments(
            Database::connect(opts.clone())
                .await
                .map_err(|_| "second connection failed")?,
            &root.0,
        )
        .await
        .map_err(|_| "second store failed")?;
        let now = time::OffsetDateTime::UNIX_EPOCH;
        wait_for_the_message_lock(&store, &other, &url, &name, now).await?;
        race_save_against_delete(&store, &other, now).await?;
        no_orphan_references(&db, &root).await
    }
    .await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {name} CASCADE"))
        .await
        .expect("test schema cleanup failed");
    result.expect("attachment race regression failed");
}

/// Proves that an attachment save waits for the message lock.
///
/// The lock is the coarse one the conversation deletion takes. While another
/// transaction holds it, a save must not complete: it must wait for the
/// deletion instead of reading the message and inserting its row in between.
async fn wait_for_the_message_lock(
    store: &PostgresStore,
    other: &PostgresStore,
    url: &str,
    schema: &str,
    now: time::OffsetDateTime,
) -> Result<(), &'static str> {
    use modern_rtx_protocol::{GatewayOutcome, Route};
    use modern_rtx_server::store::NewMessage;
    store
        .insert_message(
            NewMessage {
                message_id: "m-lock",
                client_message_id: "key-lock",
                sender_id: "alice",
                recipient_id: "bob",
                body: "locked",
                created_at: now,
                route: Route::Native,
                gateway_outcome: GatewayOutcome::NotApplicable,
            },
            100,
        )
        .await
        .map_err(|_| "message insert failed")?;
    // A separate connection holds the message lock for the length of the check.
    let locker = connect_in(url, schema).await?;
    let tx = locker
        .begin()
        .await
        .map_err(|_| "locker transaction failed")?;
    tx.execute_unprepared("LOCK TABLE messages IN SHARE ROW EXCLUSIVE MODE")
        .await
        .map_err(|_| "locker lock failed")?;
    let save = other.save_message_image_for("alice", "m-lock", "image/png", b"bytes", now);
    // The save must still be waiting for the lock.
    if tokio::time::timeout(std::time::Duration::from_millis(500), save)
        .await
        .is_ok()
    {
        return Err("the save did not wait for the message lock");
    }
    tx.rollback().await.map_err(|_| "locker rollback failed")?;
    // With the lock released the save completes and its bytes are readable.
    other
        .save_message_image_for("alice", "m-lock", "image/png", b"bytes", now)
        .await
        .map_err(|_| "the save did not complete after the lock was released")?;
    let image = other
        .message_image("m-lock")
        .await
        .map_err(|_| "image read failed")?
        .ok_or("the image is missing")?;
    if image.bytes != b"bytes" {
        return Err("the image bytes changed");
    }
    Ok(())
}

/// Races an attachment save against the deletion of the same conversation.
///
/// Every save must end either as a stored attachment that the deletion then
/// removed, or as a typed refusal. No run may leave an attachment row without
/// its message, or a file without its row.
async fn race_save_against_delete(
    store: &PostgresStore,
    other: &PostgresStore,
    now: time::OffsetDateTime,
) -> Result<(), &'static str> {
    use modern_rtx_protocol::{GatewayOutcome, Route};
    use modern_rtx_server::store::{NewMessage, StoreError};
    // Four variants: image and ordinary file, owned and unowned.
    for index in 0..8u32 {
        let peer = format!("peer-{index}");
        let message_id = format!("m-race-{index}");
        store
            .insert_message(
                NewMessage {
                    message_id: &message_id,
                    client_message_id: &format!("key-race-{index}"),
                    sender_id: "alice",
                    recipient_id: &peer,
                    body: "raced",
                    created_at: now,
                    route: Route::Native,
                    gateway_outcome: GatewayOutcome::NotApplicable,
                },
                100,
            )
            .await
            .map_err(|_| "message insert failed")?;
        let (save, delete) = tokio::join!(
            save_variant(store, &message_id, index, now),
            other.delete_conversation("alice", &peer),
        );
        match save {
            Ok(()) => {}
            Err(StoreError::NotFound { .. }) => {}
            Err(_) => return Err("the save failed with an unexpected error"),
        }
        if delete.is_err() {
            return Err("the deletion failed");
        }
    }
    Ok(())
}

/// One save variant: image or file, owned or unowned.
async fn save_variant(
    store: &PostgresStore,
    message_id: &str,
    index: u32,
    now: time::OffsetDateTime,
) -> Result<(), modern_rtx_server::store::StoreError> {
    let bytes = format!("bytes-{index}");
    match index % 4 {
        0 => {
            store
                .save_message_image(message_id, "image/png", bytes.as_bytes(), now)
                .await
        }
        1 => {
            store
                .save_message_image_for("alice", message_id, "image/png", bytes.as_bytes(), now)
                .await
        }
        2 => {
            store
                .save_message_file(message_id, "notes.txt", bytes.as_bytes(), now)
                .await
        }
        _ => {
            store
                .save_message_file_for("alice", message_id, "notes.txt", bytes.as_bytes(), now)
                .await
        }
    }
}

/// Asserts that no attachment row lost its message and no file lost its row.
async fn no_orphan_references(
    db: &DatabaseConnection,
    root: &AttachmentRoot,
) -> Result<(), &'static str> {
    for table in ["message_images", "message_files"] {
        let row = db
            .query_one_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                format!(
                    "SELECT count(*) AS count FROM {table} a \
                     LEFT JOIN messages m ON m.id = a.message_id WHERE m.id IS NULL"
                ),
            ))
            .await
            .map_err(|_| "orphan row inspection failed")?
            .ok_or("missing orphan row count")?;
        let count: i64 = row
            .try_get("", "count")
            .map_err(|_| "invalid orphan row count")?;
        if count != 0 {
            return Err("an attachment row survived its message");
        }
    }
    // Every stored file must be referenced by a row.
    let mut keys = Vec::new();
    for table in ["message_images", "message_files"] {
        let rows = db
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                format!("SELECT storage_key AS key FROM {table}"),
            ))
            .await
            .map_err(|_| "storage key inspection failed")?;
        for row in rows {
            keys.push(
                row.try_get::<String>("", "key")
                    .map_err(|_| "invalid storage key")?,
            );
        }
    }
    for kind in ["images", "files"] {
        for file in root.stored(kind) {
            if !keys.contains(&file) {
                return Err("an attachment file has no row");
            }
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires MODERN_RTX_TEST_DATABASE_URL for an owned modern-rtx test database"]
async fn versioned_schema_is_reentrant_without_foreign_keys() {
    let (url, admin) = connect_owned_test_database().await;
    let name = format!("p1_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {name}"))
        .await
        .expect("test schema creation failed");
    let result = async {
        let mut opts = ConnectOptions::new(url);
        opts.sqlx_logging(false).set_schema_search_path(&name);
        let db = Database::connect(opts.clone())
            .await
            .map_err(|_| "schema connection failed")?;
        postgres::migrate(&db)
            .await
            .map_err(|_| "initial migration failed")?;
        postgres::migrate(&db)
            .await
            .map_err(|_| "repeat migration failed")?;
        let result = db
            .query_one_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                "SELECT count(*) AS count FROM information_schema.table_constraints \
             WHERE table_schema = current_schema() AND constraint_type = 'FOREIGN KEY'",
            ))
            .await;
        // The schema audit: the unique constraints the backend relies on must
        // exist, and nothing may depend on a foreign key.
        //
        // The catalog is read through `pg_index`, and the definition is built
        // only for the indexes of this schema. The `pg_indexes` view builds the
        // definition of *every* index in the database, so a schema that a
        // sibling regression drops at the same time makes the whole query fail
        // with "could not open relation with OID".
        let indexes = db
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Postgres,
                "SELECT pg_get_indexdef(indexrelid) AS definition FROM ( \
             SELECT i.indexrelid FROM pg_index i \
             JOIN pg_class c ON c.oid = i.indexrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = current_schema() AND i.indisunique \
             ORDER BY c.relname) AS scoped",
            ))
            .await
            // The driver's own error text is printed here: it names the
            // SQLSTATE and the server message, never the connection URL, and
            // it is the only way to diagnose an intermittent catalog
            // inspection failure.
            .map_err(|error| {
                eprintln!("index inspection failed: {}", redact(&error.to_string()));
                "index inspection failed"
            })?;
        let definitions: Vec<String> = indexes
            .into_iter()
            .filter_map(|row| row.try_get::<String>("", "definition").ok())
            .collect();
        if !definitions
            .iter()
            .any(|definition| definition.contains("messages_sender_client_id"))
            || !definitions
                .iter()
                .any(|definition| definition.contains("username"))
            || !definitions
                .iter()
                .any(|definition| definition.contains("rtx_account"))
        {
            return Err("the canonical unique constraints are missing");
        }
        let store = PostgresStore::from_connection(db.clone()).map_err(|_| "store init failed")?;
        let now = time::OffsetDateTime::UNIX_EPOCH;
        store
            .upsert_account("test-account", "Original", Realm::Rtx, now)
            .await
            .map_err(|_| "account insert failed")?;
        store
            .set_enrolled("test-account", now)
            .await
            .map_err(|_| "enroll failed")?;
        store
            .upsert_account("test-account", "Updated", Realm::Rtx, now)
            .await
            .map_err(|_| "account update failed")?;
        drop(store);
        db.close()
            .await
            .map_err(|_| "schema connection close failed")?;
        let count: i64 = result
            .map_err(|_| "foreign key inspection failed")?
            .ok_or("missing constraint count")?
            .try_get("", "count")
            .map_err(|_| "invalid constraint count")?;
        if count != 0 {
            return Err("unexpected foreign keys");
        }
        let race_opts = opts.clone();
        let reopened = Database::connect(opts)
            .await
            .map_err(|_| "reconnect failed")?;
        let store = PostgresStore::from_connection(reopened).map_err(|_| "store reopen failed")?;
        let row = store
            .account("test-account")
            .await
            .map_err(|_| "account lookup failed")?
            .ok_or("account missing after reconnect")?;
        if row.display_name != "Updated" || !row.native_enrolled {
            return Err("updating account changed enrollment or lost display name");
        }
        let other = Database::connect(race_opts)
            .await
            .map_err(|_| "second connection failed")?;
        let other = PostgresStore::from_connection(other).map_err(|_| "second store failed")?;
        check_session_race(&store, &other, now).await?;
        check_binding_race(&store, &other, now).await?;
        check_contacts(&store, &other, now).await?;
        check_directory(&store, &other, now).await?;
        check_messages(&store, &other, now).await
    }
    .await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {name} CASCADE"))
        .await
        .expect("test schema cleanup failed");
    result.expect("schema regression failed");
}

async fn check_messages(
    a: &PostgresStore,
    b: &PostgresStore,
    now: time::OffsetDateTime,
) -> Result<(), &'static str> {
    use modern_rtx_protocol::{GatewayOutcome, Route};
    use modern_rtx_server::store::{NewMessage, StoreError};
    let msg = |id, key, body| NewMessage {
        message_id: id,
        client_message_id: key,
        sender_id: "test-account",
        recipient_id: "other",
        body,
        created_at: now + time::Duration::nanoseconds(999),
        route: Route::Native,
        gateway_outcome: GatewayOutcome::NotApplicable,
    };
    let (a_result, b_result) = tokio::join!(
        a.insert_message(msg("one", "first", "body"), 1),
        b.insert_message(msg("two", "second", "body"), 1)
    );
    let (accepted, key) = match (a_result, b_result) {
        (Ok(row), Err(StoreError::MessageCapacity { max: 1 })) => (row, "first"),
        (Err(StoreError::MessageCapacity { max: 1 }), Ok(row)) => (row, "second"),
        _ => return Err("message capacity race did not produce one winner"),
    };
    let retry = b
        .insert_message(msg("retry", key, "body"), 1)
        .await
        .map_err(|_| "retry failed")?;
    if retry != accepted
        || b.message(&accepted.message_id)
            .await
            .map_err(|_| "lookup failed")?
            != Some(accepted)
    {
        return Err("persisted row changed on retry");
    }
    if !matches!(
        a.insert_message(msg("retry", key, "changed"), 1).await,
        Err(StoreError::IdempotencyConflict)
    ) {
        return Err("changed body did not conflict");
    }
    let rows = b
        .recent_conversations("other", 1)
        .await
        .map_err(|_| "summary failed")?;
    if rows.len() != 1
        || rows[0].peer_id != "test-account"
        || !rows[0].native
        || rows[0].last_body != "body"
    {
        return Err("reverse summary did not use persisted message and enrollment");
    }
    if a.delete_conversation("other", "unrelated")
        .await
        .map_err(|_| "foreign deletion failed")?
        != 0
        || b.delete_conversation("other", "test-account")
            .await
            .map_err(|_| "pair deletion failed")?
            != 1
        || a.message_count().await.map_err(|_| "count failed")? != 0
    {
        return Err("deletion was not scoped to the participant pair");
    }
    Ok(())
}

async fn check_directory(
    a: &PostgresStore,
    b: &PostgresStore,
    now: time::OffsetDateTime,
) -> Result<(), &'static str> {
    use modern_rtx_legacy_protocol::{DirectoryDepartment, DirectoryMember, DirectorySnapshot};
    use modern_rtx_server::store::{DirectoryFailureCode, DirectorySyncState};
    let user = "test-account";
    let mut data = DirectorySnapshot {
        pro_version: "v1".into(),
        dept_version: "d1".into(),
        departments: vec![DirectoryDepartment {
            id: "engineering".into(),
            version: "1".into(),
        }],
        members: vec![DirectoryMember {
            uin: 1,
            nick: "Alice_".into(),
            name: "Alice".into(),
            gender: "1".into(),
            departments: vec!["engineering".into()],
        }],
    };
    a.replace_directory(user, &data, now)
        .await
        .map_err(|_| "first snapshot failed")?;
    if b.search_directory(user, "alice_", 0, 10)
        .await
        .map_err(|_| "search failed")?
        .len()
        != 1
        || b.directory_departments(user, 1)
            .await
            .map_err(|_| "membership lookup failed")?
            != ["engineering"]
        || !b
            .directory_entries("other", 0, 10)
            .await
            .map_err(|_| "foreign listing failed")?
            .is_empty()
    {
        return Err("snapshot search, membership or isolation incorrect");
    }
    data.pro_version = "v2".into();
    data.members[0].uin = 2;
    data.members[0].nick = "Bob".into();
    a.replace_directory(user, &data, now)
        .await
        .map_err(|_| "replacement failed")?;
    b.record_directory_failure(user, DirectoryFailureCode::Timeout, now)
        .await
        .map_err(|_| "failure recording failed")?;
    let status = a
        .directory_status(user)
        .await
        .map_err(|_| "status lookup failed")?
        .ok_or("missing status")?;
    let rows = b
        .directory_entries(user, 0, 10)
        .await
        .map_err(|_| "replacement listing failed")?;
    if status.state != DirectorySyncState::Failed
        || status.pro_version.as_deref() != Some("v2")
        || rows.len() != 1
        || rows[0].uin != 2
    {
        return Err("replacement not visible or failure removed snapshot");
    }
    Ok(())
}

async fn check_contacts(
    a: &PostgresStore,
    b: &PostgresStore,
    now: time::OffsetDateTime,
) -> Result<(), &'static str> {
    use modern_rtx_server::store::{ContactSource, StoreError};
    let owner = "test-account";
    a.upsert_contact(owner, "other", Some("Native"), now)
        .await
        .map_err(|_| "native upsert failed")?;
    let list = b
        .contacts(owner)
        .await
        .map_err(|_| "native lookup failed")?;
    if list.len() != 1 || list[0].alias.as_deref() != Some("Native") {
        return Err("native contact lost");
    }
    a.upsert_legacy_peer(owner, "traffic", Some("Traffic"), now)
        .await
        .map_err(|_| "traffic upsert failed")?;
    let row = b
        .add_manual_contact(owner, "traffic", Some("ignored"), now)
        .await
        .map_err(|_| "existing traffic row refused")?;
    if row.source != ContactSource::Rtx || row.remark.is_some() {
        return Err("traffic contact became editable");
    }
    if !matches!(
        b.set_contact_remark(owner, "traffic", None, now).await,
        Err(StoreError::ContactReadOnly)
    ) || !matches!(
        b.delete_contact("other", "traffic").await,
        Err(StoreError::NotFound { .. })
    ) {
        return Err("contact owner or write refusal changed");
    }
    b.add_manual_contact(owner, "manual", Some("first"), now)
        .await
        .map_err(|_| "manual add failed")?;
    let row = a
        .add_manual_contact(owner, "manual", Some("second"), now)
        .await
        .map_err(|_| "manual refresh failed")?;
    if row.remark.as_deref() != Some("second") {
        return Err("manual remark not refreshed");
    }
    Ok(())
}

async fn check_binding_race(
    a: &PostgresStore,
    b: &PostgresStore,
    now: time::OffsetDateTime,
) -> Result<(), &'static str> {
    use modern_rtx_server::store::{LegacyBinding, LegacyConfig, StoreError};
    b.upsert_account("other", "Other", Realm::Rtx, now)
        .await
        .map_err(|_| "other account failed")?;
    let config = LegacyConfig {
        rtx_host: "localhost".into(),
        rtx_port: 8000,
        rtx_account: "shared".into(),
    };
    let (x, y) = tokio::join!(
        a.bind_legacy(
            "test-account",
            LegacyBinding::new([1; 16], None, None),
            config.clone(),
            now
        ),
        b.bind_legacy(
            "other",
            LegacyBinding::new([2; 16], None, None),
            config,
            now
        )
    );
    let (winner, loser) = match (x, y) {
        (Ok(()), Err(StoreError::LegacyAccountInUse)) => ("test-account", "other"),
        (Err(StoreError::LegacyAccountInUse), Ok(())) => ("other", "test-account"),
        _ => return Err("binding race did not produce exactly one owner"),
    };
    if b.legacy_config_owner("shared")
        .await
        .map_err(|_| "owner query failed")?
        .as_deref()
        != Some(winner)
        || !matches!(
            a.legacy_binding_and_config(winner).await,
            Ok(Some((_, Some(_))))
        )
        || !matches!(b.legacy_binding(loser).await, Ok(None))
    {
        return Err("binding race left inconsistent credentials or config");
    }
    a.unbind_legacy(winner).await.map_err(|_| "unbind failed")?;
    if !matches!(b.legacy_binding_and_config(winner).await, Ok(None))
        || !matches!(b.legacy_binding(winner).await, Ok(None))
    {
        return Err("unbind retained config or credentials");
    }
    Ok(())
}

async fn check_session_race(
    a: &PostgresStore,
    b: &PostgresStore,
    now: time::OffsetDateTime,
) -> Result<(), &'static str> {
    use modern_rtx_server::store::{StoreError, TokenDigest};
    let first = TokenDigest::of("test-first");
    let second = TokenDigest::of("test-second");
    let user = "test-account";
    let issued = now + time::Duration::seconds(1);
    let deadline = issued + time::Duration::seconds(60);
    let expires = deadline + time::Duration::nanoseconds(999);
    a.logout_account(user, now, now)
        .await
        .map_err(|_| "initial logout failed")?;
    let (x, y) = tokio::join!(
        a.create_session(first, user, issued, expires, 1, true),
        b.create_session(second, user, issued, expires, 1, true)
    );
    let winner = match (x, y) {
        (Ok(_), Err(StoreError::SessionCapacity { max: 1 })) => first,
        (Err(StoreError::SessionCapacity { max: 1 }), Ok(_)) => second,
        _ => return Err("session capacity race did not produce one winner"),
    };
    let persisted = b
        .session(&winner)
        .await
        .map_err(|_| "expiry lookup failed")?
        .ok_or("winning session missing")?;
    if persisted.expires_at != deadline
        || !a
            .session_exists_for_user(user, deadline - time::Duration::NANOSECOND)
            .await
            .map_err(|_| "before-expiry lookup failed")?
        || b.session_exists_for_user(user, deadline)
            .await
            .map_err(|_| "at-expiry lookup failed")?
        || b.consume_provisional_session(&winner, deadline)
            .await
            .map_err(|_| "at-expiry activation failed")?
    {
        return Err("session deadline widened or boundary changed");
    }
    if !a
        .is_session_suppressed(user)
        .await
        .map_err(|_| "suppression lookup failed")?
    {
        return Err("provisional issuance cleared suppression");
    }
    if !b
        .consume_provisional_session(&winner, issued)
        .await
        .map_err(|_| "activation failed")?
        || a.is_session_suppressed(user)
            .await
            .map_err(|_| "activation suppression lookup failed")?
    {
        return Err("activation did not clear suppression across connections");
    }
    let result = a
        .logout_account(user, issued, issued)
        .await
        .map_err(|_| "revocation failed")?;
    if result.revoked_sessions != 1
        || !result.suppressed
        || b.session(&winner)
            .await
            .map_err(|_| "session lookup failed")?
            .is_some()
    {
        return Err("logout did not revoke and suppress");
    }
    Ok(())
}
