//! SQLite [`Store`] backend.
//!
//! The whole durable phase-1 model lives in `migrations/0001_init.sql`; this
//! module only holds the queries. All SQL is confined here so a future
//! Postgres backend can be added as a sibling module without touching
//! `state.rs` or the HTTP layer.
//!
//! # Timestamps
//!
//! Every instant is stored as TEXT in RFC 3339 UTC at a fixed width with nine
//! fractional digits (`2026-10-28T09:15:00.123456789Z`). TEXT is readable in
//! both SQLite and Postgres and needs no driver-specific type, and the fixed
//! width is required for correctness: `ORDER BY created_at` compares bytes, so
//! a variable-width format (`...:00Z` versus `...:00.5Z`) would sort incorrectly.
//! The wire representation is unchanged — [`crate::state::format_time`] still
//! renders the protocol value.
//!
//! # Why the runtime query API
//!
//! `sqlx::query`/`query_as` with `.bind` are used instead of the `query!`
//! macros. The macros need a live database at compile time; this workspace is
//! built offline, so only runtime-checked SQL is viable here. Column types are
//! still checked at runtime, and `#[derive(sqlx::FromRow)]` keeps the row shapes
//! explicit.
//!
//! # Write serialisation
//!
//! `write_lock` serialises the read-modify-write sequences that decide capacity
//! (purge-then-insert for sessions, check-then-insert for messages), because a
//! bare pool would let two requests both observe room for one row. The unique
//! constraint on `(sender_id, client_message_id)` is the second line of defence:
//! even without the lock a duplicate insert cannot create a second row.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use modern_rtx_protocol::{
    CONVERSATION_NAMESPACE, GatewayOutcome, Message, MessageFileInfo, MessageImageInfo, Realm,
    Route,
};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{SqlitePool, query, query_as, query_scalar};
use time::OffsetDateTime;
use time::format_description::FormatItem;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use tokio::sync::Mutex;

use super::attachment_files::{AttachmentDir, AttachmentDiskKind, StagedAttachment};
use super::{
    AccountLogout, AccountRecord, ContactRecord, ContactSource, ConversationSummaryRecord,
    DirectoryEntryRecord, DirectoryFailureCode, DirectoryStatusRecord, DirectorySyncState,
    LegacyBinding, LegacyConfig, MAX_RECENT_CONVERSATIONS, NewMessage, NewMessageAttachment,
    SessionRecord, Store, StoreError, StoredMessageFile, StoredMessageImage, TokenDigest,
    conversation_key, escape_like, preview_body, stored_message, validate_directory_page,
    validate_directory_query, validate_directory_snapshot, validate_file_size,
    validate_image_content_type, validate_image_size, validate_stored_file_name,
};

/// Fixed-width RFC 3339 UTC, so lexical order equals chronological order.
const TIMESTAMP: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z");

/// Ownership marker stored in a dev-mock database's `dev_mock_meta` table.
#[cfg(feature = "dev-mock")]
pub const DEV_MOCK_DB_MARKER: &str = "modern-rtx-dev-mock";

/// Table that records which process owns a database file.
#[cfg(feature = "dev-mock")]
const DEV_MOCK_MARKER_TABLE: &str = "dev_mock_meta";

/// Rejects a database file the dev mock did not create.
///
/// The check runs on a read-only connection before migrations, so a foreign
/// database is inspected but never modified.
#[cfg(feature = "dev-mock")]
async fn check_dev_mock_ownership(path: &Path) -> Result<(), StoreError> {
    let Ok(metadata) = std::fs::metadata(path) else {
        return Ok(());
    };
    if metadata.len() == 0 {
        return Ok(());
    }
    let options = SqliteConnectOptions::new().filename(path).read_only(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|error| {
            StoreError::DevMockDatabaseOwnership(format!("cannot inspect the file: {error}"))
        })?;
    let objects: Vec<(String, String)> =
        query_as("SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
            .fetch_all(&pool)
            .await
            .map_err(|error| {
                StoreError::DevMockDatabaseOwnership(format!("cannot read the schema: {error}"))
            })?;
    let result = if objects.is_empty() {
        Ok(())
    } else if objects
        .iter()
        .any(|(kind, name)| kind == "table" && name == DEV_MOCK_MARKER_TABLE)
    {
        let value: Option<String> =
            query_scalar("SELECT value FROM dev_mock_meta WHERE key = 'owner'")
                .fetch_optional(&pool)
                .await
                .map_err(|error| {
                    StoreError::DevMockDatabaseOwnership(format!(
                        "cannot read the ownership marker: {error}"
                    ))
                })?;
        if value.as_deref() == Some(DEV_MOCK_DB_MARKER) {
            Ok(())
        } else {
            Err(StoreError::DevMockDatabaseOwnership(
                "the ownership marker does not match".to_string(),
            ))
        }
    } else {
        Err(StoreError::DevMockDatabaseOwnership(
            "the file already holds another database".to_string(),
        ))
    };
    pool.close().await;
    result
}

/// Durable [`Store`] over a `sqlx` SQLite pool.
#[derive(Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    write_lock: Arc<Mutex<()>>,
    images: Option<Arc<AttachmentDir>>,
    files: Option<Arc<AttachmentDir>>,
}

impl SqliteStore {
    /// Opens (creating if absent) a SQLite database file and applies migrations.
    ///
    /// Image and file bytes live in `images/` and `files/` directories next to
    /// the database file; use [`SqliteStore::connect_with_images`] to place the
    /// image directory elsewhere.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] for an unopenable file, a failed pragma, a failed
    /// migration or an unusable attachment directory.
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let images = default_attachment_dir(path, "images");
        Self::connect_with_images(path, images).await
    }

    /// [`SqliteStore::connect`] with an explicit image directory.
    pub async fn connect_with_images(
        path: impl AsRef<Path>,
        images_dir: impl AsRef<Path>,
    ) -> Result<Self, StoreError> {
        let options = base_options()
            .filename(path.as_ref())
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal);
        let images = Arc::new(
            AttachmentDir::open(AttachmentDiskKind::Image, images_dir.as_ref().to_path_buf())
                .await?,
        );
        // Files follow their own sibling directory, next to the database.
        let files = Arc::new(
            AttachmentDir::open(
                AttachmentDiskKind::File,
                default_attachment_dir(path.as_ref(), "files"),
            )
            .await?,
        );
        tracing::info!(
            database = %path.as_ref().display(),
            images = %images.root().display(),
            files = %files.root().display(),
            "opening the durable store"
        );
        Self::open(options, 5, 0, Some(images), Some(files)).await
    }

    /// Opens (or creates) a SQLite file that belongs to the dev mock.
    ///
    /// A pre-existing file is accepted only when it is empty or already carries
    /// this mock's ownership marker. Any other database is refused without
    /// being modified, so a real `modern-rtx` database is never treated as
    /// synthetic state.
    #[cfg(feature = "dev-mock")]
    pub async fn connect_dev_mock(
        path: impl AsRef<Path>,
        images_dir: Option<&Path>,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref();
        check_dev_mock_ownership(path).await?;
        let store = match images_dir {
            Some(dir) => Self::connect_with_images(path, dir).await?,
            None => Self::connect(path).await?,
        };
        store.claim_dev_mock_marker().await?;
        Ok(store)
    }

    #[cfg(feature = "dev-mock")]
    async fn claim_dev_mock_marker(&self) -> Result<(), StoreError> {
        query(
            "CREATE TABLE IF NOT EXISTS dev_mock_meta \
             (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)",
        )
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        query("INSERT OR IGNORE INTO dev_mock_meta (key, value) VALUES ('owner', ?)")
            .bind(DEV_MOCK_DB_MARKER)
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        let value: Option<String> =
            query_scalar("SELECT value FROM dev_mock_meta WHERE key = 'owner'")
                .fetch_optional(&self.pool)
                .await
                .map_err(backend)?;
        if value.as_deref() == Some(DEV_MOCK_DB_MARKER) {
            Ok(())
        } else {
            Err(StoreError::DevMockDatabaseOwnership(
                "ownership marker does not match".to_string(),
            ))
        }
    }

    /// Opens a private in-memory database, for tests.
    ///
    /// The pool is pinned to a single connection: `:memory:` is per connection,
    /// so a second pooled connection would see an empty database.
    ///
    /// Images and files stay inline in the database: an in-memory store has no
    /// directory to write to and loses everything at exit, exactly like
    /// [`crate::store::MemoryStore`].
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] if the database cannot be opened or migrated.
    pub async fn connect_in_memory() -> Result<Self, StoreError> {
        let options = base_options().in_memory(true);
        Self::open(options, 1, 1, None, None).await
    }

    async fn open(
        options: SqliteConnectOptions,
        max_connections: u32,
        min_connections: u32,
        images: Option<Arc<AttachmentDir>>,
        files: Option<Arc<AttachmentDir>>,
    ) -> Result<Self, StoreError> {
        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections)
            .min_connections(min_connections)
            // An in-memory database dies with its last connection, so keep the
            // pinned one for the lifetime of the store.
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options)
            .await
            .map_err(backend)?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|error| StoreError::Backend(format!("migration failed: {error}")))?;
        let store = Self {
            pool,
            write_lock: Arc::new(Mutex::new(())),
            images,
            files,
        };
        store.migrate_inline_images().await;
        Ok(store)
    }

    /// Moves image bytes written by migration 0007 into files.
    ///
    /// Runs once per open, in bounded batches. Any failure (unwritable
    /// directory, full disk, a row another process already migrated) leaves the
    /// inline bytes in place: the read path still serves them, so nothing is
    /// lost. The database reference is switched only after the file is synced.
    async fn migrate_inline_images(&self) {
        let Some(images) = self.images.as_deref() else {
            return;
        };
        // Keyset pagination over metadata first, then exactly one blob at a
        // time. This bounds peak memory to one image (and only when it is
        // within the store bound); a 32-row `fetch_all` of legacy blobs could
        // otherwise allocate gigabytes. Rows that keep failing are visited once
        // and left inline, so startup always terminates.
        let mut after = String::new();
        loop {
            let row: Option<(String, i64)> = match query_as(
                "SELECT message_id, byte_len FROM message_images \
                 WHERE storage_key IS NULL AND bytes IS NOT NULL AND message_id > ? \
                 ORDER BY message_id LIMIT 1",
            )
            .bind(&after)
            .fetch_optional(&self.pool)
            .await
            {
                Ok(row) => row,
                Err(error) => {
                    tracing::warn!(error = %error, "could not read inline image metadata for migration");
                    return;
                }
            };
            let Some((message_id, byte_len)) = row else {
                return;
            };
            after.clone_from(&message_id);

            let Ok(declared) = usize::try_from(byte_len) else {
                tracing::warn!(%message_id, "legacy image length does not fit usize; leaving it inline");
                continue;
            };
            if validate_image_size(declared).is_err() {
                tracing::warn!(
                    %message_id,
                    byte_len = declared,
                    "legacy inline image exceeds the store bound; keeping it inline and readable"
                );
                continue;
            }

            let bytes: Option<Vec<u8>> = match query_scalar(
                "SELECT bytes FROM message_images WHERE message_id = ? AND storage_key IS NULL",
            )
            .bind(&message_id)
            .fetch_optional(&self.pool)
            .await
            {
                Ok(bytes) => bytes,
                Err(error) => {
                    tracing::warn!(%message_id, error = %error, "could not read an inline image; keeping it inline");
                    continue;
                }
            };
            let Some(bytes) = bytes else {
                // Another writer migrated or removed it between the two reads.
                continue;
            };
            if bytes.len() != declared {
                tracing::warn!(%message_id, "inline image length does not match its recorded byte_len; leaving it inline");
                continue;
            }
            let mut staged = match images.stage(&bytes).await {
                Ok(staged) => staged,
                Err(error) => {
                    tracing::warn!(%message_id, error = %error, "keeping an inline image; it stays readable");
                    continue;
                }
            };
            // Claim before the update so a cancellation can never remove a file
            // the update may already have referenced. A failed update then
            // leaves an orphan, never a dangling reference.
            staged.claim();
            let result = sqlx::query(
                "UPDATE message_images SET storage_key = ?, bytes = NULL \
                 WHERE message_id = ? AND storage_key IS NULL AND byte_len = ?",
            )
            .bind(staged.key())
            .bind(&message_id)
            .bind(byte_len)
            .execute(&self.pool)
            .await;
            match result {
                Ok(done) if done.rows_affected() == 1 => {}
                Ok(_) => tracing::warn!(
                    %message_id,
                    "inline image was migrated or changed by another writer; leaving it inline"
                ),
                Err(error) => {
                    tracing::warn!(%message_id, error = %error, "could not record a migrated image; keeping it inline");
                }
            }
        }
    }

    /// Closes the pool and waits for its connections, releasing the file.
    ///
    /// WAL sidecar files are checkpointed and removed by SQLite when the last
    /// connection closes.
    pub async fn close(self) {
        self.pool.close().await;
    }

    /// Raw pool access for tests and diagnostics.
    ///
    /// This bypasses every [`Store`] invariant; it exists so a test can prove
    /// what the raw rows hold (for example, that no password reached any
    /// column) without widening the store API.
    #[doc(hidden)]
    pub fn pool_for_raw_reads(&self) -> &SqlitePool {
        &self.pool
    }

    async fn fetch_by_client_id(
        &self,
        sender_id: &str,
        client_message_id: &str,
    ) -> Result<Option<Message>, StoreError> {
        let row: Option<MessageRow> = query_as(
            "SELECT id, sender_id, recipient_id, client_message_id, body, route, \
             legacy_outcome, created_at, image_content_type, image_byte_len, file_name, \
             file_byte_len FROM messages \
             WHERE sender_id = ? AND client_message_id = ?",
        )
        .bind(sender_id)
        .bind(client_message_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        row.as_ref().map(message_from_row).transpose()
    }

    /// Reads one address-book entry of one account.
    async fn legacy_peer(
        &self,
        account_id: &str,
        peer_id: &str,
    ) -> Result<ContactRecord, StoreError> {
        let row: Option<LegacyPeerRow> = query_as(
            "SELECT rtx_wire_id AS peer_id, display_name AS alias, remark, source, updated_at \
             FROM legacy_peers WHERE account_id = ? AND rtx_wire_id = ?",
        )
        .bind(account_id)
        .bind(peer_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        match row {
            Some(row) => row.into_record(),
            None => Err(StoreError::NotFound { entity: "contact" }),
        }
    }

    /// Why a mutation of one contact was refused.
    ///
    /// A row that exists is traffic-derived (the mutation only touches manual
    /// rows), so the caller gets [`StoreError::ContactReadOnly`]; a missing row
    /// is simply not found.
    async fn contact_refusal(
        &self,
        account_id: &str,
        peer_id: &str,
        entity: &'static str,
    ) -> Result<StoreError, StoreError> {
        let exists: Option<String> = query_scalar(
            "SELECT source FROM legacy_peers WHERE account_id = ? AND rtx_wire_id = ?",
        )
        .bind(account_id)
        .bind(peer_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        Ok(if exists.is_some() {
            StoreError::ContactReadOnly
        } else {
            StoreError::NotFound { entity }
        })
    }

    /// Inserts the image row and metadata of an existing message inside `tx`.
    ///
    /// The first image wins: an existing `message_images` row is left untouched.
    /// The caller commits; a staged file is claimed before this returns, so a
    /// failed commit can only leave an unreferenced file, never a reference
    /// without its bytes.
    async fn write_image_row(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        message_id: &str,
        content_type: &str,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        validate_image_content_type(content_type)?;
        validate_image_size(bytes.len())?;
        let byte_len = i64::try_from(bytes.len())
            .map_err(|_| StoreError::Backend("image byte length is outside i64".to_string()))?;
        let already: Option<String> =
            sqlx::query_scalar("SELECT message_id FROM message_images WHERE message_id = ?")
                .bind(message_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(backend)?;
        if already.is_some() {
            return Ok(());
        }

        // Publish the file before the row. A crash can leave an unreferenced
        // file (documented orphan), never a row without its bytes. The staged
        // guard removes the file on every failure before the row is inserted.
        let mut staged: Option<StagedAttachment> = match self.images.as_deref() {
            Some(images) => Some(images.stage(bytes).await?),
            None => None,
        };
        let inserted = match staged.as_ref() {
            Some(staged) => sqlx::query(
                "INSERT INTO message_images \
                 (message_id, content_type, byte_len, storage_key, bytes, created_at) \
                 VALUES (?, ?, ?, ?, NULL, ?) ON CONFLICT(message_id) DO NOTHING",
            )
            .bind(message_id)
            .bind(content_type)
            .bind(byte_len)
            .bind(staged.key())
            .bind(encode_time(now))
            .execute(&mut **tx)
            .await
            .map_err(backend)?,
            None => sqlx::query(
                "INSERT INTO message_images \
                 (message_id, content_type, byte_len, storage_key, bytes, created_at) \
                 VALUES (?, ?, ?, NULL, ?, ?) ON CONFLICT(message_id) DO NOTHING",
            )
            .bind(message_id)
            .bind(content_type)
            .bind(byte_len)
            .bind(bytes)
            .bind(encode_time(now))
            .execute(&mut **tx)
            .await
            .map_err(backend)?,
        };
        if inserted.rows_affected() == 0 {
            // Another writer won between the check and the insert. The staged
            // file is dropped unclaimed, so it is removed here.
            drop(staged);
            return Ok(());
        }
        sqlx::query(
            "UPDATE messages SET image_content_type = COALESCE(image_content_type, ?), \
             image_byte_len = COALESCE(image_byte_len, ?) WHERE id = ?",
        )
        .bind(content_type)
        .bind(byte_len)
        .bind(message_id)
        .execute(&mut **tx)
        .await
        .map_err(backend)?;
        // Claim the file *before* the caller commits. A cancellation during the
        // commit must never drop a file the commit may already have referenced;
        // the cost is that an ambiguous commit failure can leave an unreferenced
        // orphan, which is the safe direction.
        if let Some(staged) = staged.as_mut() {
            staged.claim();
        }
        Ok(())
    }

    /// Inserts the ordinary-file row and metadata of an existing message inside
    /// `tx`.
    ///
    /// It mirrors [`SqliteStore::write_image_row`]: the first file wins, the
    /// bytes are published before the row, and the staged file is claimed before
    /// the caller commits.
    async fn write_file_row(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        message_id: &str,
        file_name: &str,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        validate_stored_file_name(file_name)?;
        validate_file_size(bytes.len())?;
        let byte_len = i64::try_from(bytes.len())
            .map_err(|_| StoreError::Backend("file byte length is outside i64".to_string()))?;
        let already: Option<String> =
            sqlx::query_scalar("SELECT message_id FROM message_files WHERE message_id = ?")
                .bind(message_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(backend)?;
        if already.is_some() {
            return Ok(());
        }

        let mut staged: Option<StagedAttachment> = match self.files.as_deref() {
            Some(files) => Some(files.stage(bytes).await?),
            None => None,
        };
        let inserted = match staged.as_ref() {
            Some(staged) => sqlx::query(
                "INSERT INTO message_files \
                 (message_id, file_name, byte_len, storage_key, bytes, created_at) \
                 VALUES (?, ?, ?, ?, NULL, ?) ON CONFLICT(message_id) DO NOTHING",
            )
            .bind(message_id)
            .bind(file_name)
            .bind(byte_len)
            .bind(staged.key())
            .bind(encode_time(now))
            .execute(&mut **tx)
            .await
            .map_err(backend)?,
            None => sqlx::query(
                "INSERT INTO message_files \
                 (message_id, file_name, byte_len, storage_key, bytes, created_at) \
                 VALUES (?, ?, ?, NULL, ?, ?) ON CONFLICT(message_id) DO NOTHING",
            )
            .bind(message_id)
            .bind(file_name)
            .bind(byte_len)
            .bind(bytes)
            .bind(encode_time(now))
            .execute(&mut **tx)
            .await
            .map_err(backend)?,
        };
        if inserted.rows_affected() == 0 {
            drop(staged);
            return Ok(());
        }
        sqlx::query(
            "UPDATE messages SET file_name = COALESCE(file_name, ?), \
             file_byte_len = COALESCE(file_byte_len, ?) WHERE id = ?",
        )
        .bind(file_name)
        .bind(byte_len)
        .bind(message_id)
        .execute(&mut **tx)
        .await
        .map_err(backend)?;
        if let Some(staged) = staged.as_mut() {
            staged.claim();
        }
        Ok(())
    }
}

fn base_options() -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .foreign_keys(true)
        .busy_timeout(Duration::from_millis(5000))
}

/// Default attachment directory: a named directory beside the database file.
///
/// Keeping it adjacent means a backup of the database directory (`*.db`,
/// `*.db-wal`, `*.db-shm`) and the attachment directories is a consistent
/// snapshot as long as the server is stopped or the WAL is checkpointed first. A
/// deployment can move the image directory with `--images-dir` /
/// [`SqliteStore::connect_with_images`], but both the database and the
/// directories must then be backed up together.
fn default_attachment_dir(database: &Path, name: &str) -> PathBuf {
    database
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(name)
}

fn backend(error: sqlx::Error) -> StoreError {
    // A foreign key violation is a programming error (the write referenced a
    // row the store does not know), so it gets its own variant instead of
    // collapsing into an opaque backend string.
    if let Some(database_error) = error.as_database_error() {
        if database_error.is_foreign_key_violation() {
            return StoreError::ForeignKeyViolation(database_error.message().to_string());
        }
        // The UNIQUE index on `legacy_config.rtx_account` is the race-safe
        // backstop of the one-RTX-account-per-web-account rule: a unique
        // violation naming that table is the typed "already bound elsewhere"
        // error, while every other unique violation stays a backend failure.
        if database_error.is_unique_violation()
            && database_error
                .constraint()
                .is_some_and(|constraint| constraint.starts_with("legacy_config."))
        {
            return StoreError::LegacyAccountInUse;
        }
    }
    StoreError::Backend(error.to_string())
}

fn encode_time(value: OffsetDateTime) -> String {
    value
        .format(TIMESTAMP)
        .unwrap_or_else(|_| "1970-01-01T00:00:00.000000000Z".to_string())
}

fn decode_time(value: &str, column: &'static str) -> Result<OffsetDateTime, StoreError> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| StoreError::Backend(format!("{column} is not a stored RFC 3339 timestamp")))
}

fn encode_realm(realm: Realm) -> &'static str {
    match realm {
        Realm::Rtx => "rtx",
    }
}

fn decode_realm(value: &str) -> Result<Realm, StoreError> {
    match value {
        // Rows written before the synthetic realm was removed still carry
        // `demo-rtx`; they are read as ordinary RTX accounts so an upgraded
        // database stays readable. No writer emits that value any more.
        "demo-rtx" | "rtx" => Ok(Realm::Rtx),
        other => Err(StoreError::Backend(format!(
            "accounts.realm holds an unknown value: {other}"
        ))),
    }
}

fn encode_route(route: Route) -> &'static str {
    match route {
        Route::Native => "native",
        Route::LegacyGateway => "legacy_gateway",
        Route::LegacyInbound => "legacy_inbound",
    }
}

fn decode_route(value: &str) -> Result<Route, StoreError> {
    match value {
        "native" => Ok(Route::Native),
        "legacy_gateway" => Ok(Route::LegacyGateway),
        "legacy_inbound" => Ok(Route::LegacyInbound),
        other => Err(StoreError::Backend(format!(
            "messages.route holds an unknown value: {other}"
        ))),
    }
}

fn encode_outcome(outcome: GatewayOutcome) -> Option<&'static str> {
    match outcome {
        GatewayOutcome::NotApplicable => None,
        GatewayOutcome::Simulated => Some("simulated"),
        GatewayOutcome::Unavailable => Some("unavailable"),
        GatewayOutcome::Unreachable => Some("unreachable"),
        GatewayOutcome::ConnectionLost => Some("connection_lost"),
        GatewayOutcome::NotEncodable => Some("not_encodable"),
        GatewayOutcome::Accepted => Some("accepted"),
        GatewayOutcome::Refused => Some("refused"),
        GatewayOutcome::UnrecognisedReply => Some("unrecognised_reply"),
        GatewayOutcome::ReplyTimeout => Some("reply_timeout"),
        GatewayOutcome::PreludeRefused => Some("prelude_refused"),
        GatewayOutcome::ImageUploadFailed => Some("image_upload_failed"),
        GatewayOutcome::FileUploadFailed => Some("file_upload_failed"),
        GatewayOutcome::Pending => Some("pending"),
        GatewayOutcome::DeliveryNotImplemented => Some("delivery_not_implemented"),
        GatewayOutcome::Received => Some("received"),
    }
}

fn decode_outcome(value: Option<&str>) -> Result<GatewayOutcome, StoreError> {
    match value {
        None => Ok(GatewayOutcome::NotApplicable),
        Some("not_applicable") => Ok(GatewayOutcome::NotApplicable),
        Some("simulated") => Ok(GatewayOutcome::Simulated),
        Some("unavailable") => Ok(GatewayOutcome::Unavailable),
        Some("unreachable") => Ok(GatewayOutcome::Unreachable),
        Some("connection_lost") => Ok(GatewayOutcome::ConnectionLost),
        Some("not_encodable") => Ok(GatewayOutcome::NotEncodable),
        Some("accepted") => Ok(GatewayOutcome::Accepted),
        Some("refused") => Ok(GatewayOutcome::Refused),
        Some("unrecognised_reply") => Ok(GatewayOutcome::UnrecognisedReply),
        Some("reply_timeout") => Ok(GatewayOutcome::ReplyTimeout),
        Some("prelude_refused") => Ok(GatewayOutcome::PreludeRefused),
        Some("image_upload_failed") => Ok(GatewayOutcome::ImageUploadFailed),
        Some("file_upload_failed") => Ok(GatewayOutcome::FileUploadFailed),
        Some("pending") => Ok(GatewayOutcome::Pending),
        Some("delivery_not_implemented") => Ok(GatewayOutcome::DeliveryNotImplemented),
        Some("received") => Ok(GatewayOutcome::Received),
        Some(other) => Err(StoreError::Backend(format!(
            "messages.legacy_outcome holds an unknown value: {other}"
        ))),
    }
}

#[derive(sqlx::FromRow)]
struct AccountRow {
    id: String,
    display_name: String,
    realm: String,
    native_enrolled: i64,
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    account_id: String,
    created_at: String,
    expires_at: String,
    provisional: i64,
}

#[derive(sqlx::FromRow)]
struct ContactRow {
    peer_id: String,
    alias: Option<String>,
    updated_at: String,
}

/// One `legacy_peers` row: the account's address-book entry.
#[derive(sqlx::FromRow)]
struct LegacyPeerRow {
    peer_id: String,
    alias: Option<String>,
    remark: Option<String>,
    source: String,
    updated_at: String,
}

impl LegacyPeerRow {
    fn into_record(self) -> Result<ContactRecord, StoreError> {
        Ok(ContactRecord {
            peer_id: self.peer_id,
            alias: self.alias,
            remark: self.remark,
            source: ContactSource::parse(&self.source)?,
            updated_at: decode_time(&self.updated_at, "legacy_peers.updated_at")?,
        })
    }
}

#[derive(sqlx::FromRow)]
struct MessageRow {
    id: String,
    sender_id: String,
    recipient_id: String,
    client_message_id: String,
    body: String,
    route: String,
    legacy_outcome: Option<String>,
    created_at: String,
    image_content_type: Option<String>,
    image_byte_len: Option<i64>,
    file_name: Option<String>,
    file_byte_len: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct ConversationRow {
    peer_id: String,
    created_at: String,
    last_body: String,
    route: String,
    native: i64,
}

fn account_record(row: AccountRow) -> Result<AccountRecord, StoreError> {
    Ok(AccountRecord {
        user_id: row.id,
        display_name: row.display_name,
        realm: decode_realm(&row.realm)?,
        native_enrolled: row.native_enrolled != 0,
    })
}

fn session_record(row: SessionRow) -> Result<SessionRecord, StoreError> {
    Ok(SessionRecord {
        user_id: row.account_id,
        created_at: decode_time(&row.created_at, "sessions.created_at")?,
        expires_at: decode_time(&row.expires_at, "sessions.expires_at")?,
        provisional: row.provisional != 0,
    })
}

fn message_from_row(row: &MessageRow) -> Result<Message, StoreError> {
    Ok(Message {
        message_id: row.id.clone(),
        client_message_id: row.client_message_id.clone(),
        sender_id: row.sender_id.clone(),
        recipient_id: row.recipient_id.clone(),
        conversation: CONVERSATION_NAMESPACE.to_string(),
        body: row.body.clone(),
        created_at: crate::state::format_time(decode_time(&row.created_at, "messages.created_at")?),
        route: decode_route(&row.route)?,
        gateway_outcome: decode_outcome(row.legacy_outcome.as_deref())?,
        image: row
            .image_content_type
            .as_deref()
            .map(|content_type| {
                Ok::<_, StoreError>(modern_rtx_protocol::MessageImageInfo {
                    content_type: content_type.to_string(),
                    byte_len: u32::try_from(row.image_byte_len.unwrap_or(0)).map_err(|_| {
                        StoreError::Backend("messages.image_byte_len is outside u32".to_string())
                    })?,
                })
            })
            .transpose()?,
        file: row
            .file_name
            .as_deref()
            .map(|file_name| {
                Ok::<_, StoreError>(modern_rtx_protocol::MessageFileInfo {
                    file_name: file_name.to_string(),
                    byte_len: u32::try_from(row.file_byte_len.unwrap_or(0)).map_err(|_| {
                        StoreError::Backend("messages.file_byte_len is outside u32".to_string())
                    })?,
                })
            })
            .transpose()?,
    })
}

const MESSAGE_COLUMNS: &str = "id, sender_id, recipient_id, client_message_id, body, route, \
     legacy_outcome, created_at, image_content_type, image_byte_len, file_name, file_byte_len";

#[async_trait::async_trait]
impl Store for SqliteStore {
    async fn upsert_account(
        &self,
        user_id: &str,
        display_name: &str,
        realm: Realm,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let now = encode_time(now);
        query(
            "INSERT INTO accounts (id, username, display_name, realm, native_enrolled, \
             created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET display_name = excluded.display_name, \
             realm = excluded.realm, updated_at = excluded.updated_at",
        )
        .bind(user_id)
        .bind(user_id)
        .bind(display_name)
        .bind(encode_realm(realm))
        .bind(&now)
        .bind(&now)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        Ok(())
    }

    async fn account(&self, user_id: &str) -> Result<Option<AccountRecord>, StoreError> {
        let row: Option<AccountRow> =
            query_as("SELECT id, display_name, realm, native_enrolled FROM accounts WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(backend)?;
        row.map(account_record).transpose()
    }

    async fn list_accounts(&self) -> Result<Vec<AccountRecord>, StoreError> {
        let rows: Vec<AccountRow> =
            query_as("SELECT id, display_name, realm, native_enrolled FROM accounts ORDER BY id")
                .fetch_all(&self.pool)
                .await
                .map_err(backend)?;
        rows.into_iter().map(account_record).collect()
    }

    async fn set_enrolled(&self, user_id: &str, now: OffsetDateTime) -> Result<(), StoreError> {
        let result = query("UPDATE accounts SET native_enrolled = 1, updated_at = ? WHERE id = ?")
            .bind(encode_time(now))
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound { entity: "account" });
        }
        Ok(())
    }

    async fn clear_enrolled(&self, user_id: &str, now: OffsetDateTime) -> Result<(), StoreError> {
        let result = query("UPDATE accounts SET native_enrolled = 0, updated_at = ? WHERE id = ?")
            .bind(encode_time(now))
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound { entity: "account" });
        }
        Ok(())
    }

    async fn is_enrolled(&self, user_id: &str) -> Result<bool, StoreError> {
        let enrolled: Option<i64> =
            query_scalar("SELECT native_enrolled FROM accounts WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(backend)?;
        Ok(enrolled.is_some_and(|value| value != 0))
    }

    async fn create_session(
        &self,
        token: TokenDigest,
        user_id: &str,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
        max_sessions: usize,
        provisional: bool,
    ) -> Result<SessionRecord, StoreError> {
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(backend)?;
        query("DELETE FROM sessions WHERE expires_at <= ?")
            .bind(encode_time(now))
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        let live: i64 = query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&mut *tx)
            .await
            .map_err(backend)?;
        if live < 0 || live as usize >= max_sessions {
            return Err(StoreError::SessionCapacity { max: max_sessions });
        }
        query(
            "INSERT INTO sessions (token_digest, account_id, created_at, expires_at, provisional) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(token.to_hex())
        .bind(user_id)
        .bind(encode_time(now))
        .bind(encode_time(expires_at))
        .bind(i64::from(provisional))
        .execute(&mut *tx)
        .await
        .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        Ok(SessionRecord {
            user_id: user_id.to_string(),
            created_at: now,
            expires_at,
            provisional,
        })
    }

    async fn session(&self, token: &TokenDigest) -> Result<Option<SessionRecord>, StoreError> {
        let row: Option<SessionRow> = query_as(
            "SELECT account_id, created_at, expires_at, provisional \
             FROM sessions WHERE token_digest = ?",
        )
        .bind(token.to_hex())
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        row.map(session_record).transpose()
    }

    async fn session_exists_for_user(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let exists: i64 = query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE account_id = ? AND expires_at > ?)",
        )
        .bind(user_id)
        .bind(encode_time(now))
        .fetch_one(&self.pool)
        .await
        .map_err(backend)?;
        Ok(exists != 0)
    }

    async fn delete_session(&self, token: &TokenDigest) -> Result<bool, StoreError> {
        let result = query("DELETE FROM sessions WHERE token_digest = ?")
            .bind(token.to_hex())
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        Ok(result.rows_affected() > 0)
    }

    async fn logout_account(
        &self,
        user_id: &str,
        cutoff: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<AccountLogout, StoreError> {
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(backend)?;
        let deleted = query("DELETE FROM sessions WHERE account_id = ? AND created_at <= ?")
            .bind(user_id)
            .bind(encode_time(cutoff))
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        let live: i64 =
            query_scalar("SELECT COUNT(*) FROM sessions WHERE account_id = ? AND provisional = 0 AND expires_at > ?")
                .bind(user_id)
                .bind(encode_time(now))
                .fetch_one(&mut *tx)
                .await
                .map_err(backend)?;
        let suppressed = live == 0;
        if suppressed {
            let updated =
                query("UPDATE accounts SET session_suppressed = 1, updated_at = ? WHERE id = ?")
                    .bind(encode_time(now))
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(backend)?;
            if updated.rows_affected() == 0 {
                return Err(StoreError::NotFound { entity: "account" });
            }
        }
        tx.commit().await.map_err(backend)?;
        Ok(AccountLogout {
            revoked_sessions: deleted.rows_affected() as usize,
            suppressed,
        })
    }

    async fn is_session_suppressed(&self, user_id: &str) -> Result<bool, StoreError> {
        let suppressed: Option<i64> =
            query_scalar("SELECT session_suppressed FROM accounts WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(backend)?;
        Ok(suppressed.is_some_and(|value| value != 0))
    }

    async fn clear_session_suppressed(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        query("UPDATE accounts SET session_suppressed = 0, updated_at = ? WHERE id = ?")
            .bind(encode_time(now))
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        Ok(())
    }

    async fn consume_provisional_session(
        &self,
        token: &TokenDigest,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(backend)?;
        let activated: Option<String> = query_scalar(
            "UPDATE sessions SET provisional = 0 \
             WHERE token_digest = ? AND provisional = 1 AND expires_at > ? \
             RETURNING account_id",
        )
        .bind(token.to_hex())
        .bind(encode_time(now))
        .fetch_optional(&mut *tx)
        .await
        .map_err(backend)?;
        // Two requests can carry the same fresh token and both be its first use,
        // yet only one of them can win the conditional update. A live, already
        // activated row for the same digest is therefore a success; a missing or
        // expired row (a revoked session) is not.
        let user_id = match activated {
            Some(user_id) => user_id,
            None => {
                let existing: Option<String> = query_scalar(
                    "SELECT account_id FROM sessions \
                     WHERE token_digest = ? AND provisional = 0 AND expires_at > ?",
                )
                .bind(token.to_hex())
                .bind(encode_time(now))
                .fetch_optional(&mut *tx)
                .await
                .map_err(backend)?;
                match existing {
                    Some(user_id) => user_id,
                    None => return Ok(false),
                }
            }
        };
        query("UPDATE accounts SET session_suppressed = 0, updated_at = ? WHERE id = ?")
            .bind(encode_time(now))
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        Ok(true)
    }

    async fn purge_expired(&self, now: OffsetDateTime) -> Result<usize, StoreError> {
        let result = query("DELETE FROM sessions WHERE expires_at <= ?")
            .bind(encode_time(now))
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        Ok(result.rows_affected() as usize)
    }

    async fn session_count(&self) -> Result<usize, StoreError> {
        let count: i64 = query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&self.pool)
            .await
            .map_err(backend)?;
        Ok(count.max(0) as usize)
    }

    async fn upsert_contact(
        &self,
        user_id: &str,
        peer_id: &str,
        alias: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let owner: Option<String> = query_scalar("SELECT id FROM accounts WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(backend)?;
        if owner.is_none() {
            return Err(StoreError::NotFound { entity: "account" });
        }
        let peer: Option<String> = query_scalar("SELECT id FROM accounts WHERE id = ?")
            .bind(peer_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(backend)?;
        if peer.is_none() {
            return Err(StoreError::NotFound {
                entity: "contact peer",
            });
        }
        let now = encode_time(now);
        query(
            "INSERT INTO contacts (account_id, peer_id, alias, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT(account_id, peer_id) DO UPDATE SET alias = excluded.alias, \
             updated_at = excluded.updated_at",
        )
        .bind(user_id)
        .bind(peer_id)
        .bind(alias)
        .bind(&now)
        .bind(&now)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        Ok(())
    }

    async fn contacts(&self, user_id: &str) -> Result<Vec<ContactRecord>, StoreError> {
        let rows: Vec<ContactRow> = query_as(
            "SELECT peer_id, alias, updated_at FROM contacts WHERE account_id = ? \
             ORDER BY peer_id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(backend)?;
        rows.into_iter()
            .map(|row| {
                Ok(ContactRecord {
                    peer_id: row.peer_id,
                    alias: row.alias,
                    // The native contact list is written explicitly by the user,
                    // so it is `manual` by construction; it has no remark column.
                    remark: None,
                    source: ContactSource::Manual,
                    updated_at: decode_time(&row.updated_at, "contacts.updated_at")?,
                })
            })
            .collect()
    }

    async fn upsert_legacy_peer(
        &self,
        account_id: &str,
        rtx_wire_id: &str,
        alias: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let _guard = self.write_lock.lock().await;
        let owner: Option<String> = query_scalar("SELECT id FROM accounts WHERE id = ?")
            .bind(account_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(backend)?;
        if owner.is_none() {
            return Err(StoreError::NotFound { entity: "account" });
        }
        // Traffic only ever writes `source = 'rtx'`, and the conflict branch
        // deliberately leaves `source` and `remark` alone: a peer the user
        // added manually keeps their entry and remark when traffic later
        // mentions the same name.
        query(
            "INSERT INTO legacy_peers \
             (account_id, rtx_wire_id, display_name, online, updated_at, source, remark) \
             VALUES (?, ?, ?, 0, ?, 'rtx', NULL) \
             ON CONFLICT(account_id, rtx_wire_id) DO UPDATE SET \
             display_name = COALESCE(excluded.display_name, legacy_peers.display_name), \
             updated_at = excluded.updated_at",
        )
        .bind(account_id)
        .bind(rtx_wire_id)
        .bind(alias)
        .bind(encode_time(now))
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        Ok(())
    }

    async fn legacy_peers(&self, account_id: &str) -> Result<Vec<ContactRecord>, StoreError> {
        let rows: Vec<LegacyPeerRow> = query_as(
            "SELECT rtx_wire_id AS peer_id, display_name AS alias, remark, source, updated_at \
             FROM legacy_peers WHERE account_id = ? ORDER BY rtx_wire_id",
        )
        .bind(account_id)
        .fetch_all(&self.pool)
        .await
        .map_err(backend)?;
        rows.into_iter().map(LegacyPeerRow::into_record).collect()
    }

    async fn add_manual_contact(
        &self,
        account_id: &str,
        peer_id: &str,
        remark: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<ContactRecord, StoreError> {
        let owner: Option<String> = query_scalar("SELECT id FROM accounts WHERE id = ?")
            .bind(account_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(backend)?;
        if owner.is_none() {
            return Err(StoreError::NotFound { entity: "account" });
        }
        // An existing `rtx` row is returned unchanged (see the trait docs): the
        // CASE expressions keep its source, remark and timestamp. A manual row
        // is refreshed in place, so one peer is always one row.
        query(
            "INSERT INTO legacy_peers \
             (account_id, rtx_wire_id, display_name, online, updated_at, source, remark) \
             VALUES (?, ?, NULL, 0, ?, 'manual', ?) \
             ON CONFLICT(account_id, rtx_wire_id) DO UPDATE SET \
             remark = CASE WHEN legacy_peers.source = 'manual' \
               THEN excluded.remark ELSE legacy_peers.remark END, \
             updated_at = CASE WHEN legacy_peers.source = 'manual' \
               THEN excluded.updated_at ELSE legacy_peers.updated_at END",
        )
        .bind(account_id)
        .bind(peer_id)
        .bind(encode_time(now))
        .bind(remark)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        self.legacy_peer(account_id, peer_id).await
    }

    async fn set_contact_remark(
        &self,
        account_id: &str,
        peer_id: &str,
        remark: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<ContactRecord, StoreError> {
        let result = query(
            "UPDATE legacy_peers SET remark = ?, updated_at = ? \
             WHERE account_id = ? AND rtx_wire_id = ? AND source = 'manual'",
        )
        .bind(remark)
        .bind(encode_time(now))
        .bind(account_id)
        .bind(peer_id)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        if result.rows_affected() == 0 {
            return Err(self.contact_refusal(account_id, peer_id, "contact").await?);
        }
        self.legacy_peer(account_id, peer_id).await
    }

    async fn delete_contact(&self, account_id: &str, peer_id: &str) -> Result<bool, StoreError> {
        let result = query(
            "DELETE FROM legacy_peers \
             WHERE account_id = ? AND rtx_wire_id = ? AND source = 'manual'",
        )
        .bind(account_id)
        .bind(peer_id)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        if result.rows_affected() > 0 {
            return Ok(true);
        }
        Err(self.contact_refusal(account_id, peer_id, "contact").await?)
    }

    async fn delete_conversation(&self, user_id: &str, peer_id: &str) -> Result<usize, StoreError> {
        // Only the caller's own copy: rows where neither side is the caller are
        // never matched, so another account keeps its thread with the peer.
        let result = query(
            "DELETE FROM messages \
             WHERE (sender_id = ?1 AND recipient_id = ?2) \
                OR (sender_id = ?2 AND recipient_id = ?1)",
        )
        .bind(user_id)
        .bind(peer_id)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        Ok(result.rows_affected() as usize)
    }

    async fn recent_conversations(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationSummaryRecord>, StoreError> {
        let limit = limit.min(MAX_RECENT_CONVERSATIONS);
        if limit == 0 {
            return Ok(Vec::new());
        }
        // Both directions are scanned, so `messages_by_sender` /
        // `messages_by_recipient` (migration 0005) serve the two OR branches.
        // The window function keeps one row per peer: the newest by
        // (created_at, id), the same total order the rest of the module uses.
        let sql = "SELECT peer_id, created_at, last_body, route, native FROM ( \
                   SELECT CASE WHEN sender_id = ?1 THEN recipient_id ELSE sender_id END AS peer_id, \
                   created_at, body AS last_body, route, \
                   COALESCE((SELECT native_enrolled FROM accounts a WHERE a.id = \
                     CASE WHEN sender_id = ?1 THEN recipient_id ELSE sender_id END), 0) AS native, \
                   ROW_NUMBER() OVER ( \
                     PARTITION BY CASE WHEN sender_id = ?1 THEN recipient_id ELSE sender_id END \
                     ORDER BY created_at DESC, id DESC) AS rn \
                   FROM messages WHERE sender_id = ?1 OR recipient_id = ?1) \
                   WHERE rn = 1 ORDER BY created_at DESC LIMIT ?2";
        let rows: Vec<ConversationRow> = query_as(sql)
            .bind(user_id)
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(backend)?;
        rows.into_iter()
            .map(|row| {
                Ok(ConversationSummaryRecord {
                    peer_id: row.peer_id,
                    last_message_at: decode_time(&row.created_at, "messages.created_at")?,
                    last_body: preview_body(&row.last_body),
                    last_route: decode_route(&row.route)?,
                    native: row.native != 0,
                })
            })
            .collect()
    }

    async fn find_by_client_id(
        &self,
        sender_id: &str,
        client_message_id: &str,
    ) -> Result<Option<Message>, StoreError> {
        self.fetch_by_client_id(sender_id, client_message_id).await
    }

    async fn message_count(&self) -> Result<usize, StoreError> {
        let count: i64 = query_scalar("SELECT COUNT(*) FROM messages")
            .fetch_one(&self.pool)
            .await
            .map_err(backend)?;
        Ok(count.max(0) as usize)
    }

    async fn insert_message(
        &self,
        message: NewMessage<'_>,
        max_messages: usize,
    ) -> Result<Message, StoreError> {
        let _guard = self.write_lock.lock().await;

        // Idempotency before capacity, matching the in-memory backend: a retry
        // of an already accepted message succeeds even when the log is full.
        if let Some(existing) = self
            .fetch_by_client_id(message.sender_id, message.client_message_id)
            .await?
        {
            return idempotent(existing, &message);
        }

        let count: i64 = query_scalar("SELECT COUNT(*) FROM messages")
            .fetch_one(&self.pool)
            .await
            .map_err(backend)?;
        if count < 0 || count as usize >= max_messages {
            return Err(StoreError::MessageCapacity { max: max_messages });
        }

        let result = query(
            "INSERT INTO messages (id, conversation_key, sender_id, recipient_id, \
             client_message_id, body, route, legacy_outcome, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(sender_id, client_message_id) DO NOTHING",
        )
        .bind(message.message_id)
        .bind(conversation_key(message.sender_id, message.recipient_id))
        .bind(message.sender_id)
        .bind(message.recipient_id)
        .bind(message.client_message_id)
        .bind(message.body)
        .bind(encode_route(message.route))
        .bind(encode_outcome(message.gateway_outcome))
        .bind(encode_time(message.created_at))
        .execute(&self.pool)
        .await
        .map_err(backend)?;

        if result.rows_affected() == 0 {
            // A concurrent writer stored the same key between our lookup and the
            // insert; return its row, exactly as the in-memory backend would.
            let existing = self
                .fetch_by_client_id(message.sender_id, message.client_message_id)
                .await?
                .ok_or_else(|| {
                    StoreError::Backend(
                        "insert conflicted but the stored message is missing".to_string(),
                    )
                })?;
            return idempotent(existing, &message);
        }

        Ok(stored_message(&message))
    }

    async fn insert_message_with_attachment(
        &self,
        message: NewMessage<'_>,
        attachment: Option<NewMessageAttachment<'_>>,
        max_messages: usize,
    ) -> Result<Message, StoreError> {
        match attachment.as_ref() {
            Some(NewMessageAttachment::Image(image)) => {
                validate_image_content_type(image.content_type)?;
                validate_image_size(image.bytes.len())?;
            }
            Some(NewMessageAttachment::File(file)) => {
                validate_stored_file_name(file.file_name)?;
                validate_file_size(file.bytes.len())?;
            }
            None => {}
        }
        let _guard = self.write_lock.lock().await;

        // Idempotency before capacity, exactly as `insert_message`: a retry of
        // an already accepted message succeeds even when the log is full.
        if let Some(existing) = self
            .fetch_by_client_id(message.sender_id, message.client_message_id)
            .await?
        {
            return idempotent_with_attachment(existing, &message, attachment.as_ref());
        }

        let count: i64 = query_scalar("SELECT COUNT(*) FROM messages")
            .fetch_one(&self.pool)
            .await
            .map_err(backend)?;
        if count < 0 || count as usize >= max_messages {
            return Err(StoreError::MessageCapacity { max: max_messages });
        }

        let mut tx = self.pool.begin().await.map_err(backend)?;
        let inserted = query(
            "INSERT INTO messages (id, conversation_key, sender_id, recipient_id, \
             client_message_id, body, route, legacy_outcome, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(sender_id, client_message_id) DO NOTHING",
        )
        .bind(message.message_id)
        .bind(conversation_key(message.sender_id, message.recipient_id))
        .bind(message.sender_id)
        .bind(message.recipient_id)
        .bind(message.client_message_id)
        .bind(message.body)
        .bind(encode_route(message.route))
        .bind(encode_outcome(message.gateway_outcome))
        .bind(encode_time(message.created_at))
        .execute(&mut *tx)
        .await
        .map_err(backend)?;

        if inserted.rows_affected() == 0 {
            // A concurrent writer stored the same key between our lookup and the
            // insert. Rolling back leaves nothing of ours behind.
            drop(tx);
            let existing = self
                .fetch_by_client_id(message.sender_id, message.client_message_id)
                .await?
                .ok_or_else(|| {
                    StoreError::Backend(
                        "insert conflicted but the stored message is missing".to_string(),
                    )
                })?;
            return idempotent_with_attachment(existing, &message, attachment.as_ref());
        }

        match attachment.as_ref() {
            Some(NewMessageAttachment::Image(image)) => {
                self.write_image_row(
                    &mut tx,
                    message.message_id,
                    image.content_type,
                    image.bytes,
                    message.created_at,
                )
                .await?;
            }
            Some(NewMessageAttachment::File(file)) => {
                self.write_file_row(
                    &mut tx,
                    message.message_id,
                    file.file_name,
                    file.bytes,
                    message.created_at,
                )
                .await?;
            }
            None => {}
        }
        tx.commit().await.map_err(backend)?;

        let mut stored = stored_message(&message);
        match attachment.as_ref() {
            Some(NewMessageAttachment::Image(image)) => {
                stored.image = Some(MessageImageInfo {
                    content_type: image.content_type.to_string(),
                    byte_len: u32::try_from(image.bytes.len()).unwrap_or(u32::MAX),
                });
            }
            Some(NewMessageAttachment::File(file)) => {
                stored.file = Some(MessageFileInfo {
                    file_name: file.file_name.to_string(),
                    byte_len: u32::try_from(file.bytes.len()).unwrap_or(u32::MAX),
                });
            }
            None => {}
        }
        Ok(stored)
    }

    async fn record_gateway_outcome(
        &self,
        message_id: &str,
        outcome: GatewayOutcome,
    ) -> Result<Message, StoreError> {
        let _guard = self.write_lock.lock().await;
        // Only the pre-dispatch state transitions. A row that already holds a
        // result keeps it, so two writers can never overwrite each other.
        sqlx::query(
            "UPDATE messages SET legacy_outcome = ? \
             WHERE id = ? AND legacy_outcome = 'pending'",
        )
        .bind(encode_outcome(outcome))
        .bind(message_id)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        let sql = format!("SELECT {MESSAGE_COLUMNS} FROM messages WHERE id = ?");
        let row: Option<MessageRow> = query_as(sqlx::AssertSqlSafe(sql))
            .bind(message_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(backend)?;
        row.as_ref()
            .map(message_from_row)
            .transpose()?
            .ok_or(StoreError::NotFound { entity: "message" })
    }

    async fn conversation(&self, user_id: &str, peer_id: &str) -> Result<Vec<Message>, StoreError> {
        let sql = format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages WHERE conversation_key = ? \
             ORDER BY created_at, id"
        );
        let rows: Vec<MessageRow> = query_as(sqlx::AssertSqlSafe(sql))
            .bind(conversation_key(user_id, peer_id))
            .fetch_all(&self.pool)
            .await
            .map_err(backend)?;
        rows.iter().map(message_from_row).collect()
    }

    async fn messages(&self) -> Result<Vec<Message>, StoreError> {
        let sql = format!("SELECT {MESSAGE_COLUMNS} FROM messages ORDER BY created_at, id");
        let rows: Vec<MessageRow> = query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(&self.pool)
            .await
            .map_err(backend)?;
        rows.iter().map(message_from_row).collect()
    }

    async fn message(&self, message_id: &str) -> Result<Option<Message>, StoreError> {
        let sql = format!("SELECT {MESSAGE_COLUMNS} FROM messages WHERE id = ?");
        let row: Option<MessageRow> = query_as(sqlx::AssertSqlSafe(sql))
            .bind(message_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(backend)?;
        row.as_ref().map(message_from_row).transpose()
    }

    async fn save_message_image(
        &self,
        message_id: &str,
        content_type: &str,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        validate_image_content_type(content_type)?;
        validate_image_size(bytes.len())?;
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(backend)?;
        let exists: Option<String> = sqlx::query_scalar("SELECT id FROM messages WHERE id = ?")
            .bind(message_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(backend)?;
        if exists.is_none() {
            return Err(StoreError::NotFound { entity: "message" });
        }
        self.write_image_row(&mut tx, message_id, content_type, bytes, now)
            .await?;
        tx.commit().await.map_err(backend)?;
        Ok(())
    }

    async fn message_image(
        &self,
        message_id: &str,
    ) -> Result<Option<StoredMessageImage>, StoreError> {
        let row: Option<(String, Option<String>, Option<Vec<u8>>, i64)> = query_as(
            "SELECT m.image_content_type, i.storage_key, i.bytes, i.byte_len FROM messages m \
             JOIN message_images i ON i.message_id = m.id \
             WHERE m.id = ? AND m.image_content_type IS NOT NULL",
        )
        .bind(message_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        let Some((content_type, storage_key, inline, byte_len)) = row else {
            return Ok(None);
        };
        let bytes = match storage_key {
            Some(key) => {
                let images = self.images.as_deref().ok_or(StoreError::ImageUnavailable)?;
                let expected = u64::try_from(byte_len).map_err(|_| StoreError::ImageUnavailable)?;
                images.read(&key, expected).await?
            }
            None => inline.ok_or(StoreError::ImageUnavailable)?,
        };
        Ok(Some(StoredMessageImage {
            content_type,
            bytes,
        }))
    }

    async fn save_message_file(
        &self,
        message_id: &str,
        file_name: &str,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        validate_stored_file_name(file_name)?;
        validate_file_size(bytes.len())?;
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(backend)?;
        let exists: Option<String> = sqlx::query_scalar("SELECT id FROM messages WHERE id = ?")
            .bind(message_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(backend)?;
        if exists.is_none() {
            return Err(StoreError::NotFound { entity: "message" });
        }
        self.write_file_row(&mut tx, message_id, file_name, bytes, now)
            .await?;
        tx.commit().await.map_err(backend)?;
        Ok(())
    }

    async fn message_file(
        &self,
        message_id: &str,
    ) -> Result<Option<StoredMessageFile>, StoreError> {
        let row: Option<(String, Option<String>, Option<Vec<u8>>, i64)> = query_as(
            "SELECT f.file_name, f.storage_key, f.bytes, f.byte_len FROM message_files f \
             WHERE f.message_id = ?",
        )
        .bind(message_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        let Some((file_name, storage_key, inline, byte_len)) = row else {
            return Ok(None);
        };
        let bytes = match storage_key {
            Some(key) => {
                let files = self.files.as_deref().ok_or(StoreError::FileUnavailable)?;
                let expected = u64::try_from(byte_len).map_err(|_| StoreError::FileUnavailable)?;
                files.read(&key, expected).await?
            }
            None => inline.ok_or(StoreError::FileUnavailable)?,
        };
        Ok(Some(StoredMessageFile { file_name, bytes }))
    }

    async fn legacy_binding(&self, user_id: &str) -> Result<Option<LegacyBinding>, StoreError> {
        let row: Option<(Option<Vec<u8>>, Option<Vec<u8>>, Option<i64>)> = query_as(
            "SELECT credential_primary, credential_secondary, legacy_opaque_dword \
             FROM accounts WHERE id = ?",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        let Some((primary, secondary, opaque_dword)) = row else {
            return Ok(None);
        };
        let Some(primary) = primary else {
            return Ok(None);
        };
        LegacyBinding::from_blobs(&primary, secondary.as_deref(), opaque_dword).map(Some)
    }

    async fn set_legacy_binding(
        &self,
        user_id: &str,
        binding: LegacyBinding,
    ) -> Result<(), StoreError> {
        let result = query(
            "UPDATE accounts SET credential_primary = ?, credential_secondary = ?, \
             legacy_opaque_dword = ? WHERE id = ?",
        )
        .bind(binding.primary().to_vec())
        .bind(binding.secondary().map(|bytes| bytes.to_vec()))
        .bind(binding.opaque_dword().map(i64::from))
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound { entity: "account" });
        }
        Ok(())
    }

    async fn clear_legacy_binding(&self, user_id: &str) -> Result<bool, StoreError> {
        let result = query(
            "UPDATE accounts SET credential_primary = NULL, credential_secondary = NULL, \
             legacy_opaque_dword = NULL WHERE id = ? AND credential_primary IS NOT NULL",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        Ok(result.rows_affected() > 0)
    }

    async fn legacy_config(&self, user_id: &str) -> Result<Option<LegacyConfig>, StoreError> {
        let row: Option<(String, i64, String)> = query_as(
            "SELECT rtx_host, rtx_port, rtx_account FROM legacy_config WHERE account_id = ?",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        let Some((rtx_host, rtx_port, rtx_account)) = row else {
            return Ok(None);
        };
        let rtx_port = u16::try_from(rtx_port).map_err(|_| {
            StoreError::Backend(format!(
                "legacy_config.rtx_port holds {rtx_port}, outside u16"
            ))
        })?;
        Ok(Some(LegacyConfig {
            rtx_host,
            rtx_port,
            rtx_account,
        }))
    }

    async fn legacy_binding_and_config(
        &self,
        user_id: &str,
    ) -> Result<Option<(LegacyConfig, Option<LegacyBinding>)>, StoreError> {
        let row: Option<(
            String,
            i64,
            String,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<i64>,
        )> = query_as(
            "SELECT c.rtx_host, c.rtx_port, c.rtx_account, \
                    a.credential_primary, a.credential_secondary, a.legacy_opaque_dword \
             FROM legacy_config c JOIN accounts a ON a.id = c.account_id \
             WHERE c.account_id = ?",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        let Some((rtx_host, rtx_port, rtx_account, primary, secondary, opaque_dword)) = row else {
            return Ok(None);
        };
        let rtx_port = u16::try_from(rtx_port).map_err(|_| {
            StoreError::Backend(format!(
                "legacy_config.rtx_port holds {rtx_port}, outside u16"
            ))
        })?;
        let config = LegacyConfig {
            rtx_host,
            rtx_port,
            rtx_account,
        };
        let binding = match primary {
            Some(primary) => Some(LegacyBinding::from_blobs(
                &primary,
                secondary.as_deref(),
                opaque_dword,
            )?),
            None => None,
        };
        Ok(Some((config, binding)))
    }

    async fn legacy_config_owner(&self, rtx_account: &str) -> Result<Option<String>, StoreError> {
        let owner: Option<String> =
            query_scalar("SELECT account_id FROM legacy_config WHERE rtx_account = ?")
                .bind(rtx_account)
                .fetch_optional(&self.pool)
                .await
                .map_err(backend)?;
        Ok(owner)
    }

    async fn set_legacy_config(
        &self,
        user_id: &str,
        config: LegacyConfig,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        LegacyConfig::validate(&config.rtx_host, config.rtx_port, &config.rtx_account)?;
        let _guard = self.write_lock.lock().await;
        let exists: Option<String> = query_scalar("SELECT id FROM accounts WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(backend)?;
        if exists.is_none() {
            return Err(StoreError::NotFound { entity: "account" });
        }
        if let Some(owner) = self.legacy_config_owner(&config.rtx_account).await?
            && owner != user_id
        {
            return Err(StoreError::LegacyAccountInUse);
        }
        query(
            "INSERT INTO legacy_config (account_id, rtx_host, rtx_port, rtx_account, \
             created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(account_id) DO UPDATE SET rtx_host = excluded.rtx_host, \
             rtx_port = excluded.rtx_port, rtx_account = excluded.rtx_account, \
             updated_at = excluded.updated_at",
        )
        .bind(user_id)
        .bind(&config.rtx_host)
        .bind(i64::from(config.rtx_port))
        .bind(&config.rtx_account)
        .bind(encode_time(now))
        .bind(encode_time(now))
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        Ok(())
    }

    async fn delete_legacy_config(&self, user_id: &str) -> Result<bool, StoreError> {
        let result = query("DELETE FROM legacy_config WHERE account_id = ?")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        Ok(result.rows_affected() > 0)
    }

    async fn bind_legacy(
        &self,
        user_id: &str,
        binding: LegacyBinding,
        config: LegacyConfig,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        LegacyConfig::validate(&config.rtx_host, config.rtx_port, &config.rtx_account)?;
        let now = encode_time(now);
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(backend)?;

        // Every statement below runs on the transaction's own connection: the
        // in-memory store pins a single pooled connection, so a parallel pool
        // query here would wait on the transaction and time out.
        let exists: Option<String> = query_scalar("SELECT id FROM accounts WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(backend)?;
        if exists.is_none() {
            return Err(StoreError::NotFound { entity: "account" });
        }

        if let Some(owner) =
            query_scalar::<_, String>("SELECT account_id FROM legacy_config WHERE rtx_account = ?")
                .bind(&config.rtx_account)
                .fetch_optional(&mut *tx)
                .await
                .map_err(backend)?
            && owner != user_id
        {
            return Err(StoreError::LegacyAccountInUse);
        }

        query(
            "UPDATE accounts SET credential_primary = ?, credential_secondary = ?, \
             legacy_opaque_dword = ? WHERE id = ?",
        )
        .bind(binding.primary().to_vec())
        .bind(binding.secondary().map(|bytes| bytes.to_vec()))
        .bind(binding.opaque_dword().map(i64::from))
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(backend)?;

        // One statement replaces the configuration row; the old row's values
        // never outlive this transaction and no orphan row is left behind.
        query(
            "INSERT INTO legacy_config (account_id, rtx_host, rtx_port, rtx_account, \
             created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(account_id) DO UPDATE SET rtx_host = excluded.rtx_host, \
             rtx_port = excluded.rtx_port, rtx_account = excluded.rtx_account, \
             updated_at = excluded.updated_at",
        )
        .bind(user_id)
        .bind(&config.rtx_host)
        .bind(i64::from(config.rtx_port))
        .bind(&config.rtx_account)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(backend)?;

        tx.commit().await.map_err(backend)
    }

    async fn unbind_legacy(&self, user_id: &str) -> Result<bool, StoreError> {
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(backend)?;
        let config_removed = query("DELETE FROM legacy_config WHERE account_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(backend)?
            .rows_affected()
            > 0;
        let binding_removed = query(
            "UPDATE accounts SET credential_primary = NULL, credential_secondary = NULL, \
             legacy_opaque_dword = NULL WHERE id = ? AND credential_primary IS NOT NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(backend)?
        .rows_affected()
            > 0;
        tx.commit().await.map_err(backend)?;
        Ok(config_removed || binding_removed)
    }

    async fn directory_status(
        &self,
        user_id: &str,
    ) -> Result<Option<DirectoryStatusRecord>, StoreError> {
        let row: Option<(
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<i64>,
            Option<i64>,
            Option<String>,
            String,
        )> = query_as(
            "SELECT s.state, s.failure_code, d.pro_version, d.dept_version, d.member_count, \
             d.department_count, d.synced_at, s.last_attempt_at \
             FROM directory_sync_state s \
             LEFT JOIN directory_snapshots d ON d.account_id = s.account_id \
             WHERE s.account_id = ?",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        let Some((
            state,
            failure,
            pro_version,
            dept_version,
            member_count,
            department_count,
            synced_at,
            last_attempt_at,
        )) = row
        else {
            return Ok(None);
        };
        Ok(Some(DirectoryStatusRecord {
            state: DirectorySyncState::parse(&state)?,
            failure: failure
                .as_deref()
                .map(DirectoryFailureCode::parse)
                .transpose()?,
            pro_version,
            dept_version,
            member_count: directory_count(member_count, "member_count")?,
            department_count: directory_count(department_count, "department_count")?,
            synced_at: synced_at
                .as_deref()
                .map(|value| decode_time(value, "synced_at"))
                .transpose()?,
            last_attempt_at: decode_time(&last_attempt_at, "last_attempt_at")?,
        }))
    }

    async fn replace_directory(
        &self,
        user_id: &str,
        snapshot: &modern_rtx_legacy_protocol::DirectorySnapshot,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        validate_directory_snapshot(snapshot)?;
        let now = encode_time(now);
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(backend)?;

        let exists: Option<String> = query_scalar("SELECT id FROM accounts WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(backend)?;
        if exists.is_none() {
            return Err(StoreError::NotFound { entity: "account" });
        }

        // Children are removed before the snapshot row so the replacement does
        // not depend on cascade ordering; the whole sequence is one transaction,
        // so a failure anywhere leaves the previous snapshot intact.
        for statement in [
            "DELETE FROM directory_memberships WHERE account_id = ?",
            "DELETE FROM directory_members WHERE account_id = ?",
            "DELETE FROM directory_departments WHERE account_id = ?",
            "DELETE FROM directory_snapshots WHERE account_id = ?",
        ] {
            query(statement)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(backend)?;
        }

        query(
            "INSERT INTO directory_snapshots (account_id, pro_version, dept_version, \
             member_count, department_count, synced_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(user_id)
        .bind(&snapshot.pro_version)
        .bind(&snapshot.dept_version)
        .bind(snapshot.members.len() as i64)
        .bind(snapshot.departments.len() as i64)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(backend)?;

        for (position, department) in snapshot.departments.iter().enumerate() {
            query(
                "INSERT INTO directory_departments (account_id, department_id, version, position) \
                 VALUES (?, ?, ?, ?)",
            )
            .bind(user_id)
            .bind(&department.id)
            .bind(&department.version)
            .bind(position as i64)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        }

        for (position, member) in snapshot.members.iter().enumerate() {
            query(
                "INSERT INTO directory_members (account_id, uin, account_name, display_name, \
                 position) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(user_id)
            .bind(i64::from(member.uin))
            .bind(&member.nick)
            .bind(&member.name)
            .bind(position as i64)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;

            for (position, department_id) in member.departments.iter().enumerate() {
                query(
                    "INSERT INTO directory_memberships (account_id, uin, department_id, position) \
                     VALUES (?, ?, ?, ?)",
                )
                .bind(user_id)
                .bind(i64::from(member.uin))
                .bind(department_id)
                .bind(position as i64)
                .execute(&mut *tx)
                .await
                .map_err(backend)?;
            }
        }

        query(
            "INSERT INTO directory_sync_state (account_id, state, failure_code, last_attempt_at) \
             VALUES (?, 'synced', NULL, ?) \
             ON CONFLICT(account_id) DO UPDATE SET state = 'synced', failure_code = NULL, \
             last_attempt_at = excluded.last_attempt_at",
        )
        .bind(user_id)
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(backend)?;

        tx.commit().await.map_err(backend)
    }

    async fn record_directory_failure(
        &self,
        user_id: &str,
        code: DirectoryFailureCode,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let now = encode_time(now);
        let _guard = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(backend)?;
        let exists: Option<String> = query_scalar("SELECT id FROM accounts WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(backend)?;
        if exists.is_none() {
            return Err(StoreError::NotFound { entity: "account" });
        }
        query(
            "INSERT INTO directory_sync_state (account_id, state, failure_code, last_attempt_at) \
             VALUES (?, 'failed', ?, ?) \
             ON CONFLICT(account_id) DO UPDATE SET state = 'failed', \
             failure_code = excluded.failure_code, last_attempt_at = excluded.last_attempt_at",
        )
        .bind(user_id)
        .bind(code.as_str())
        .bind(&now)
        .execute(&mut *tx)
        .await
        .map_err(backend)?;
        tx.commit().await.map_err(backend)
    }

    async fn directory_entries(
        &self,
        user_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError> {
        validate_directory_page(limit)?;
        let rows: Vec<(i64, String, String)> = query_as(
            "SELECT uin, account_name, display_name FROM directory_members \
             WHERE account_id = ? ORDER BY account_name, uin LIMIT ? OFFSET ?",
        )
        .bind(user_id)
        .bind(limit as i64)
        .bind(page_offset(offset))
        .fetch_all(&self.pool)
        .await
        .map_err(backend)?;
        rows.into_iter()
            .map(|(uin, account, display_name)| {
                Ok(DirectoryEntryRecord {
                    uin: directory_uin(uin)?,
                    account,
                    display_name,
                })
            })
            .collect()
    }

    async fn search_directory(
        &self,
        user_id: &str,
        query_text: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError> {
        validate_directory_query(query_text)?;
        validate_directory_page(limit)?;
        if query_text.is_empty() {
            return Ok(Vec::new());
        }
        let pattern = format!("%{}%", escape_like(query_text));
        let rows: Vec<(i64, String, String)> = query_as(
            "SELECT uin, account_name, display_name FROM directory_members \
             WHERE account_id = ? \
             AND (account_name LIKE ? ESCAPE '\\' OR display_name LIKE ? ESCAPE '\\') \
             ORDER BY account_name, uin LIMIT ? OFFSET ?",
        )
        .bind(user_id)
        .bind(&pattern)
        .bind(&pattern)
        .bind(limit as i64)
        .bind(page_offset(offset))
        .fetch_all(&self.pool)
        .await
        .map_err(backend)?;
        rows.into_iter()
            .map(|(uin, account, display_name)| {
                Ok(DirectoryEntryRecord {
                    uin: directory_uin(uin)?,
                    account,
                    display_name,
                })
            })
            .collect()
    }

    async fn directory_departments(
        &self,
        user_id: &str,
        uin: u32,
    ) -> Result<Vec<String>, StoreError> {
        let rows: Vec<(String,)> = query_as(
            "SELECT department_id FROM directory_memberships \
             WHERE account_id = ? AND uin = ? ORDER BY position",
        )
        .bind(user_id)
        .bind(i64::from(uin))
        .fetch_all(&self.pool)
        .await
        .map_err(backend)?;
        if rows.is_empty() {
            return Err(StoreError::NotFound {
                entity: "directory member",
            });
        }
        Ok(rows
            .into_iter()
            .map(|(department_id,)| department_id)
            .collect())
    }
}

/// Converts a stored directory count into `usize`.
fn directory_count(value: Option<i64>, column: &'static str) -> Result<usize, StoreError> {
    match value {
        None => Ok(0),
        Some(value) => usize::try_from(value).map_err(|_| {
            StoreError::Backend(format!("directory snapshot {column} is not a valid count"))
        }),
    }
}

/// Converts a stored `uin` column into the protocol's `u32`.
fn directory_uin(value: i64) -> Result<u32, StoreError> {
    u32::try_from(value)
        .map_err(|_| StoreError::Backend("directory member uin does not fit u32".to_string()))
}

/// Clamps a page offset to the SQL integer range; an out-of-range offset simply
/// reads past the end.
fn page_offset(offset: usize) -> i64 {
    i64::try_from(offset).unwrap_or(i64::MAX)
}

/// Returns a stored message for a repeated idempotency key, or the conflict.
fn idempotent(existing: Message, message: &NewMessage<'_>) -> Result<Message, StoreError> {
    if existing.recipient_id == message.recipient_id && existing.body == message.body {
        Ok(existing)
    } else {
        Err(StoreError::IdempotencyConflict)
    }
}

/// The idempotency rule of an attachment-carrying insert: the attachment's kind
/// and presence are part of the content, so an image row, a file row and an
/// attachment-less row never merge.
fn idempotent_with_attachment(
    existing: Message,
    message: &NewMessage<'_>,
    attachment: Option<&NewMessageAttachment<'_>>,
) -> Result<Message, StoreError> {
    let matches = match attachment {
        None => existing.image.is_none() && existing.file.is_none(),
        Some(NewMessageAttachment::Image(_)) => existing.image.is_some() && existing.file.is_none(),
        Some(NewMessageAttachment::File(_)) => existing.file.is_some() && existing.image.is_none(),
    };
    if matches {
        idempotent(existing, message)
    } else {
        Err(StoreError::IdempotencyConflict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{NewMessageFile, NewMessageImage};

    /// Isolated runtime root so the database and its images directory are
    /// removed together and nothing in the real temp directory is touched.
    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new() -> Self {
            let root = std::env::temp_dir()
                .join(format!("modern-rtx-sqlite-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).expect("create temp root");
            Self(root)
        }

        fn database(&self) -> PathBuf {
            self.0.join("state.sqlite")
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn a_stored_file_survives_a_restart_and_keeps_its_basename() {
        let root = TempRoot::new();
        let now = OffsetDateTime::now_utc();
        let store = SqliteStore::connect(root.database())
            .await
            .expect("open store");
        store
            .insert_message_with_attachment(
                NewMessage {
                    message_id: "m-file",
                    sender_id: "alice",
                    recipient_id: "bob",
                    client_message_id: "key-file",
                    body: "see attached",
                    route: Route::LegacyInbound,
                    gateway_outcome: GatewayOutcome::Received,
                    created_at: now,
                },
                Some(NewMessageAttachment::File(NewMessageFile {
                    file_name: "季度报告 2026.pdf",
                    bytes: b"synthetic file bytes",
                })),
                10,
            )
            .await
            .expect("store the file message");

        // The bytes live in their own directory under an opaque key: the display
        // name is metadata, never a path component.
        let keys: Vec<(String, i64)> =
            query_as("SELECT storage_key, CAST(bytes IS NULL AS INTEGER) FROM message_files")
                .fetch_all(store.pool_for_raw_reads())
                .await
                .expect("raw read");
        assert_eq!(keys.len(), 1);
        let key = keys[0].0.clone();
        assert!(key.ends_with(".bin"), "the key carries the file suffix");
        assert_eq!(keys[0].1, 1, "the bytes are not inline");
        let file_path = root.0.join("files").join(&key);
        assert!(file_path.exists(), "the bytes are published on disk");
        assert!(
            !file_path.to_string_lossy().contains("季度"),
            "the display name never reaches the path"
        );
        store.clone().close().await;

        let reopened = SqliteStore::connect(root.database())
            .await
            .expect("reopen store");
        let message = reopened
            .message("m-file")
            .await
            .expect("read the row")
            .expect("the row survived the restart");
        assert_eq!(
            message.file,
            Some(modern_rtx_protocol::MessageFileInfo {
                file_name: "季度报告 2026.pdf".to_string(),
                byte_len: b"synthetic file bytes".len() as u32,
            })
        );
        let bytes = reopened
            .message_file("m-file")
            .await
            .expect("read the file")
            .expect("the file survived the restart");
        assert_eq!(bytes.bytes, b"synthetic file bytes");
        assert_eq!(bytes.file_name, "季度报告 2026.pdf");

        assert!(matches!(
            reopened.save_message_file("m-file", "..", b"x", now).await,
            Err(StoreError::InvalidFileName)
        ));
    }

    #[tokio::test]
    async fn a_file_upload_failed_outcome_is_storable_on_the_durable_store() {
        // The 0010 CHECK vocabulary did not know `file_upload_failed`; without
        // the 0014 rebuild the gateway's upload-failure write would be refused
        // by the schema exactly when the failure must be recorded.
        let root = TempRoot::new();
        let now = OffsetDateTime::now_utc();
        let store = SqliteStore::connect(root.database())
            .await
            .expect("open store");
        store
            .insert_message(
                NewMessage {
                    message_id: "m-pending",
                    sender_id: "alice",
                    recipient_id: "bob",
                    client_message_id: "key-upload",
                    body: "attachment message",
                    route: Route::LegacyGateway,
                    gateway_outcome: GatewayOutcome::Pending,
                    created_at: now,
                },
                10,
            )
            .await
            .expect("store the pre-dispatch row");

        let recorded = store
            .record_gateway_outcome("m-pending", GatewayOutcome::FileUploadFailed)
            .await
            .expect("the outcome write satisfies the CHECK constraint");
        assert_eq!(recorded.gateway_outcome, GatewayOutcome::FileUploadFailed);

        let reread = store
            .message("m-pending")
            .await
            .expect("read the row")
            .expect("the row survived");
        assert_eq!(reread.gateway_outcome, GatewayOutcome::FileUploadFailed);
    }

    #[tokio::test]
    async fn the_v14_rebuild_restores_stored_images_and_files() {
        // The 0014 rebuild drops `messages` while both attachment tables cascade
        // from it. Re-running its SQL over a populated store exercises exactly
        // that path, so a future edit that forgets one backup table fails here.
        let root = TempRoot::new();
        let now = OffsetDateTime::now_utc();
        let store = SqliteStore::connect(root.database())
            .await
            .expect("open store");
        store
            .insert_message_with_attachment(
                NewMessage {
                    message_id: "m-image",
                    sender_id: "alice",
                    recipient_id: "bob",
                    client_message_id: "key-image",
                    body: "image",
                    route: Route::Native,
                    gateway_outcome: GatewayOutcome::NotApplicable,
                    created_at: now,
                },
                Some(NewMessageAttachment::Image(NewMessageImage {
                    content_type: "image/png",
                    bytes: b"synthetic image bytes",
                })),
                10,
            )
            .await
            .expect("store the image message");
        store
            .insert_message_with_attachment(
                NewMessage {
                    message_id: "m-file",
                    sender_id: "alice",
                    recipient_id: "bob",
                    client_message_id: "key-file",
                    body: "file",
                    route: Route::Native,
                    gateway_outcome: GatewayOutcome::NotApplicable,
                    created_at: now,
                },
                Some(NewMessageAttachment::File(NewMessageFile {
                    file_name: "报告.txt",
                    bytes: b"synthetic file bytes",
                })),
                10,
            )
            .await
            .expect("store the file message");

        sqlx::raw_sql(include_str!(
            "../../migrations/0014_file_upload_outcome.sql"
        ))
        .execute(store.pool_for_raw_reads())
        .await
        .expect("the rebuild runs over a populated store");

        let image = store
            .message_image("m-image")
            .await
            .expect("read the image")
            .expect("the image row was restored");
        assert_eq!(image.bytes, b"synthetic image bytes");
        let file = store
            .message_file("m-file")
            .await
            .expect("read the file")
            .expect("the file row was restored");
        assert_eq!(file.file_name, "报告.txt");
        assert_eq!(file.bytes, b"synthetic file bytes");
        assert!(store.message("m-image").await.expect("row").is_some());
        assert!(store.message("m-file").await.expect("row").is_some());
    }

    #[tokio::test]
    async fn a_provisional_session_lifts_the_logout_only_on_first_use() {
        let root = TempRoot::new();
        let store = SqliteStore::connect(root.database())
            .await
            .expect("open store");
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");
        assert!(
            store
                .logout_account("alice", now, now)
                .await
                .expect("signed out")
                .suppressed
        );

        let pending = TokenDigest::of("pending");
        store
            .create_session(
                pending,
                "alice",
                now,
                now + time::Duration::hours(1),
                8,
                true,
            )
            .await
            .expect("create provisional session");
        assert!(
            store
                .is_session_suppressed("alice")
                .await
                .expect("suppressed"),
            "an unused sign-in token leaves the account signed out"
        );
        assert!(
            store
                .session(&pending)
                .await
                .expect("session")
                .is_some_and(|session| session.provisional)
        );

        let later = now + time::Duration::seconds(1);
        assert!(
            store
                .consume_provisional_session(&pending, later)
                .await
                .expect("activate"),
            "the first use activates the issued session"
        );
        assert!(
            !store
                .is_session_suppressed("alice")
                .await
                .expect("suppressed"),
            "activation clears the suppression in the same transaction"
        );
        assert!(
            !store
                .session(&pending)
                .await
                .expect("session")
                .expect("row")
                .provisional
        );
        assert!(
            store
                .consume_provisional_session(&pending, later)
                .await
                .expect("repeat activation"),
            "a repeated activation of a live session is a success"
        );
        store.pool.close().await;
    }

    /// Two first requests can present the same fresh token: both must succeed,
    /// while a revoked or expired session must still fail closed.
    #[tokio::test]
    async fn concurrent_activations_of_one_session_succeed_until_it_is_revoked() {
        let root = TempRoot::new();
        let store = SqliteStore::connect(root.database())
            .await
            .expect("open store");
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");
        store
            .logout_account("alice", now, now)
            .await
            .expect("signed out");
        let pending = TokenDigest::of("pending");
        store
            .create_session(
                pending,
                "alice",
                now,
                now + time::Duration::hours(1),
                8,
                true,
            )
            .await
            .expect("create provisional session");
        let later = now + time::Duration::seconds(1);

        let (first, second) = tokio::join!(
            store.consume_provisional_session(&pending, later),
            store.consume_provisional_session(&pending, later),
        );
        assert!(first.expect("first activation"), "the winner activates");
        assert!(
            second.expect("second activation"),
            "the loser sees an already activated live session"
        );
        assert!(
            !store
                .is_session_suppressed("alice")
                .await
                .expect("suppressed")
        );

        store
            .logout_account("alice", later, later)
            .await
            .expect("the logout revokes the session");
        assert!(
            !store
                .consume_provisional_session(&pending, later)
                .await
                .expect("revoked activation"),
            "a revoked session is not activatable"
        );
        assert!(
            !store
                .consume_provisional_session(&pending, later + time::Duration::hours(2))
                .await
                .expect("expired activation"),
            "an expired session is not activatable"
        );
        store.pool.close().await;
    }

    #[tokio::test]
    async fn a_queued_logout_revokes_a_provisional_session_and_survives_reopen() {
        let root = TempRoot::new();
        let store = SqliteStore::connect(root.database())
            .await
            .expect("open store");
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");
        let pending = TokenDigest::of("pending");
        store
            .create_session(
                pending,
                "alice",
                now,
                now + time::Duration::hours(1),
                8,
                true,
            )
            .await
            .expect("create provisional session");

        let outcome = store
            .logout_account("alice", now + time::Duration::seconds(1), now)
            .await
            .expect("queued logout runs");
        assert!(outcome.suppressed);
        assert!(
            store.session(&pending).await.expect("session").is_none(),
            "a provisional row is revoked like any other session"
        );
        store.pool.close().await;
        drop(store);

        let reopened = SqliteStore::connect(root.database())
            .await
            .expect("reopen store");
        assert!(
            reopened
                .is_session_suppressed("alice")
                .await
                .expect("suppressed"),
            "a restart stays signed out"
        );
        reopened.pool.close().await;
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
    async fn a_directory_snapshot_is_paged_searched_and_isolated_per_account() {
        let root = TempRoot::new();
        let now = OffsetDateTime::now_utc();
        let store = SqliteStore::connect(root.database())
            .await
            .expect("open store");
        for account in ["me", "someone-else"] {
            store
                .upsert_account(account, account, Realm::Rtx, now)
                .await
                .expect("upsert account");
        }
        store
            .replace_directory("me", &sample_snapshot(), now)
            .await
            .expect("store the snapshot");

        let page = store.directory_entries("me", 0, 1).await.expect("page");
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].uin, 1001);
        assert_eq!(page[0].account, "Alice");
        assert_eq!(page[0].display_name, "Alice Chen");
        assert_eq!(
            store.directory_entries("me", 1, 1).await.expect("page")[0].uin,
            1002
        );
        assert!(
            store
                .directory_entries("me", 2, 1)
                .await
                .expect("page")
                .is_empty(),
            "paging stops at the end of the snapshot"
        );

        // Account and display name are both searchable, ASCII case-insensitively,
        // while the stored casing is what a caller receives back.
        assert_eq!(
            store
                .search_directory("me", "alice", 0, 10)
                .await
                .expect("search")[0]
                .account,
            "Alice"
        );
        assert_eq!(
            store
                .search_directory("me", "CHEN", 0, 10)
                .await
                .expect("search")[0]
                .display_name,
            "Alice Chen"
        );
        assert!(
            store
                .search_directory("me", "nobody", 0, 10)
                .await
                .expect("search")
                .is_empty()
        );
        assert_eq!(
            store
                .directory_departments("me", 1001)
                .await
                .expect("memberships"),
            vec!["root".to_string(), "ops".to_string()]
        );

        let status = store
            .directory_status("me")
            .await
            .expect("status")
            .expect("row");
        assert_eq!(status.state, DirectorySyncState::Synced);
        assert_eq!(status.pro_version.as_deref(), Some("11"));
        assert_eq!(status.dept_version.as_deref(), Some("22"));
        assert_eq!(status.member_count, 2);
        assert_eq!(status.department_count, 2);
        assert!(status.failure.is_none());

        assert!(
            store
                .directory_entries("someone-else", 0, 10)
                .await
                .expect("isolation")
                .is_empty(),
            "another account never sees this snapshot"
        );
        assert!(
            store
                .directory_status("someone-else")
                .await
                .expect("isolation")
                .is_none()
        );

        store.pool.close().await;
        drop(store);

        // The snapshot and its status survive a restart.
        let reopened = SqliteStore::connect(root.database())
            .await
            .expect("reopen store");
        assert_eq!(
            reopened
                .search_directory("me", "bob", 0, 10)
                .await
                .expect("search")
                .len(),
            1
        );
        assert_eq!(
            reopened
                .directory_status("me")
                .await
                .expect("status")
                .expect("row")
                .member_count,
            2
        );
        reopened.pool.close().await;
    }

    #[tokio::test]
    async fn a_rejected_snapshot_and_a_failed_sync_keep_the_stored_directory() {
        let root = TempRoot::new();
        let now = OffsetDateTime::now_utc();
        let store = SqliteStore::connect(root.database())
            .await
            .expect("open store");
        store
            .upsert_account("me", "me", Realm::Rtx, now)
            .await
            .expect("upsert account");
        store
            .replace_directory("me", &sample_snapshot(), now)
            .await
            .expect("store the snapshot");

        // A store-rejected snapshot writes nothing at all: the previous rows,
        // including the memberships, are still exactly as they were.
        let mut broken = sample_snapshot();
        broken.members[0].departments = vec!["nowhere".to_string()];
        assert!(matches!(
            store.replace_directory("me", &broken, now).await,
            Err(StoreError::InvalidDirectorySnapshot(
                "membership of an unknown department"
            ))
        ));
        assert_eq!(
            store
                .directory_entries("me", 0, 10)
                .await
                .expect("page")
                .len(),
            2
        );
        assert_eq!(
            store
                .directory_departments("me", 1001)
                .await
                .expect("memberships"),
            vec!["root".to_string(), "ops".to_string()]
        );

        // A failed sync records only the bounded code and keeps the snapshot.
        store
            .record_directory_failure("me", DirectoryFailureCode::Timeout, now)
            .await
            .expect("record failure");
        let status = store
            .directory_status("me")
            .await
            .expect("status")
            .expect("row");
        assert_eq!(status.state, DirectorySyncState::Failed);
        assert_eq!(status.failure, Some(DirectoryFailureCode::Timeout));
        assert_eq!(status.pro_version.as_deref(), Some("11"));
        assert_eq!(status.member_count, 2);
        assert_eq!(
            store
                .directory_entries("me", 0, 10)
                .await
                .expect("page")
                .len(),
            2
        );

        // A successful sync replaces the snapshot whole: no old member, no old
        // membership and no failure code survives.
        store
            .replace_directory(
                "me",
                &directory_snapshot(&[("root", "9")], &[(7, "Carol", "Carol Wu", &["root"])]),
                now,
            )
            .await
            .expect("replace");
        let status = store
            .directory_status("me")
            .await
            .expect("status")
            .expect("row");
        assert_eq!(status.state, DirectorySyncState::Synced);
        assert!(status.failure.is_none());
        assert_eq!(status.member_count, 1);
        assert_eq!(
            store.directory_entries("me", 0, 10).await.expect("page")[0].account,
            "Carol"
        );
        assert!(matches!(
            store.directory_departments("me", 1001).await,
            Err(StoreError::NotFound { .. })
        ));
        assert!(matches!(
            store
                .replace_directory("ghost", &sample_snapshot(), now)
                .await,
            Err(StoreError::NotFound { entity: "account" })
        ));

        store.pool.close().await;
    }
}
