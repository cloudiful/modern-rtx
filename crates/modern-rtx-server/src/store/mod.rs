//! Durable persistence seam.
//!
//! Every piece of server state that must survive a restart — accounts, sessions,
//! messages, contacts and the per-account legacy RTX binding — is reached through
//! the [`Store`] trait. [`PostgresStore`] (in `src/store/postgres/`, SeaORM
//! entities and an explicit migration) is the one runtime backend. The volatile
//! in-memory backend stays a test-only double. See `doc/persistence.md`.
//!
//! # Why the trait is asynchronous
//!
//! [`crate::state::AppState`] holds an `Arc<dyn Store>`, and a native
//! `async fn` in a trait is not dyn-compatible, so the trait is written with
//! [`async_trait`](macro@async_trait) and every backend method returns a boxed
//! future. The PostgreSQL backend genuinely needs it: its pool must be awaited,
//! never blocked on a tokio worker thread. The whole API layer (`routes.rs`,
//! `ws.rs`, `auth.rs`) is therefore `async` down to `AppState`.
//!
//! # What the store does not decide
//!
//! Capacity limits, idempotency content comparison and route selection are
//! caller policy. Every method that is bounded takes the bound as an explicit
//! argument — `max_sessions`, `max_messages` — so the same backend can serve a
//! local deployment with a 1000-message log and a larger one with a
//! 1M-message log, and so the current in-memory caps stay where they are
//! configured today.
//!
//! # Credential material
//!
//! [`LegacyBinding`] carries the two 16-byte MD5-derived compatibility digests
//! of the legacy selector-1 login and the account's opaque dword. They are
//! never a password, never derived backwards into one, and the type has no
//! `Debug` that would print them. A database holding this table must be treated
//! as a credential store: replaying the pair impersonates that account against a
//! legacy server.

mod attachment_files;
mod attachments;
mod codec;
mod contacts;
mod conversations;
mod digest;
mod directory;
mod identity;
mod legacy;
#[cfg(test)]
mod memory;
mod messages;
pub mod postgres;

pub use attachments::{
    MAX_STORED_FILE_BYTES, MAX_STORED_IMAGE_BYTES, NewMessageAttachment, NewMessageFile,
    NewMessageImage, StoredMessageFile, StoredMessageImage,
};
pub(crate) use attachments::{
    validate_file_size, validate_image_content_type, validate_image_size, validate_stored_file_name,
};
pub use contacts::{ContactRecord, ContactSource};
pub(crate) use conversations::preview_body;
pub use conversations::{
    CONVERSATION_PREVIEW_CHARS, ConversationSummaryRecord, MAX_RECENT_CONVERSATIONS,
    conversation_key,
};
pub use digest::TokenDigest;
pub use directory::{
    DirectoryEntryRecord, DirectoryFailureCode, DirectoryStatusRecord, DirectorySyncState,
    MAX_DIRECTORY_ENTRY_PAGE, MAX_DIRECTORY_SEARCH_CHARS,
};
pub(crate) use directory::{
    validate_directory_page, validate_directory_query, validate_directory_snapshot,
};
pub use identity::{AccountLogout, AccountRecord, SessionRecord};
pub use legacy::{CREDENTIAL_BYTES, LegacyBinding, LegacyConfig};
pub(crate) use legacy::{MAX_ACCOUNT_NAME_BYTES, MAX_ACCOUNT_UNITS};
#[cfg(test)]
pub(crate) use memory::MemoryStore;
#[cfg(test)]
pub(crate) use memory::{CommitGate, CommitMethod};
pub use messages::NewMessage;
pub(crate) use messages::stored_message;
pub use postgres::PostgresStore;

use modern_rtx_protocol::{GatewayOutcome, Message, Realm};
use time::OffsetDateTime;

/// Failure of a store operation.
///
/// The variants are typed rather than stringly so the API layer can map them to
/// stable protocol errors without parsing text. A backend failure is the only
/// variant that carries free text, and it must never carry credential bytes.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A referenced row does not exist.
    #[error("{entity} not found")]
    NotFound {
        /// Which entity was referenced.
        entity: &'static str,
    },
    /// The same `(sender, client_message_id)` already stores different content.
    #[error("idempotency key reused with different content")]
    IdempotencyConflict,
    /// The live-session bound was reached; nothing was evicted.
    #[error("session capacity of {max} reached")]
    SessionCapacity {
        /// The caller-supplied bound.
        max: usize,
    },
    /// The message-log bound was reached; nothing was evicted.
    #[error("message capacity of {max} reached")]
    MessageCapacity {
        /// The caller-supplied bound.
        max: usize,
    },
    /// A stored credential blob is not exactly [`CREDENTIAL_BYTES`] long.
    #[error("{field} must be {expected} bytes, got {actual}")]
    CredentialLength {
        /// Column name.
        field: &'static str,
        /// Required length.
        expected: usize,
        /// Observed length.
        actual: usize,
    },
    /// A stored opaque dword does not fit the legacy `u32` field.
    #[error("legacy opaque dword {value} does not fit u32")]
    OpaqueDwordRange {
        /// Observed value.
        value: i64,
    },
    /// Another web account already holds the requested RTX account binding.
    ///
    /// Two web accounts driving the same RTX identity would displace each
    /// other's legacy sessions, so the second binding is rejected.
    #[error("legacy RTX account is already bound to another web account")]
    LegacyAccountInUse,
    /// The contact came from RTX traffic and is read-only.
    ///
    /// Editing or deleting it is refused instead of being silently ignored:
    /// the traffic-derived address book is owned by the protocol, not by the
    /// local user.
    #[error("contact comes from RTX and cannot be edited here")]
    ContactReadOnly,
    /// A legacy configuration value failed validation.
    ///
    /// The detail names the rejected field and its shape; it never carries a
    /// password (the config has no password field at all).
    #[error("invalid legacy configuration: {0}")]
    InvalidLegacyConfig(String),
    /// The backend itself failed (I/O, lock poisoning, SQLite error).
    #[error("store backend failure: {0}")]
    Backend(String),
    /// The schema is not an empty schema or a schema this dev mock owns; it is
    /// left untouched instead of being treated as synthetic state.
    #[error("refusing non-dev-mock schema: {0}")]
    DevMockDatabaseOwnership(String),
    /// An image exceeds the store's byte bound and was not written.
    #[error("image of {actual} bytes exceeds the {max}-byte limit")]
    ImageTooLarge {
        /// The configured bound.
        max: usize,
        /// The rejected length.
        actual: usize,
    },
    /// The media type is not a short printable token, so it would be unsafe to
    /// persist and later emit as a response header.
    #[error("image media type is empty, too long or not printable")]
    InvalidImageContentType,
    /// A referenced image file is missing, unreadable, not a regular file, or
    /// does not match its recorded length. The database reference is not
    /// deleted; the failure is surfaced instead.
    #[error("stored image bytes are unavailable")]
    ImageUnavailable,
    /// An ordinary file exceeds the store's byte bound and was not written.
    #[error("file of {actual} bytes exceeds the {max}-byte limit")]
    FileTooLarge {
        /// The configured bound.
        max: usize,
        /// The rejected length.
        actual: usize,
    },
    /// The display name would be unsafe to persist and later echo.
    #[error("file name is empty, too long or contains a forbidden unit")]
    InvalidFileName,
    /// A referenced file on disk is missing, unreadable, not a regular file, or
    /// does not match its recorded length. The database reference is not
    /// deleted; the failure is surfaced instead.
    #[error("stored file bytes are unavailable")]
    FileUnavailable,
    /// A directory read asked for more than [`MAX_DIRECTORY_ENTRY_PAGE`] rows.
    #[error("directory page exceeds the {max}-row limit")]
    DirectoryPageTooLarge {
        /// The fixed page bound.
        max: usize,
    },
    /// A directory search query is too long or carries a control character.
    #[error("directory query is too long or not printable")]
    InvalidDirectoryQuery,
    /// A snapshot failed store-side validation; the reason is a static field
    /// name or rule, never directory data.
    #[error("invalid directory snapshot: {0}")]
    InvalidDirectorySnapshot(&'static str),
}

/// Durable server state.
///
/// Implementations must be `Send + Sync` and internally serialise their own
/// writes; callers share one `Arc<dyn Store>` across all request handlers.
///
/// The trait is `async` because it is used through `Arc<dyn Store>` (which
/// rules out native `async fn` in traits) and because a real backend must await
/// its connection pool rather than block a worker thread.
#[async_trait::async_trait]
pub trait Store: Send + Sync {
    /// Writes or refreshes an account's identity columns.
    ///
    /// Enrollment, credentials and the legacy binding are *not* touched: a
    /// repeated login must never reset them.
    async fn upsert_account(
        &self,
        user_id: &str,
        display_name: &str,
        realm: Realm,
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    /// Looks an account up by id.
    async fn account(&self, user_id: &str) -> Result<Option<AccountRecord>, StoreError>;

    /// Marks an existing account as activated in the native system.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if the account was never upserted.
    async fn set_enrolled(&self, user_id: &str, now: OffsetDateTime) -> Result<(), StoreError>;

    /// Deactivates an existing account, restoring the state before a sign-in.
    ///
    /// Used only to compensate a web session that must not survive: the caller
    /// has already verified (or is rolling back) the identity.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if the account was never upserted.
    async fn clear_enrolled(&self, user_id: &str, now: OffsetDateTime) -> Result<(), StoreError>;

    /// Whether an account is activated. An unknown account is `false`, exactly
    /// like the in-memory set this replaces.
    async fn is_enrolled(&self, user_id: &str) -> Result<bool, StoreError>;

    /// Stores a new session for `user_id` after purging expired ones.
    ///
    /// The purge happens inside this call so the capacity decision sees only
    /// live sessions, matching the single locked block it replaces.
    ///
    /// # Errors
    ///
    /// [`StoreError::SessionCapacity`] when `max_sessions` live sessions already
    /// exist. Nothing is evicted and nothing is inserted.
    async fn create_session(
        &self,
        token: TokenDigest,
        user_id: &str,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
        max_sessions: usize,
        provisional: bool,
    ) -> Result<SessionRecord, StoreError>;

    /// Resolves a token digest to its session.
    ///
    /// Expiry is *not* filtered here; callers purge first and compare
    /// `expires_at` themselves, which is what the previous in-memory path did.
    async fn session(&self, token: &TokenDigest) -> Result<Option<SessionRecord>, StoreError>;

    /// Whether the account has a live session at `now`, provisional or not.
    ///
    /// Used by sign-in compensation: after deleting its own token it only clears
    /// enrollment when no session remains, so a later sign-in (which inserted
    /// its own session first) keeps its activation.
    async fn session_exists_for_user(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    /// Deletes one session by token digest; returns whether it existed.
    async fn delete_session(&self, token: &TokenDigest) -> Result<bool, StoreError>;

    /// Revokes every session of `user_id` created at or before `cutoff`.
    ///
    /// Suppression is recorded only when no live session remains, so a sign-in
    /// that completed after the logout request (a newer session) survives and
    /// the stale logout cannot suppress the account.
    async fn logout_account(
        &self,
        user_id: &str,
        cutoff: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<AccountLogout, StoreError>;

    /// Whether the account was explicitly logged out account-wide.
    ///
    /// A missing account row is not suppressed.
    async fn is_session_suppressed(&self, user_id: &str) -> Result<bool, StoreError>;

    /// Clears the account-wide logout suppression.
    ///
    /// Only a successful credential sign-in calls this.
    async fn clear_session_suppressed(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    /// Activates a provisional session on its first use.
    ///
    /// In one transaction it flips `provisional` to false and clears the
    /// account-wide logout suppression. Returns `false` when the digest names
    /// no live session (unknown, expired or revoked). An already activated live
    /// session of the same digest is a success: two concurrent first requests
    /// can both carry a fresh token, and only one of them can win the flag.
    async fn consume_provisional_session(
        &self,
        token: &TokenDigest,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    /// Removes every session whose `expires_at` is at or before `now`.
    async fn purge_expired(&self, now: OffsetDateTime) -> Result<usize, StoreError>;

    /// Number of stored sessions, live or not.
    async fn session_count(&self) -> Result<usize, StoreError>;

    /// Writes or refreshes one explicit contact-list entry.
    ///
    /// Both accounts must already exist (the schema declares foreign keys).
    async fn upsert_contact(
        &self,
        user_id: &str,
        peer_id: &str,
        alias: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    /// Explicit contact-list entries of `user_id`, ordered by peer id.
    async fn contacts(&self, user_id: &str) -> Result<Vec<ContactRecord>, StoreError>;

    /// Records a peer the caller addressed into (or heard from through) the
    /// legacy gateway.
    ///
    /// The alias is the RTX account name the traffic carried; no display name
    /// is fabricated. Upserting refreshes the timestamp only.
    async fn upsert_legacy_peer(
        &self,
        account_id: &str,
        rtx_wire_id: &str,
        alias: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    /// Legacy peers recorded for `account_id`, ordered by peer id.
    async fn legacy_peers(&self, account_id: &str) -> Result<Vec<ContactRecord>, StoreError>;

    /// Adds a manual contact, or refreshes the remark of an existing one.
    ///
    /// A peer is one row: if traffic already recorded it (`source = rtx`), the
    /// row is returned unchanged and stays read-only — nothing is promoted and
    /// the traffic alias cannot be overwritten. The API layer turns that
    /// unchanged `rtx` result into a `409` rather than a silent no-op. If the
    /// caller already added the peer manually, the new remark replaces the old
    /// one.
    async fn add_manual_contact(
        &self,
        account_id: &str,
        peer_id: &str,
        remark: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<ContactRecord, StoreError>;

    /// Sets or clears the remark of a manual contact.
    ///
    /// Returns [`StoreError::ContactReadOnly`] for a traffic-derived peer and
    /// [`StoreError::NotFound`] when the account has no such entry.
    async fn set_contact_remark(
        &self,
        account_id: &str,
        peer_id: &str,
        remark: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<ContactRecord, StoreError>;

    /// Removes a manual contact.
    ///
    /// [`StoreError::ContactReadOnly`] for a traffic-derived peer. Messages are
    /// untouched: the history stays readable after the contact is gone.
    async fn delete_contact(&self, account_id: &str, peer_id: &str) -> Result<bool, StoreError>;

    /// Deletes the caller's messages with one peer and returns how many rows
    /// were removed.
    ///
    /// Only rows where `user_id` is a participant are touched, in either
    /// direction. The peer's own account (another web caller) keeps its rows.
    async fn delete_conversation(&self, user_id: &str, peer_id: &str) -> Result<usize, StoreError>;

    /// One row per conversation the caller participates in.
    ///
    /// Ordered by the newest message instant, descending; `limit` is clamped to
    /// [`MAX_RECENT_CONVERSATIONS`]. The peer is resolved per row from the
    /// message direction against `user_id`.
    async fn recent_conversations(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationSummaryRecord>, StoreError>;

    /// Finds a message by its `(sender, client_message_id)` idempotency key.
    async fn find_by_client_id(
        &self,
        sender_id: &str,
        client_message_id: &str,
    ) -> Result<Option<Message>, StoreError>;

    /// Number of stored messages.
    async fn message_count(&self) -> Result<usize, StoreError>;

    /// Records a message, idempotently.
    ///
    /// A repeat of the same `(sender, client_message_id)` with the same
    /// recipient and body returns the stored message unchanged — including its
    /// route and gateway outcome, which are therefore never recomputed. The same
    /// key with different content is [`StoreError::IdempotencyConflict`].
    /// A new message is rejected with [`StoreError::MessageCapacity`] once
    /// `max_messages` rows exist; the log is never evicted.
    async fn insert_message(
        &self,
        message: NewMessage<'_>,
        max_messages: usize,
    ) -> Result<Message, StoreError>;

    /// Records a message and its inline attachment as one atomic write.
    ///
    /// A stored row may announce an image or a file only when its bytes were
    /// stored with it, so a failure here stores **nothing**: the caller can retry
    /// from a clean state instead of finding a row that claims bytes it cannot
    /// serve. The idempotency rule matches [`Store::insert_message`], with the
    /// attachment's kind and presence compared as well: the same key with a
    /// different kind, or with an attachment where the stored row has none (or
    /// the reverse), is [`StoreError::IdempotencyConflict`]. Comparing the bytes
    /// themselves is the caller's job, because only it can decide what "the same
    /// attachment" means.
    async fn insert_message_with_attachment(
        &self,
        message: NewMessage<'_>,
        attachment: Option<NewMessageAttachment<'_>>,
        max_messages: usize,
    ) -> Result<Message, StoreError>;

    /// Records the gateway result of a message whose row already exists.
    ///
    /// The pre-dispatch row carries [`GatewayOutcome::Pending`]; this
    /// transitions it to the observed result exactly once. A row that already
    /// holds a result is left unchanged, so two writers cannot overwrite each
    /// other's outcome. The stored row is returned, and its outcome is the
    /// caller's effective answer.
    async fn record_gateway_outcome(
        &self,
        message_id: &str,
        outcome: GatewayOutcome,
    ) -> Result<Message, StoreError>;

    /// Messages between the two accounts, oldest first.
    async fn conversation(&self, user_id: &str, peer_id: &str) -> Result<Vec<Message>, StoreError>;

    /// Every stored message, oldest first.
    ///
    /// This exists for diagnostics and the legacy `AppState::messages` view;
    /// request paths use [`Store::conversation`].
    async fn messages(&self) -> Result<Vec<Message>, StoreError>;

    /// One message by its stored id, if it exists.
    ///
    /// Used after an image is attached, to re-announce the refreshed row.
    async fn message(&self, message_id: &str) -> Result<Option<Message>, StoreError>;

    /// Stores the image bytes of an already stored message.
    ///
    /// The first image wins: a second call for the same message leaves the
    /// stored bytes and metadata untouched. The transfer `KEY` is never part of
    /// this record.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if the message does not exist.
    async fn save_message_image(
        &self,
        message_id: &str,
        content_type: &str,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    /// Reads the stored image of one message, if any.
    async fn message_image(
        &self,
        message_id: &str,
    ) -> Result<Option<StoredMessageImage>, StoreError>;

    /// Stores the ordinary-file bytes of an already stored message.
    ///
    /// The first file wins, exactly like [`Store::save_message_image`]: a second
    /// call for the same message leaves the stored bytes and metadata untouched.
    /// The transfer `KEY` is never part of this record.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if the message does not exist;
    /// [`StoreError::InvalidFileName`] or [`StoreError::FileTooLarge`] if the
    /// name or the length is refused.
    async fn save_message_file(
        &self,
        message_id: &str,
        file_name: &str,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    /// Reads the stored ordinary file of one message, if any.
    async fn message_file(&self, message_id: &str)
    -> Result<Option<StoredMessageFile>, StoreError>;

    /// Reads the legacy RTX binding of an account.
    async fn legacy_binding(&self, user_id: &str) -> Result<Option<LegacyBinding>, StoreError>;

    /// Clears the legacy RTX binding columns of an account; returns whether a
    /// binding existed.
    async fn clear_legacy_binding(&self, user_id: &str) -> Result<bool, StoreError>;

    /// Reads the legacy RTX configuration of an account.
    async fn legacy_config(&self, user_id: &str) -> Result<Option<LegacyConfig>, StoreError>;

    /// Reads the configuration and the credential binding as one consistent
    /// snapshot.
    ///
    /// `None` means the account has no legacy configuration at all.
    /// `Some((config, None))` means a configuration exists without a complete
    /// credential binding. Callers that decide whether a live session still
    /// serves the stored binding must use this instead of two separate reads,
    /// which a concurrent bind could interleave into a mismatched pair.
    async fn legacy_binding_and_config(
        &self,
        user_id: &str,
    ) -> Result<Option<(LegacyConfig, Option<LegacyBinding>)>, StoreError>;

    /// Reads the owner of an RTX account binding, if any.
    ///
    /// This is the lookup behind the one-RTX-account-per-web-account rule: the
    /// caller rejects a re-bind to an RTX identity another web account holds,
    /// and the store's UNIQUE constraint remains the race-safe backstop.
    async fn legacy_config_owner(&self, rtx_account: &str) -> Result<Option<String>, StoreError>;

    /// Writes the legacy RTX configuration of an existing account.
    ///
    /// The values are validated here, not trusted: an invalid host, port or
    /// RTX account is [`StoreError::InvalidLegacyConfig`] and nothing is
    /// written.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if the account was never upserted;
    /// [`StoreError::LegacyAccountInUse`] if another web account already holds
    /// this RTX account.
    async fn set_legacy_config(
        &self,
        user_id: &str,
        config: LegacyConfig,
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    /// Persists the credential binding and the legacy configuration of one web
    /// account in a single transaction.
    ///
    /// This is the atomic write behind a bind and a re-bind: the old binding
    /// and configuration are replaced together, so no intermediate state and no
    /// orphaned configuration row can be observed. A binding to an RTX account
    /// another web account already holds is rejected.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if the account was never upserted;
    /// [`StoreError::InvalidLegacyConfig`] for an invalid host, port or RTX
    /// account; [`StoreError::LegacyAccountInUse`] for a contested RTX account.
    async fn bind_legacy(
        &self,
        user_id: &str,
        binding: LegacyBinding,
        config: LegacyConfig,
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    /// Removes the legacy binding and configuration of one web account together
    /// in a single transaction; returns whether anything was bound.
    async fn unbind_legacy(&self, user_id: &str) -> Result<bool, StoreError>;

    /// Reads the directory sync status of an account.
    ///
    /// `None` means no attempt was ever recorded for this account.
    async fn directory_status(
        &self,
        user_id: &str,
    ) -> Result<Option<DirectoryStatusRecord>, StoreError>;

    /// Atomically replaces an account's whole directory snapshot.
    ///
    /// The old snapshot stays readable until the new one is fully written: a
    /// failure inside the write leaves the previous rows untouched, so a
    /// half-applied directory can never be observed.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if the account was never upserted;
    /// [`StoreError::InvalidDirectorySnapshot`] if the snapshot breaks a bound.
    async fn replace_directory(
        &self,
        user_id: &str,
        snapshot: &modern_rtx_legacy_protocol::DirectorySnapshot,
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    /// Records a failed directory sync without touching the stored snapshot.
    ///
    /// Only the bounded [`DirectoryFailureCode`] is stored, never a raw server
    /// or transport message.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if the account was never upserted.
    async fn record_directory_failure(
        &self,
        user_id: &str,
        code: DirectoryFailureCode,
        now: OffsetDateTime,
    ) -> Result<(), StoreError>;

    /// Reads one bounded page of an account's directory, ordered by account.
    ///
    /// # Errors
    ///
    /// [`StoreError::DirectoryPageTooLarge`] if `limit` exceeds
    /// [`MAX_DIRECTORY_ENTRY_PAGE`].
    async fn directory_entries(
        &self,
        user_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError>;

    /// Searches an account's directory by account name or display name.
    ///
    /// The match is a case-insensitive substring match over both fields, and the
    /// query is escaped so `%` and `_` are literals rather than wildcards. An
    /// empty query returns no rows; paging uses the same bound as
    /// [`Store::directory_entries`].
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidDirectoryQuery`] for an over-long or unprintable
    /// query; [`StoreError::DirectoryPageTooLarge`] for an over-large page.
    async fn search_directory(
        &self,
        user_id: &str,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError>;

    /// Reads the department ids one member was listed under, in document order.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if the account has no such member.
    async fn directory_departments(
        &self,
        user_id: &str,
        uin: u32,
    ) -> Result<Vec<String>, StoreError>;
}
