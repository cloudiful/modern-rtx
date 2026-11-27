//! Durable persistence seam.
//!
//! Every piece of server state that must survive a restart — accounts, sessions,
//! messages, contacts and the per-account legacy RTX binding — is reached through
//! the [`Store`] trait. [`MemoryStore`] is the volatile local backend; [`SqliteStore`]
//! (in `src/store/sqlite.rs`, SQL in
//! `migrations/`) is the durable one. See `doc/persistence.md`.
//!
//! # Why the trait is asynchronous
//!
//! [`crate::state::AppState`] holds an `Arc<dyn Store>`, and a native
//! `async fn` in a trait is not dyn-compatible, so the trait is written with
//! [`async_trait`](macro@async_trait) and every backend method returns a boxed
//! future. The SQLite backend genuinely needs it: `sqlx` is async and its pool
//! must be awaited, never blocked on a tokio worker thread. The whole API layer
//! (`routes.rs`, `ws.rs`, `auth.rs`) is therefore `async` down to `AppState`.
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
mod digest;
mod memory;
pub mod schema;
pub mod sqlite;

pub use digest::TokenDigest;
pub use memory::MemoryStore;
#[cfg(test)]
pub(crate) use memory::{CommitGate, CommitMethod};
pub use sqlite::SqliteStore;

use core::fmt;

use modern_rtx_protocol::{
    CONVERSATION_NAMESPACE, GatewayOutcome, Message, MessageFileInfo, MessageImageInfo, Realm,
    Route,
};
use time::OffsetDateTime;

/// Length in bytes of one legacy credential digest.
pub const CREDENTIAL_BYTES: usize = 16;

/// Largest image the store accepts.
///
/// This mirrors the gateway's inbound inline bound, so a caller that already
/// validated a transfer cannot be rejected here, while a direct store caller
/// still cannot write an unbounded blob or file.
pub const MAX_STORED_IMAGE_BYTES: usize = crate::gateway::MAX_INLINE_IMAGE_BYTES;

/// Validates a media type before it is persisted and later emitted as a header.
///
/// Only a short printable ASCII token is accepted; anything containing a
/// control character or a line break could split a response header.
pub(crate) fn validate_image_content_type(content_type: &str) -> Result<(), StoreError> {
    if content_type.is_empty()
        || content_type.len() > 255
        || !content_type.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(StoreError::InvalidImageContentType);
    }
    Ok(())
}

/// Validates the size bound shared by every backend.
pub(crate) fn validate_image_size(len: usize) -> Result<(), StoreError> {
    if len == 0 || len > MAX_STORED_IMAGE_BYTES {
        return Err(StoreError::ImageTooLarge {
            max: MAX_STORED_IMAGE_BYTES,
            actual: len,
        });
    }
    Ok(())
}

/// Largest ordinary file the store accepts.
///
/// Mirrors the shared attachment policy, so a caller that already validated a
/// transfer cannot be rejected here.
pub const MAX_STORED_FILE_BYTES: usize = modern_rtx_legacy_protocol::MAX_FILE_BYTES;

/// Validates an ordinary-file display name before it is persisted.
///
/// A stored name is later echoed in JSON and in a `Content-Disposition` header,
/// so the shared basename rules (no NUL, control unit or path separator, bounded
/// UTF-16 length) are enforced here as the last line of defence, not only at the
/// HTTP edge.
pub(crate) fn validate_stored_file_name(file_name: &str) -> Result<(), StoreError> {
    let units: Vec<u16> = file_name.encode_utf16().collect();
    modern_rtx_legacy_protocol::validate_file_name(&units).map_err(|_| StoreError::InvalidFileName)
}

/// Validates the ordinary-file size bound shared by every backend.
pub(crate) fn validate_file_size(len: usize) -> Result<(), StoreError> {
    if len == 0 || len > MAX_STORED_FILE_BYTES {
        return Err(StoreError::FileTooLarge {
            max: MAX_STORED_FILE_BYTES,
            actual: len,
        });
    }
    Ok(())
}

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
    /// A foreign key constraint was violated: the write referenced a row that
    /// does not exist.
    ///
    /// This is a programming error — the caller wrote a row referencing an
    /// account the store does not know — not a client mistake, so it must
    /// never become a client-facing 4xx. It is a distinct variant so the
    /// failure is identifiable in the logs instead of collapsing into an
    /// opaque backend string.
    #[error("foreign key constraint violated: {0}")]
    ForeignKeyViolation(String),
    /// The backend itself failed (I/O, lock poisoning, SQLite error).
    #[error("store backend failure: {0}")]
    Backend(String),
    /// The `--database` file is not an empty file or a database this dev mock
    /// owns; it is left untouched instead of being treated as synthetic state.
    #[cfg(feature = "dev-mock")]
    #[error("refusing non-dev-mock database: {0}")]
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

/// A stored account, as the store needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRecord {
    /// Stable identity; the `accounts.id` column.
    pub user_id: String,
    /// Human-facing name; display names are never keys.
    pub display_name: String,
    /// Which realm the account belongs to.
    pub realm: Realm,
    /// Whether the account is activated in the native system.
    pub native_enrolled: bool,
}

/// A live session resolved from a token digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// Account the session belongs to.
    pub user_id: String,
    /// When the session was issued.
    ///
    /// An account-wide logout only revokes sessions that existed when the
    /// request arrived, so a sign-in that completed after it survives.
    pub created_at: OffsetDateTime,
    /// Absolute expiry.
    pub expires_at: OffsetDateTime,
    /// Whether the session was issued but never used.
    ///
    /// A provisional session authenticates nothing: its first use activates it
    /// and durably lifts an account-wide logout in one transaction. That keeps
    /// an unconsumed sign-in token from keeping a signed-out account signed in.
    pub provisional: bool,
}

/// What an account-wide logout changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountLogout {
    /// Sessions revoked by this request, live or expired.
    pub revoked_sessions: usize,
    /// Whether the account is now suppressed.
    ///
    /// `false` means a newer live session survived the cutoff, so a sign-in
    /// that completed after the logout request was not defeated by it.
    pub suppressed: bool,
}

/// Where an address-book entry came from.
///
/// The two kinds have different rights: a `Rtx` peer is derived from real
/// traffic and is read-only here, while a `Manual` peer was added by the user
/// and supports a local remark and deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactSource {
    /// Written by traffic into (or out of) the legacy gateway.
    Rtx,
    /// Added explicitly by the user.
    Manual,
}

impl ContactSource {
    /// The value stored in `legacy_peers.source`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rtx => "rtx",
            Self::Manual => "manual",
        }
    }

    /// Decodes a stored value, rejecting anything this build did not write.
    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "rtx" => Ok(Self::Rtx),
            "manual" => Ok(Self::Manual),
            other => Err(StoreError::Backend(format!(
                "legacy_peers.source holds an unknown value: {other}"
            ))),
        }
    }
}

/// One explicit contact-list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactRecord {
    /// The contact's account id (the RTX account name).
    pub peer_id: String,
    /// Optional local alias written by traffic.
    pub alias: Option<String>,
    /// The user's local remark, only meaningful for a manual contact.
    pub remark: Option<String>,
    /// Whether traffic or the user wrote this entry.
    pub source: ContactSource,
    /// When the entry was last written.
    pub updated_at: OffsetDateTime,
}

/// One conversation as the sidebar needs it.
///
/// `peer_id` is the other participant, already resolved by the backend from the
/// row's direction against the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationSummaryRecord {
    /// The other participant.
    pub peer_id: String,
    /// Instant of the newest message.
    pub last_message_at: OffsetDateTime,
    /// Bounded preview of the newest body.
    pub last_body: String,
    /// Route stored with the newest message.
    pub last_route: Route,
    /// Whether the peer is an activated native account.
    pub native: bool,
}

/// Maximum number of conversations one request may return.
pub const MAX_RECENT_CONVERSATIONS: usize = 100;

/// Maximum preview length in characters of a conversation's newest body.
pub const CONVERSATION_PREVIEW_CHARS: usize = 80;

/// Bounds a message body to a short, single-line preview.
pub(crate) fn preview_body(body: &str) -> String {
    body.chars().take(CONVERSATION_PREVIEW_CHARS).collect()
}

/// Per-account legacy RTX binding: two compatibility digests and the opaque
/// dword echoed in legacy response frames.
///
/// The primary digest is required; the secondary one and the dword are nullable
/// because a binding can be created from a partial enrollment. There is no
/// `Debug` implementation that prints the digests: [`fmt::Debug`] reports their
/// presence and the dword only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LegacyBinding {
    primary: [u8; CREDENTIAL_BYTES],
    secondary: Option<[u8; CREDENTIAL_BYTES]>,
    opaque_dword: Option<u32>,
}

impl LegacyBinding {
    /// Builds a binding from already-validated parts.
    pub fn new(
        primary: [u8; CREDENTIAL_BYTES],
        secondary: Option<[u8; CREDENTIAL_BYTES]>,
        opaque_dword: Option<u32>,
    ) -> Self {
        Self {
            primary,
            secondary,
            opaque_dword,
        }
    }

    /// Decodes a binding from raw column values.
    ///
    /// This is the only path a malformed blob can arrive by, so it is where the
    /// fixed 16-byte rule is enforced. The SQLite backend reads
    /// `credential_primary` and `credential_secondary` through this function
    /// instead of trusting the file.
    ///
    /// # Errors
    ///
    /// A digest that is not exactly [`CREDENTIAL_BYTES`] long is
    /// [`StoreError::CredentialLength`]; an opaque dword outside `0..=u32::MAX`
    /// is [`StoreError::OpaqueDwordRange`].
    pub fn from_blobs(
        primary: &[u8],
        secondary: Option<&[u8]>,
        opaque_dword: Option<i64>,
    ) -> Result<Self, StoreError> {
        let primary = digest_blob("credential_primary", primary)?;
        let secondary = match secondary {
            Some(blob) => Some(digest_blob("credential_secondary", blob)?),
            None => None,
        };
        let opaque_dword = match opaque_dword {
            Some(value) => {
                Some(u32::try_from(value).map_err(|_| StoreError::OpaqueDwordRange { value })?)
            }
            None => None,
        };
        Ok(Self {
            primary,
            secondary,
            opaque_dword,
        })
    }

    /// Borrows the primary (`A+0x24`) digest.
    pub fn primary(&self) -> &[u8; CREDENTIAL_BYTES] {
        &self.primary
    }

    /// Borrows the secondary (`A+0xee`) digest, when one was stored.
    pub fn secondary(&self) -> Option<&[u8; CREDENTIAL_BYTES]> {
        self.secondary.as_ref()
    }

    /// Returns the opaque dword, when one was stored.
    pub fn opaque_dword(&self) -> Option<u32> {
        self.opaque_dword
    }
}

impl fmt::Debug for LegacyBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LegacyBinding")
            .field("primary", &"<redacted>")
            .field(
                "secondary",
                &if self.secondary.is_some() {
                    "Some(<redacted>)"
                } else {
                    "None"
                },
            )
            .field("opaque_dword", &self.opaque_dword)
            .finish()
    }
}

/// Per-account legacy RTX configuration: which server to reach and which RTX
/// identity to drive there.
///
/// This is connection configuration, not credential material: it holds no
/// password and no digest. [`Store::set_legacy_config`] and
/// [`Store::bind_legacy`] validate the values instead of trusting the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyConfig {
    /// RTX server host: a bare hostname or IP literal.
    pub rtx_host: String,
    /// RTX server TCP port, 1..=65535.
    pub rtx_port: u16,
    /// The account's RTX (legacy) account name.
    pub rtx_account: String,
}

impl LegacyConfig {
    /// Validates one legacy configuration.
    ///
    /// The host must be non-empty and must not be a URL: a scheme separator,
    /// a path or query separator means the caller pasted an address the legacy
    /// client would never have accepted, so it is rejected rather than silently
    /// trimmed. The port must be inside 1..=65535 (a `u16` of 0 is a real
    /// possibility and is rejected). The RTX account must fit the prelogin
    /// wide-field limit the handshake enforces anyway.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidLegacyConfig`] for every rejected shape.
    pub fn validate(rtx_host: &str, rtx_port: u16, rtx_account: &str) -> Result<(), StoreError> {
        let host = rtx_host.trim();
        if host.is_empty() {
            return Err(StoreError::InvalidLegacyConfig(
                "server host must not be empty".to_string(),
            ));
        }
        if host != rtx_host {
            return Err(StoreError::InvalidLegacyConfig(
                "server host must not have leading or trailing whitespace".to_string(),
            ));
        }
        if rtx_host.contains("://")
            || rtx_host.contains('/')
            || rtx_host.contains('?')
            || rtx_host.contains('#')
            || rtx_host.contains('@')
            || rtx_host.contains('\\')
        {
            return Err(StoreError::InvalidLegacyConfig(
                "server host must be a bare hostname or IP literal, not a URL".to_string(),
            ));
        }
        if rtx_port == 0 {
            return Err(StoreError::InvalidLegacyConfig(
                "server port must be 1..=65535".to_string(),
            ));
        }
        if rtx_account.is_empty() {
            return Err(StoreError::InvalidLegacyConfig(
                "RTX account must not be empty".to_string(),
            ));
        }
        if rtx_account.len() > MAX_ACCOUNT_NAME_BYTES {
            return Err(StoreError::InvalidLegacyConfig(format!(
                "RTX account is {} bytes, maximum {MAX_ACCOUNT_NAME_BYTES}",
                rtx_account.len()
            )));
        }
        if rtx_account.encode_utf16().count() > MAX_ACCOUNT_UNITS {
            return Err(StoreError::InvalidLegacyConfig(format!(
                "RTX account is {} code units, maximum {MAX_ACCOUNT_UNITS}",
                rtx_account.encode_utf16().count()
            )));
        }
        Ok(())
    }
}

/// Maximum RTX account name length in UTF-8 bytes, mirroring the legacy
/// server's own enrollment limit.
pub(crate) const MAX_ACCOUNT_NAME_BYTES: usize = 147;

/// Maximum RTX account name length in UTF-16 code units, mirroring the legacy
/// prelogin wide-field limit.
pub(crate) const MAX_ACCOUNT_UNITS: usize = 49;

fn digest_blob(field: &'static str, blob: &[u8]) -> Result<[u8; CREDENTIAL_BYTES], StoreError> {
    let bytes: [u8; CREDENTIAL_BYTES] =
        blob.try_into().map_err(|_| StoreError::CredentialLength {
            field,
            expected: CREDENTIAL_BYTES,
            actual: blob.len(),
        })?;
    Ok(bytes)
}

/// Largest page a directory read may return.
///
/// The directory is a whole-address-book snapshot, so every read is paged and
/// bounded: a caller can never pull the entire member list into one response.
pub const MAX_DIRECTORY_ENTRY_PAGE: usize = 100;

/// Largest accepted directory search query in characters.
pub const MAX_DIRECTORY_SEARCH_CHARS: usize = 64;

/// How the last directory synchronisation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectorySyncState {
    /// No attempt has been recorded yet.
    Never,
    /// The stored snapshot came from a completed sync.
    Synced,
    /// The last attempt failed; any earlier snapshot is still readable.
    Failed,
}

impl DirectorySyncState {
    /// The value stored in `directory_sync_state.state`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Synced => "synced",
            Self::Failed => "failed",
        }
    }

    /// Decodes a stored value, rejecting anything this build did not write.
    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "never" => Ok(Self::Never),
            "synced" => Ok(Self::Synced),
            "failed" => Ok(Self::Failed),
            other => Err(StoreError::Backend(format!(
                "directory_sync_state.state holds an unknown value: {other}"
            ))),
        }
    }
}

/// Why a directory sync failed, as a bounded code.
///
/// A raw server or transport message never reaches the database: only one of
/// these fixed codes is stored, so a failure row can be shown without leaking
/// host names, paths or payload text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryFailureCode {
    /// The info-server connection could not be opened or dropped.
    Transport,
    /// The download did not finish inside its deadline.
    Timeout,
    /// The envelope or command framing did not match the evidence.
    Protocol,
    /// The downloaded container failed BQQZIP validation.
    Container,
    /// The decoded XML document failed address-book parsing.
    Document,
    /// The snapshot could not be persisted.
    Storage,
}

impl DirectoryFailureCode {
    /// The value stored in `directory_sync_state.failure_code`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Transport => "transport",
            Self::Timeout => "timeout",
            Self::Protocol => "protocol",
            Self::Container => "container",
            Self::Document => "document",
            Self::Storage => "storage",
        }
    }

    /// Decodes a stored value, rejecting anything this build did not write.
    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "transport" => Ok(Self::Transport),
            "timeout" => Ok(Self::Timeout),
            "protocol" => Ok(Self::Protocol),
            "container" => Ok(Self::Container),
            "document" => Ok(Self::Document),
            "storage" => Ok(Self::Storage),
            other => Err(StoreError::Backend(format!(
                "directory_sync_state.failure_code holds an unknown value: {other}"
            ))),
        }
    }
}

/// One account's directory sync status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryStatusRecord {
    /// Outcome of the last attempt.
    pub state: DirectorySyncState,
    /// Bounded failure code of the last attempt, set only when it failed.
    pub failure: Option<DirectoryFailureCode>,
    /// Root `ProVer` of the stored snapshot, if one exists.
    pub pro_version: Option<String>,
    /// Root `DeptVer` of the stored snapshot, if one exists.
    pub dept_version: Option<String>,
    /// Stored member count, `0` without a snapshot.
    pub member_count: usize,
    /// Stored department count, `0` without a snapshot.
    pub department_count: usize,
    /// When the stored snapshot was written, if one exists.
    pub synced_at: Option<OffsetDateTime>,
    /// When the last attempt ended, successfully or not.
    pub last_attempt_at: OffsetDateTime,
}

/// One flat directory entry: the addressable account and its display name.
///
/// Department membership is stored but deliberately not part of this record:
/// the source document carries no department name or parent, so a flat list is
/// the only shape that can be shown without inventing a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntryRecord {
    /// Stable account number from the document.
    pub uin: u32,
    /// The addressable account (`NICK`), original casing preserved.
    pub account: String,
    /// The display name (`NAME`), original casing preserved.
    pub display_name: String,
}

/// Validates a parsed snapshot before it is written.
///
/// The protocol parser already enforces these bounds; this is the store's own
/// last line of defence, because a caller can hand any [`DirectorySnapshot`]
/// straight to [`Store::replace_directory`]. A rejected snapshot writes nothing.
pub(crate) fn validate_directory_snapshot(
    snapshot: &modern_rtx_legacy_protocol::DirectorySnapshot,
) -> Result<(), StoreError> {
    use modern_rtx_legacy_protocol::{
        MAX_DIRECTORY_ACCOUNT_UNITS, MAX_DIRECTORY_DEPARTMENTS, MAX_DIRECTORY_MEMBERS,
        MAX_DIRECTORY_TEXT_UNITS, MAX_DIRECTORY_VERSION_UNITS,
    };

    if snapshot.departments.len() > MAX_DIRECTORY_DEPARTMENTS {
        return Err(StoreError::InvalidDirectorySnapshot("too many departments"));
    }
    if snapshot.members.len() > MAX_DIRECTORY_MEMBERS {
        return Err(StoreError::InvalidDirectorySnapshot("too many members"));
    }
    for (field, value, max, allow_empty) in [
        (
            "ProVer",
            snapshot.pro_version.as_str(),
            MAX_DIRECTORY_VERSION_UNITS,
            false,
        ),
        (
            "DeptVer",
            snapshot.dept_version.as_str(),
            MAX_DIRECTORY_VERSION_UNITS,
            false,
        ),
    ] {
        validate_directory_text(field, value, max, allow_empty)?;
    }

    let mut department_ids: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for department in &snapshot.departments {
        validate_directory_text(
            "department id",
            &department.id,
            MAX_DIRECTORY_TEXT_UNITS,
            false,
        )?;
        validate_directory_text(
            "department version",
            &department.version,
            MAX_DIRECTORY_VERSION_UNITS,
            false,
        )?;
        if !department_ids.insert(department.id.as_str()) {
            return Err(StoreError::InvalidDirectorySnapshot(
                "duplicate department id",
            ));
        }
    }

    let mut uins: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for member in &snapshot.members {
        if member.uin == 0 {
            return Err(StoreError::InvalidDirectorySnapshot("zero UIN"));
        }
        validate_directory_text(
            "account name",
            &member.nick,
            MAX_DIRECTORY_ACCOUNT_UNITS,
            false,
        )?;
        validate_directory_text("display name", &member.name, MAX_DIRECTORY_TEXT_UNITS, true)?;
        validate_directory_text("gender", &member.gender, MAX_DIRECTORY_TEXT_UNITS, true)?;
        if !uins.insert(member.uin) {
            return Err(StoreError::InvalidDirectorySnapshot("duplicate UIN"));
        }
        if member.departments.is_empty() {
            return Err(StoreError::InvalidDirectorySnapshot(
                "member without a department",
            ));
        }
        for department_id in &member.departments {
            if !department_ids.contains(department_id.as_str()) {
                return Err(StoreError::InvalidDirectorySnapshot(
                    "membership of an unknown department",
                ));
            }
        }
    }
    Ok(())
}

fn validate_directory_text(
    field: &'static str,
    value: &str,
    max_units: usize,
    allow_empty: bool,
) -> Result<(), StoreError> {
    let units = value.encode_utf16().count();
    if (!allow_empty && units == 0) || units > max_units || value.chars().any(char::is_control) {
        return Err(StoreError::InvalidDirectorySnapshot(field));
    }
    Ok(())
}

/// Escapes a user query for a `LIKE ... ESCAPE '\'` match.
pub(crate) fn escape_like(query: &str) -> String {
    let mut escaped = String::with_capacity(query.len());
    for character in query.chars() {
        if matches!(character, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// Validates a directory search query before it reaches a backend.
pub(crate) fn validate_directory_query(query: &str) -> Result<(), StoreError> {
    if query.chars().count() > MAX_DIRECTORY_SEARCH_CHARS || query.chars().any(char::is_control) {
        return Err(StoreError::InvalidDirectoryQuery);
    }
    Ok(())
}

/// Validates a page bound before it reaches a backend.
pub(crate) fn validate_directory_page(limit: usize) -> Result<(), StoreError> {
    if limit > MAX_DIRECTORY_ENTRY_PAGE {
        return Err(StoreError::DirectoryPageTooLarge {
            max: MAX_DIRECTORY_ENTRY_PAGE,
        });
    }
    Ok(())
}

/// A canonical message that already passed validation and route selection.
///
/// The store owns the storage-side fields: the wire `conversation` stays
/// [`CONVERSATION_NAMESPACE`] for every message, while the table's
/// `conversation_key` is the pairwise key built by [`conversation_key`].
#[derive(Debug, Clone)]
pub struct NewMessage<'a> {
    /// Wire message id (a UUID string), used as the row id.
    pub message_id: &'a str,
    /// Sender account id, always derived from the session.
    pub sender_id: &'a str,
    /// Recipient account id.
    pub recipient_id: &'a str,
    /// Sender-generated idempotency key.
    pub client_message_id: &'a str,
    /// Message body, already bounded by the caller.
    pub body: &'a str,
    /// Route chosen once, before the row existed.
    pub route: Route,
    /// Gateway outcome recorded with the chosen route.
    pub gateway_outcome: GatewayOutcome,
    /// Creation instant.
    pub created_at: OffsetDateTime,
}

/// Image bytes written together with a new message row.
///
/// Deliberately has no `Debug`: image bytes must not reach a log through a
/// debug print of the caller's request.
pub struct NewMessageImage<'a> {
    /// Media type derived from the bytes by the caller.
    pub content_type: &'a str,
    /// Bounded image bytes.
    pub bytes: &'a [u8],
}

/// Ordinary-file bytes written together with a new message row.
///
/// Deliberately has no `Debug`: file bytes must not reach a log through a debug
/// print of the caller's request.
pub struct NewMessageFile<'a> {
    /// Validated display name (a basename, never a path).
    pub file_name: &'a str,
    /// Bounded file bytes.
    pub bytes: &'a [u8],
}

/// The one inline object a message row can own.
///
/// A message carries at most one object, so the backends store either an image
/// or a file, never both.
pub enum NewMessageAttachment<'a> {
    /// Inline image bytes.
    Image(NewMessageImage<'a>),
    /// Inline ordinary-file bytes.
    File(NewMessageFile<'a>),
}

/// Storage-side key of a one-to-one conversation.
///
/// Order-independent, so both participants read the same rows without an `OR`
/// over `(sender_id, recipient_id)`. It is a storage key only: the wire
/// `conversation` field stays the protocol namespace.
pub fn conversation_key(user_id: &str, peer_id: &str) -> String {
    let (first, second) = if user_id <= peer_id {
        (user_id, peer_id)
    } else {
        (peer_id, user_id)
    };
    format!("{first}\u{1f}{second}")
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

    /// Every stored account, ordered by id.
    async fn list_accounts(&self) -> Result<Vec<AccountRecord>, StoreError>;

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

    /// Writes the legacy RTX binding of an existing account.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if the account was never upserted, because the
    /// binding is a foreign-key-owned row, not an account of its own.
    async fn set_legacy_binding(
        &self,
        user_id: &str,
        binding: LegacyBinding,
    ) -> Result<(), StoreError>;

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

    /// Deletes the legacy RTX configuration row of an account; returns whether
    /// a row existed.
    async fn delete_legacy_config(&self, user_id: &str) -> Result<bool, StoreError>;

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

/// Builds the protocol message a backend returns for a stored row.
///
/// Shared by the backends so the wire shape of a stored message cannot drift
/// between the in-memory log and the SQLite table.
pub(crate) fn stored_message(message: &NewMessage<'_>) -> Message {
    Message {
        message_id: message.message_id.to_string(),
        client_message_id: message.client_message_id.to_string(),
        sender_id: message.sender_id.to_string(),
        recipient_id: message.recipient_id.to_string(),
        conversation: CONVERSATION_NAMESPACE.to_string(),
        body: message.body.to_string(),
        created_at: crate::state::format_time(message.created_at),
        route: message.route,
        gateway_outcome: message.gateway_outcome,
        image: None,
        file: None,
    }
}

/// One stored inline image; the bytes are never formatted.
///
/// No `Debug`/`Display`: image bytes and their transfer key must not reach a
/// log through a store error or a debug print.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredMessageImage {
    /// Media type recorded with the bytes.
    pub content_type: String,
    /// The image bytes.
    pub bytes: Vec<u8>,
}

impl StoredMessageImage {
    /// The bounded metadata carried by a message row.
    pub fn info(&self) -> MessageImageInfo {
        MessageImageInfo {
            content_type: self.content_type.clone(),
            byte_len: u32::try_from(self.bytes.len()).unwrap_or(u32::MAX),
        }
    }
}

/// One stored inline ordinary file; the bytes are never formatted.
///
/// No `Debug`/`Display`: file bytes and their transfer key must not reach a log
/// through a store error or a debug print.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredMessageFile {
    /// Validated display name recorded with the bytes.
    pub file_name: String,
    /// The file bytes.
    pub bytes: Vec<u8>,
}

impl StoredMessageFile {
    /// The bounded metadata carried by a message row.
    pub fn info(&self) -> MessageFileInfo {
        MessageFileInfo {
            file_name: self.file_name.clone(),
            byte_len: u32::try_from(self.bytes.len()).unwrap_or(u32::MAX),
        }
    }
}
