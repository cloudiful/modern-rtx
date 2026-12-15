use time::OffsetDateTime;

#[cfg(doc)]
use super::Store;
use super::StoreError;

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
