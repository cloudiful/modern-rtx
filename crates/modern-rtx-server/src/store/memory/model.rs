use std::collections::BTreeMap;

use modern_rtx_protocol::{Message, Realm};
use time::OffsetDateTime;

use super::{
    AccountRecord, ContactSource, DirectoryFailureCode, DirectorySyncState, LegacyBinding,
    LegacyConfig, SessionRecord, StoredMessageFile, StoredMessageImage, TokenDigest,
};

#[derive(Default)]
pub(super) struct Inner {
    pub(super) accounts: BTreeMap<String, AccountRow>,
    pub(super) sessions: BTreeMap<TokenDigest, SessionRecord>,
    pub(super) contacts: BTreeMap<(String, String), ContactRow>,
    pub(super) legacy_peers: BTreeMap<(String, String), LegacyPeerRow>,
    pub(super) messages: Vec<StoredMessage>,
    pub(super) legacy_configs: BTreeMap<String, LegacyConfigRow>,
    pub(super) directory: BTreeMap<String, DirectoryRow>,
}

pub(super) struct AccountRow {
    pub(super) display_name: String,
    pub(super) realm: Realm,
    pub(super) native_enrolled: bool,
    /// Explicit account-wide logout; only a successful credential sign-in
    /// clears it.
    pub(super) session_suppressed: bool,
    pub(super) updated_at: OffsetDateTime,
    pub(super) binding: Option<LegacyBinding>,
}

pub(super) struct LegacyConfigRow {
    pub(super) config: LegacyConfig,
    pub(super) updated_at: OffsetDateTime,
}

pub(super) struct ContactRow {
    pub(super) alias: Option<String>,
    pub(super) updated_at: OffsetDateTime,
}

/// One address-book entry written by traffic or by the user.
pub(super) struct LegacyPeerRow {
    pub(super) alias: Option<String>,
    pub(super) remark: Option<String>,
    pub(super) source: ContactSource,
    pub(super) updated_at: OffsetDateTime,
}

pub(super) struct StoredMessage {
    pub(super) message: Message,
    pub(super) created_at: OffsetDateTime,
    pub(super) image: Option<StoredMessageImage>,
    pub(super) file: Option<StoredMessageFile>,
}

/// One account's directory: an optional snapshot plus the last attempt.
pub(super) struct DirectoryRow {
    pub(super) snapshot: Option<DirectorySnapshotRow>,
    pub(super) state: DirectorySyncState,
    pub(super) failure: Option<DirectoryFailureCode>,
    pub(super) last_attempt_at: OffsetDateTime,
}

impl DirectoryRow {
    pub(super) fn empty(now: OffsetDateTime) -> Self {
        Self {
            snapshot: None,
            state: DirectorySyncState::Never,
            failure: None,
            last_attempt_at: now,
        }
    }
}

/// The stored form of a snapshot, ordered so reads stay deterministic.
pub(super) struct DirectorySnapshotRow {
    pub(super) pro_version: String,
    pub(super) dept_version: String,
    pub(super) synced_at: OffsetDateTime,
    pub(super) departments: BTreeMap<String, String>,
    pub(super) members: BTreeMap<u32, DirectoryMemberRow>,
}

pub(super) struct DirectoryMemberRow {
    pub(super) account: String,
    pub(super) display_name: String,
    pub(super) departments: Vec<String>,
}

impl StoredMessage {
    pub(super) fn public(&self) -> Message {
        let mut message = self.message.clone();
        message.image = self.image.as_ref().map(StoredMessageImage::info);
        message.file = self.file.as_ref().map(StoredMessageFile::info);
        message
    }
}

impl Inner {
    pub(super) fn account_record(user_id: &str, row: &AccountRow) -> AccountRecord {
        AccountRecord {
            user_id: user_id.to_string(),
            display_name: row.display_name.clone(),
            realm: row.realm,
            native_enrolled: row.native_enrolled,
        }
    }

    /// Messages ordered by creation instant, then by id, so the order is total
    /// and matches what the SQLite backend's `ORDER BY created_at, id` yields.
    pub(super) fn ordered_messages(&self) -> Vec<Message> {
        let mut ordered: Vec<&StoredMessage> = self.messages.iter().collect();
        ordered.sort_by(|left, right| {
            (left.created_at, &left.message.message_id)
                .cmp(&(right.created_at, &right.message.message_id))
        });
        ordered.into_iter().map(StoredMessage::public).collect()
    }
}
