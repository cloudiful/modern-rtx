//! In-memory [`Store`] backend.
//!
//! This is the behaviour the server shipped with, moved behind the seam: one
//! mutex-guarded block per write, idempotency before capacity, rejection instead
//! of eviction, and expiry compared against a caller-supplied instant. Nothing
//! here is durable; it is a test-only backend, never selected by configuration.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use modern_rtx_protocol::{GatewayOutcome, Message, Realm};
use time::OffsetDateTime;

use super::{
    AccountLogout, AccountRecord, ContactRecord, ContactSource, ConversationSummaryRecord,
    DirectoryEntryRecord, DirectoryFailureCode, DirectoryStatusRecord, DirectorySyncState,
    LegacyBinding, LegacyConfig, MAX_RECENT_CONVERSATIONS, NewMessage, NewMessageAttachment,
    SessionRecord, Store, StoreError, StoredMessageFile, StoredMessageImage, TokenDigest,
    preview_body, stored_message, validate_directory_page, validate_directory_query,
    validate_directory_snapshot,
};

/// Bounded, process-local [`Store`] implementation.
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
    /// Test-only seam that pauses a binding write after it commits but before
    /// it returns.
    #[cfg(test)]
    commit_gate: Mutex<Option<std::sync::Arc<CommitGate>>>,
    /// Test-only count of upcoming `legacy_binding_and_config` failures.
    #[cfg(test)]
    read_failures: std::sync::atomic::AtomicU32,
    /// Test-only count of upcoming binding-write failures.
    #[cfg(test)]
    write_failures: std::sync::atomic::AtomicU32,
    /// Test-only count of upcoming gateway-outcome write failures.
    #[cfg(test)]
    outcome_failures: std::sync::atomic::AtomicU32,
    /// Test-only count of upcoming session-delete failures.
    #[cfg(test)]
    session_delete_failures: std::sync::atomic::AtomicU32,
    /// Test-only count of upcoming provisional-consumption failures.
    #[cfg(test)]
    session_consume_failures: std::sync::atomic::AtomicU32,
}

/// Which binding write a [`CommitGate`] should pause.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitMethod {
    Bind,
    Unbind,
    SetConfig,
    ClearBinding,
    CreateSession,
    SetEnrolled,
}

/// Test-only seam that commits a binding write, signals the test, and waits
/// before returning, so a test can cancel the caller in that window.
#[cfg(test)]
pub(crate) struct CommitGate {
    method: CommitMethod,
    /// `true` pauses before the write commits; `false` after it committed.
    before: bool,
    reached: tokio::sync::watch::Sender<bool>,
    release: tokio::sync::watch::Receiver<bool>,
}

#[cfg(test)]
impl CommitGate {
    pub(crate) fn new(
        method: CommitMethod,
        before: bool,
    ) -> (
        std::sync::Arc<Self>,
        tokio::sync::watch::Receiver<bool>,
        tokio::sync::watch::Sender<bool>,
    ) {
        let (reached, reached_rx) = tokio::sync::watch::channel(false);
        let (release, release_rx) = tokio::sync::watch::channel(false);
        (
            std::sync::Arc::new(Self {
                method,
                before,
                reached,
                release: release_rx,
            }),
            reached_rx,
            release,
        )
    }

    async fn wait(&self) {
        self.reached.send_replace(true);
        let mut release = self.release.clone();
        while !*release.borrow() {
            if release.changed().await.is_err() {
                break;
            }
        }
    }
}

#[derive(Default)]
struct Inner {
    accounts: BTreeMap<String, AccountRow>,
    sessions: BTreeMap<TokenDigest, SessionRecord>,
    contacts: BTreeMap<(String, String), ContactRow>,
    legacy_peers: BTreeMap<(String, String), LegacyPeerRow>,
    messages: Vec<StoredMessage>,
    legacy_configs: BTreeMap<String, LegacyConfigRow>,
    directory: BTreeMap<String, DirectoryRow>,
}

struct AccountRow {
    display_name: String,
    realm: Realm,
    native_enrolled: bool,
    /// Explicit account-wide logout; only a successful credential sign-in
    /// clears it.
    session_suppressed: bool,
    updated_at: OffsetDateTime,
    binding: Option<LegacyBinding>,
}

struct LegacyConfigRow {
    config: LegacyConfig,
    updated_at: OffsetDateTime,
}

struct ContactRow {
    alias: Option<String>,
    updated_at: OffsetDateTime,
}

/// One address-book entry written by traffic or by the user.
struct LegacyPeerRow {
    alias: Option<String>,
    remark: Option<String>,
    source: ContactSource,
    updated_at: OffsetDateTime,
}

struct StoredMessage {
    message: Message,
    created_at: OffsetDateTime,
    image: Option<StoredMessageImage>,
    file: Option<StoredMessageFile>,
}

/// One account's directory: an optional snapshot plus the last attempt.
struct DirectoryRow {
    snapshot: Option<DirectorySnapshotRow>,
    state: DirectorySyncState,
    failure: Option<DirectoryFailureCode>,
    last_attempt_at: OffsetDateTime,
}

impl DirectoryRow {
    fn empty(now: OffsetDateTime) -> Self {
        Self {
            snapshot: None,
            state: DirectorySyncState::Never,
            failure: None,
            last_attempt_at: now,
        }
    }
}

/// The stored form of a snapshot, ordered so reads stay deterministic.
struct DirectorySnapshotRow {
    pro_version: String,
    dept_version: String,
    synced_at: OffsetDateTime,
    departments: BTreeMap<String, String>,
    members: BTreeMap<u32, DirectoryMemberRow>,
}

struct DirectoryMemberRow {
    account: String,
    display_name: String,
    departments: Vec<String>,
}

impl StoredMessage {
    fn public(&self) -> Message {
        let mut message = self.message.clone();
        message.image = self.image.as_ref().map(StoredMessageImage::info);
        message.file = self.file.as_ref().map(StoredMessageFile::info);
        message
    }
}

impl MemoryStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>, StoreError> {
        self.inner.lock().map_err(|_| {
            StoreError::Backend("memory store lock poisoned by a panicking writer".to_string())
        })
    }

    /// Makes the next `count` binding-snapshot reads fail.
    #[cfg(test)]
    pub(crate) fn fail_next_reads(&self, count: u32) {
        self.read_failures
            .store(count, std::sync::atomic::Ordering::Relaxed);
    }

    /// Makes the next `count` binding writes fail before committing.
    #[cfg(test)]
    pub(crate) fn fail_next_writes(&self, count: u32) {
        self.write_failures
            .store(count, std::sync::atomic::Ordering::Relaxed);
    }

    /// Makes the next `count` gateway-outcome writes fail.
    #[cfg(test)]
    pub(crate) fn fail_next_outcome_writes(&self, count: u32) {
        self.outcome_failures
            .store(count, std::sync::atomic::Ordering::Relaxed);
    }

    /// Makes the next `count` session deletes fail.
    #[cfg(test)]
    pub(crate) fn fail_next_session_deletes(&self, count: u32) {
        self.session_delete_failures
            .store(count, std::sync::atomic::Ordering::Relaxed);
    }

    /// Makes the next `count` provisional-session activations fail.
    #[cfg(test)]
    pub(crate) fn fail_next_session_consumes(&self, count: u32) {
        self.session_consume_failures
            .store(count, std::sync::atomic::Ordering::Relaxed);
    }

    /// Consumes one armed write failure, if any.
    #[cfg(test)]
    fn fail_write_if_armed(&self) -> Result<(), StoreError> {
        if self
            .write_failures
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Relaxed,
                |remaining| remaining.checked_sub(1),
            )
            .is_ok()
        {
            return Err(StoreError::Backend(
                "injected binding write failure".to_string(),
            ));
        }
        Ok(())
    }

    /// Installs (or clears) the test-only commit pause.
    #[cfg(test)]
    pub(crate) fn set_commit_gate(&self, gate: Option<std::sync::Arc<CommitGate>>) {
        *self
            .commit_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = gate;
    }

    /// Pauses after the inner write committed, if the gate targets `method`.
    ///
    /// The inner mutex is not held across this await, so the future stays
    /// `Send`; the row is already committed when the pause begins.
    #[cfg(test)]
    async fn pause_gate(&self, method: CommitMethod, before: bool) {
        let gate = {
            let guard = self
                .commit_gate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.clone()
        };
        if let Some(gate) = gate
            && gate.method == method
            && gate.before == before
        {
            gate.wait().await;
        }
    }
}

impl Inner {
    fn account_record(user_id: &str, row: &AccountRow) -> AccountRecord {
        AccountRecord {
            user_id: user_id.to_string(),
            display_name: row.display_name.clone(),
            realm: row.realm,
            native_enrolled: row.native_enrolled,
        }
    }

    /// Messages ordered by creation instant, then by id, so the order is total
    /// and matches what the SQLite backend's `ORDER BY created_at, id` yields.
    fn ordered_messages(&self) -> Vec<Message> {
        let mut ordered: Vec<&StoredMessage> = self.messages.iter().collect();
        ordered.sort_by(|left, right| {
            (left.created_at, &left.message.message_id)
                .cmp(&(right.created_at, &right.message.message_id))
        });
        ordered.into_iter().map(StoredMessage::public).collect()
    }
}

#[async_trait::async_trait]
impl Store for MemoryStore {
    async fn upsert_account(
        &self,
        user_id: &str,
        display_name: &str,
        realm: Realm,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut inner = self.lock()?;
        match inner.accounts.get_mut(user_id) {
            Some(row) => {
                row.display_name = display_name.to_string();
                row.realm = realm;
                row.updated_at = now;
            }
            None => {
                inner.accounts.insert(
                    user_id.to_string(),
                    AccountRow {
                        display_name: display_name.to_string(),
                        realm,
                        native_enrolled: false,
                        session_suppressed: false,
                        updated_at: now,
                        binding: None,
                    },
                );
            }
        }
        Ok(())
    }

    async fn account(&self, user_id: &str) -> Result<Option<AccountRecord>, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .accounts
            .get(user_id)
            .map(|row| Inner::account_record(user_id, row)))
    }

    async fn list_accounts(&self) -> Result<Vec<AccountRecord>, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .accounts
            .iter()
            .map(|(user_id, row)| Inner::account_record(user_id, row))
            .collect())
    }

    async fn set_enrolled(&self, user_id: &str, now: OffsetDateTime) -> Result<(), StoreError> {
        {
            let mut inner = self.lock()?;
            let row = inner
                .accounts
                .get_mut(user_id)
                .ok_or(StoreError::NotFound { entity: "account" })?;
            row.native_enrolled = true;
            row.updated_at = now;
        }
        #[cfg(test)]
        self.pause_gate(CommitMethod::SetEnrolled, false).await;
        Ok(())
    }

    async fn clear_enrolled(&self, user_id: &str, now: OffsetDateTime) -> Result<(), StoreError> {
        let mut inner = self.lock()?;
        let row = inner
            .accounts
            .get_mut(user_id)
            .ok_or(StoreError::NotFound { entity: "account" })?;
        row.native_enrolled = false;
        row.updated_at = now;
        Ok(())
    }

    async fn is_enrolled(&self, user_id: &str) -> Result<bool, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .accounts
            .get(user_id)
            .is_some_and(|row| row.native_enrolled))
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
        let session = SessionRecord {
            user_id: user_id.to_string(),
            created_at: now,
            expires_at,
            provisional,
        };
        {
            let mut inner = self.lock()?;
            inner.sessions.retain(|_, session| session.expires_at > now);
            if inner.sessions.len() >= max_sessions {
                return Err(StoreError::SessionCapacity { max: max_sessions });
            }
            inner.sessions.insert(token, session.clone());
        }
        #[cfg(test)]
        self.pause_gate(CommitMethod::CreateSession, false).await;
        Ok(session)
    }

    async fn session(&self, token: &TokenDigest) -> Result<Option<SessionRecord>, StoreError> {
        let inner = self.lock()?;
        Ok(inner.sessions.get(token).cloned())
    }

    async fn session_exists_for_user(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .sessions
            .values()
            .any(|session| session.user_id == user_id && session.expires_at > now))
    }

    async fn delete_session(&self, token: &TokenDigest) -> Result<bool, StoreError> {
        #[cfg(test)]
        if self
            .session_delete_failures
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Relaxed,
                |remaining| remaining.checked_sub(1),
            )
            .is_ok()
        {
            return Err(StoreError::Backend(
                "injected session delete failure".to_string(),
            ));
        }
        let mut inner = self.lock()?;
        Ok(inner.sessions.remove(token).is_some())
    }

    async fn logout_account(
        &self,
        user_id: &str,
        cutoff: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<AccountLogout, StoreError> {
        let mut inner = self.lock()?;
        let before = inner.sessions.len();
        inner
            .sessions
            .retain(|_, session| !(session.user_id == user_id && session.created_at <= cutoff));
        let revoked_sessions = before - inner.sessions.len();
        let live = inner.sessions.values().any(|session| {
            session.user_id == user_id && !session.provisional && session.expires_at > now
        });
        let suppressed = !live;
        if suppressed {
            let row = inner
                .accounts
                .get_mut(user_id)
                .ok_or(StoreError::NotFound { entity: "account" })?;
            row.session_suppressed = true;
            row.updated_at = now;
        }
        Ok(AccountLogout {
            revoked_sessions,
            suppressed,
        })
    }

    async fn is_session_suppressed(&self, user_id: &str) -> Result<bool, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .accounts
            .get(user_id)
            .is_some_and(|row| row.session_suppressed))
    }

    async fn clear_session_suppressed(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut inner = self.lock()?;
        if let Some(row) = inner.accounts.get_mut(user_id) {
            row.session_suppressed = false;
            row.updated_at = now;
        }
        Ok(())
    }

    async fn consume_provisional_session(
        &self,
        token: &TokenDigest,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        #[cfg(test)]
        if self
            .session_consume_failures
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Relaxed,
                |remaining| remaining.checked_sub(1),
            )
            .is_ok()
        {
            return Err(StoreError::Backend(
                "injected provisional-session activation failure".to_string(),
            ));
        }
        let mut inner = self.lock()?;
        let Some(session) = inner.sessions.get_mut(token) else {
            return Ok(false);
        };
        if session.expires_at <= now {
            return Ok(false);
        }
        // Activating an already active session is a success, not a failure: two
        // requests that carry the same fresh token can both be the first use,
        // and only one of them can win the provisional flag.
        session.provisional = false;
        let user_id = session.user_id.clone();
        if let Some(row) = inner.accounts.get_mut(&user_id) {
            row.session_suppressed = false;
            row.updated_at = now;
        }
        Ok(true)
    }

    async fn purge_expired(&self, now: OffsetDateTime) -> Result<usize, StoreError> {
        let mut inner = self.lock()?;
        let before = inner.sessions.len();
        inner.sessions.retain(|_, session| session.expires_at > now);
        Ok(before - inner.sessions.len())
    }

    async fn session_count(&self) -> Result<usize, StoreError> {
        let inner = self.lock()?;
        Ok(inner.sessions.len())
    }

    async fn upsert_contact(
        &self,
        user_id: &str,
        peer_id: &str,
        alias: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut inner = self.lock()?;
        if !inner.accounts.contains_key(user_id) {
            return Err(StoreError::NotFound { entity: "account" });
        }
        if !inner.accounts.contains_key(peer_id) {
            return Err(StoreError::NotFound {
                entity: "contact peer",
            });
        }
        inner.contacts.insert(
            (user_id.to_string(), peer_id.to_string()),
            ContactRow {
                alias: alias.map(str::to_string),
                updated_at: now,
            },
        );
        Ok(())
    }

    async fn contacts(&self, user_id: &str) -> Result<Vec<ContactRecord>, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .contacts
            .iter()
            .filter(|((owner, _), _)| owner == user_id)
            .map(|((_, peer_id), row)| ContactRecord {
                peer_id: peer_id.clone(),
                alias: row.alias.clone(),
                // The native contact list is written explicitly by the user, so
                // it is `manual` by construction; it has no remark column.
                remark: None,
                source: ContactSource::Manual,
                updated_at: row.updated_at,
            })
            .collect())
    }

    async fn upsert_legacy_peer(
        &self,
        account_id: &str,
        rtx_wire_id: &str,
        alias: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut inner = self.lock()?;
        if !inner.accounts.contains_key(account_id) {
            return Err(StoreError::NotFound { entity: "account" });
        }
        // Traffic records the peer as `rtx` and never downgrades an existing
        // manual entry: the user's own row keeps its source and remark.
        let entry = inner
            .legacy_peers
            .entry((account_id.to_string(), rtx_wire_id.to_string()))
            .or_insert_with(|| LegacyPeerRow {
                alias: None,
                remark: None,
                source: ContactSource::Rtx,
                updated_at: now,
            });
        if let Some(alias) = alias {
            entry.alias = Some(alias.to_string());
        }
        entry.updated_at = now;
        Ok(())
    }

    async fn legacy_peers(&self, account_id: &str) -> Result<Vec<ContactRecord>, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .legacy_peers
            .iter()
            .filter(|((owner, _), _)| owner == account_id)
            .map(|((_, peer_id), row)| ContactRecord {
                peer_id: peer_id.clone(),
                alias: row.alias.clone(),
                remark: row.remark.clone(),
                source: row.source,
                updated_at: row.updated_at,
            })
            .collect())
    }

    async fn add_manual_contact(
        &self,
        account_id: &str,
        peer_id: &str,
        remark: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<ContactRecord, StoreError> {
        let mut inner = self.lock()?;
        if !inner.accounts.contains_key(account_id) {
            return Err(StoreError::NotFound { entity: "account" });
        }
        let entry = inner
            .legacy_peers
            .entry((account_id.to_string(), peer_id.to_string()))
            .or_insert_with(|| LegacyPeerRow {
                alias: None,
                remark: None,
                source: ContactSource::Manual,
                updated_at: now,
            });
        // Only a manual row is refreshed; an existing `rtx` row is returned
        // unchanged so traffic-owned data cannot be overwritten from here.
        if entry.source == ContactSource::Manual {
            entry.remark = remark.map(str::to_string);
            entry.updated_at = now;
        }
        Ok(ContactRecord {
            peer_id: peer_id.to_string(),
            alias: entry.alias.clone(),
            remark: entry.remark.clone(),
            source: entry.source,
            updated_at: entry.updated_at,
        })
    }

    async fn set_contact_remark(
        &self,
        account_id: &str,
        peer_id: &str,
        remark: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<ContactRecord, StoreError> {
        let mut inner = self.lock()?;
        let entry = inner
            .legacy_peers
            .get_mut(&(account_id.to_string(), peer_id.to_string()))
            .ok_or(StoreError::NotFound { entity: "contact" })?;
        if entry.source != ContactSource::Manual {
            return Err(StoreError::ContactReadOnly);
        }
        entry.remark = remark.map(str::to_string);
        entry.updated_at = now;
        Ok(ContactRecord {
            peer_id: peer_id.to_string(),
            alias: entry.alias.clone(),
            remark: entry.remark.clone(),
            source: entry.source,
            updated_at: entry.updated_at,
        })
    }

    async fn delete_contact(&self, account_id: &str, peer_id: &str) -> Result<bool, StoreError> {
        let mut inner = self.lock()?;
        let key = (account_id.to_string(), peer_id.to_string());
        match inner.legacy_peers.get(&key) {
            Some(row) if row.source == ContactSource::Manual => {
                inner.legacy_peers.remove(&key);
                Ok(true)
            }
            Some(_) => Err(StoreError::ContactReadOnly),
            None => Err(StoreError::NotFound { entity: "contact" }),
        }
    }

    async fn delete_conversation(&self, user_id: &str, peer_id: &str) -> Result<usize, StoreError> {
        let mut inner = self.lock()?;
        let before = inner.messages.len();
        inner.messages.retain(|stored| {
            let message = &stored.message;
            let participant = (message.sender_id == user_id && message.recipient_id == peer_id)
                || (message.sender_id == peer_id && message.recipient_id == user_id);
            !participant
        });
        Ok(before - inner.messages.len())
    }

    async fn recent_conversations(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationSummaryRecord>, StoreError> {
        let inner = self.lock()?;
        let limit = limit.min(MAX_RECENT_CONVERSATIONS);
        if limit == 0 {
            return Ok(Vec::new());
        }

        // One entry per peer, keeping the newest message by (instant, id), the
        // same total order the SQLite backend uses.
        let mut newest: BTreeMap<&str, &StoredMessage> = BTreeMap::new();
        for stored in &inner.messages {
            let message = &stored.message;
            let peer = if message.sender_id == user_id {
                message.recipient_id.as_str()
            } else if message.recipient_id == user_id {
                message.sender_id.as_str()
            } else {
                continue;
            };
            let candidate = (stored.created_at, message.message_id.as_str());
            match newest.get(peer) {
                Some(current)
                    if (current.created_at, current.message.message_id.as_str()) >= candidate => {}
                _ => {
                    newest.insert(peer, stored);
                }
            }
        }

        let mut summaries: Vec<ConversationSummaryRecord> = newest
            .into_iter()
            .map(|(peer, stored)| ConversationSummaryRecord {
                peer_id: peer.to_string(),
                last_message_at: stored.created_at,
                last_body: preview_body(&stored.message.body),
                last_route: stored.message.route,
                native: inner
                    .accounts
                    .get(peer)
                    .is_some_and(|row| row.native_enrolled),
            })
            .collect();
        summaries.sort_by(|left, right| {
            right
                .last_message_at
                .cmp(&left.last_message_at)
                .then_with(|| left.peer_id.cmp(&right.peer_id))
        });
        summaries.truncate(limit);
        Ok(summaries)
    }

    async fn find_by_client_id(
        &self,
        sender_id: &str,
        client_message_id: &str,
    ) -> Result<Option<Message>, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .messages
            .iter()
            .find(|stored| {
                stored.message.sender_id == sender_id
                    && stored.message.client_message_id == client_message_id
            })
            .map(StoredMessage::public))
    }

    async fn message_count(&self) -> Result<usize, StoreError> {
        let inner = self.lock()?;
        Ok(inner.messages.len())
    }

    async fn insert_message(
        &self,
        message: NewMessage<'_>,
        max_messages: usize,
    ) -> Result<Message, StoreError> {
        let mut inner = self.lock()?;
        if let Some(existing) = inner.messages.iter().find(|stored| {
            stored.message.sender_id == message.sender_id
                && stored.message.client_message_id == message.client_message_id
        }) {
            if existing.message.recipient_id == message.recipient_id
                && existing.message.body == message.body
            {
                return Ok(existing.public());
            }
            return Err(StoreError::IdempotencyConflict);
        }
        if inner.messages.len() >= max_messages {
            return Err(StoreError::MessageCapacity { max: max_messages });
        }
        let stored = stored_message(&message);
        inner.messages.push(StoredMessage {
            message: stored.clone(),
            created_at: message.created_at,
            image: None,
            file: None,
        });
        Ok(stored)
    }

    async fn insert_message_with_attachment(
        &self,
        message: NewMessage<'_>,
        attachment: Option<NewMessageAttachment<'_>>,
        max_messages: usize,
    ) -> Result<Message, StoreError> {
        match attachment.as_ref() {
            Some(NewMessageAttachment::Image(image)) => {
                super::validate_image_content_type(image.content_type)?;
                super::validate_image_size(image.bytes.len())?;
            }
            Some(NewMessageAttachment::File(file)) => {
                super::validate_stored_file_name(file.file_name)?;
                super::validate_file_size(file.bytes.len())?;
            }
            None => {}
        }
        let mut inner = self.lock()?;
        if let Some(existing) = inner.messages.iter().find(|stored| {
            stored.message.sender_id == message.sender_id
                && stored.message.client_message_id == message.client_message_id
        }) {
            let same_attachment = match attachment.as_ref() {
                None => existing.image.is_none() && existing.file.is_none(),
                Some(NewMessageAttachment::Image(_)) => {
                    existing.image.is_some() && existing.file.is_none()
                }
                Some(NewMessageAttachment::File(_)) => {
                    existing.file.is_some() && existing.image.is_none()
                }
            };
            if existing.message.recipient_id == message.recipient_id
                && existing.message.body == message.body
                && same_attachment
            {
                return Ok(existing.public());
            }
            return Err(StoreError::IdempotencyConflict);
        }
        if inner.messages.len() >= max_messages {
            return Err(StoreError::MessageCapacity { max: max_messages });
        }
        let (image, file) = match attachment {
            Some(NewMessageAttachment::Image(image)) => (
                Some(StoredMessageImage {
                    content_type: image.content_type.to_string(),
                    bytes: image.bytes.to_vec(),
                }),
                None,
            ),
            Some(NewMessageAttachment::File(file)) => (
                None,
                Some(StoredMessageFile {
                    file_name: file.file_name.to_string(),
                    bytes: file.bytes.to_vec(),
                }),
            ),
            None => (None, None),
        };
        let row = StoredMessage {
            message: stored_message(&message),
            created_at: message.created_at,
            image,
            file,
        };
        let public = row.public();
        inner.messages.push(row);
        Ok(public)
    }

    async fn record_gateway_outcome(
        &self,
        message_id: &str,
        outcome: GatewayOutcome,
    ) -> Result<Message, StoreError> {
        #[cfg(test)]
        if self
            .outcome_failures
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Relaxed,
                |remaining| remaining.checked_sub(1),
            )
            .is_ok()
        {
            return Err(StoreError::Backend(
                "injected gateway-outcome write failure".to_string(),
            ));
        }
        let mut inner = self.lock()?;
        let stored = inner
            .messages
            .iter_mut()
            .find(|stored| stored.message.message_id == message_id)
            .ok_or(StoreError::NotFound { entity: "message" })?;
        // Only the pre-dispatch state transitions; a recorded result is never
        // overwritten by a later writer.
        if stored.message.gateway_outcome == GatewayOutcome::Pending {
            stored.message.gateway_outcome = outcome;
        }
        Ok(stored.public())
    }

    async fn conversation(&self, user_id: &str, peer_id: &str) -> Result<Vec<Message>, StoreError> {
        let inner = self.lock()?;
        let mut ordered: Vec<&StoredMessage> = inner
            .messages
            .iter()
            .filter(|stored| {
                (stored.message.sender_id == user_id && stored.message.recipient_id == peer_id)
                    || (stored.message.sender_id == peer_id
                        && stored.message.recipient_id == user_id)
            })
            .collect();
        ordered.sort_by(|left, right| {
            (left.created_at, &left.message.message_id)
                .cmp(&(right.created_at, &right.message.message_id))
        });
        Ok(ordered.into_iter().map(StoredMessage::public).collect())
    }

    async fn messages(&self) -> Result<Vec<Message>, StoreError> {
        let inner = self.lock()?;
        Ok(inner.ordered_messages())
    }

    async fn message(&self, message_id: &str) -> Result<Option<Message>, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .messages
            .iter()
            .find(|stored| stored.message.message_id == message_id)
            .map(StoredMessage::public))
    }

    async fn save_message_image(
        &self,
        message_id: &str,
        content_type: &str,
        bytes: &[u8],
        _now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        super::validate_image_content_type(content_type)?;
        super::validate_image_size(bytes.len())?;
        let mut inner = self.lock()?;
        let stored = inner
            .messages
            .iter_mut()
            .find(|stored| stored.message.message_id == message_id)
            .ok_or(StoreError::NotFound { entity: "message" })?;
        if stored.image.is_none() {
            stored.image = Some(StoredMessageImage {
                content_type: content_type.to_string(),
                bytes: bytes.to_vec(),
            });
        }
        Ok(())
    }

    async fn message_image(
        &self,
        message_id: &str,
    ) -> Result<Option<StoredMessageImage>, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .messages
            .iter()
            .find(|stored| stored.message.message_id == message_id)
            .and_then(|stored| stored.image.clone()))
    }

    async fn save_message_file(
        &self,
        message_id: &str,
        file_name: &str,
        bytes: &[u8],
        _now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        super::validate_stored_file_name(file_name)?;
        super::validate_file_size(bytes.len())?;
        let mut inner = self.lock()?;
        let stored = inner
            .messages
            .iter_mut()
            .find(|stored| stored.message.message_id == message_id)
            .ok_or(StoreError::NotFound { entity: "message" })?;
        if stored.file.is_none() {
            stored.file = Some(StoredMessageFile {
                file_name: file_name.to_string(),
                bytes: bytes.to_vec(),
            });
        }
        Ok(())
    }

    async fn message_file(
        &self,
        message_id: &str,
    ) -> Result<Option<StoredMessageFile>, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .messages
            .iter()
            .find(|stored| stored.message.message_id == message_id)
            .and_then(|stored| stored.file.clone()))
    }

    async fn legacy_binding(&self, user_id: &str) -> Result<Option<LegacyBinding>, StoreError> {
        let inner = self.lock()?;
        Ok(inner.accounts.get(user_id).and_then(|row| row.binding))
    }

    async fn set_legacy_binding(
        &self,
        user_id: &str,
        binding: LegacyBinding,
    ) -> Result<(), StoreError> {
        let mut inner = self.lock()?;
        let row = inner
            .accounts
            .get_mut(user_id)
            .ok_or(StoreError::NotFound { entity: "account" })?;
        row.binding = Some(binding);
        Ok(())
    }

    async fn clear_legacy_binding(&self, user_id: &str) -> Result<bool, StoreError> {
        #[cfg(test)]
        self.pause_gate(CommitMethod::ClearBinding, true).await;
        #[cfg(test)]
        self.fail_write_if_armed()?;
        let removed = {
            let mut inner = self.lock()?;
            let row = inner
                .accounts
                .get_mut(user_id)
                .ok_or(StoreError::NotFound { entity: "account" })?;
            row.binding.take().is_some()
        };
        #[cfg(test)]
        self.pause_gate(CommitMethod::ClearBinding, false).await;
        Ok(removed)
    }

    async fn legacy_config(&self, user_id: &str) -> Result<Option<LegacyConfig>, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .legacy_configs
            .get(user_id)
            .map(|row| row.config.clone()))
    }

    async fn legacy_binding_and_config(
        &self,
        user_id: &str,
    ) -> Result<Option<(LegacyConfig, Option<LegacyBinding>)>, StoreError> {
        #[cfg(test)]
        if self
            .read_failures
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Relaxed,
                |remaining| remaining.checked_sub(1),
            )
            .is_ok()
        {
            return Err(StoreError::Backend(
                "injected binding snapshot failure".to_string(),
            ));
        }
        let inner = self.lock()?;
        let Some(config) = inner.legacy_configs.get(user_id) else {
            return Ok(None);
        };
        let binding = inner.accounts.get(user_id).and_then(|row| row.binding);
        Ok(Some((config.config.clone(), binding)))
    }

    async fn legacy_config_owner(&self, rtx_account: &str) -> Result<Option<String>, StoreError> {
        let inner = self.lock()?;
        Ok(inner
            .legacy_configs
            .iter()
            .find(|(_, row)| row.config.rtx_account == rtx_account)
            .map(|(owner, _)| owner.clone()))
    }

    async fn set_legacy_config(
        &self,
        user_id: &str,
        config: LegacyConfig,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        #[cfg(test)]
        self.pause_gate(CommitMethod::SetConfig, true).await;
        #[cfg(test)]
        self.fail_write_if_armed()?;
        {
            let mut inner = self.lock()?;
            if !inner.accounts.contains_key(user_id) {
                return Err(StoreError::NotFound { entity: "account" });
            }
            LegacyConfig::validate(&config.rtx_host, config.rtx_port, &config.rtx_account)?;
            if inner.legacy_configs.iter().any(|(owner, row)| {
                row.config.rtx_account == config.rtx_account && owner != user_id
            }) {
                return Err(StoreError::LegacyAccountInUse);
            }
            match inner.legacy_configs.get_mut(user_id) {
                Some(row) => {
                    row.config = config;
                    row.updated_at = now;
                }
                None => {
                    inner.legacy_configs.insert(
                        user_id.to_string(),
                        LegacyConfigRow {
                            config,
                            updated_at: now,
                        },
                    );
                }
            }
        }
        #[cfg(test)]
        self.pause_gate(CommitMethod::SetConfig, false).await;
        Ok(())
    }

    async fn delete_legacy_config(&self, user_id: &str) -> Result<bool, StoreError> {
        let mut inner = self.lock()?;
        Ok(inner.legacy_configs.remove(user_id).is_some())
    }

    async fn bind_legacy(
        &self,
        user_id: &str,
        binding: LegacyBinding,
        config: LegacyConfig,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        #[cfg(test)]
        self.pause_gate(CommitMethod::Bind, true).await;
        #[cfg(test)]
        self.fail_write_if_armed()?;
        {
            let mut inner = self.lock()?;
            if !inner.accounts.contains_key(user_id) {
                return Err(StoreError::NotFound { entity: "account" });
            }
            LegacyConfig::validate(&config.rtx_host, config.rtx_port, &config.rtx_account)?;
            if inner.legacy_configs.iter().any(|(owner, row)| {
                row.config.rtx_account == config.rtx_account && owner != user_id
            }) {
                return Err(StoreError::LegacyAccountInUse);
            }
            let row = inner
                .accounts
                .get_mut(user_id)
                .expect("account row checked above");
            row.binding = Some(binding);
            match inner.legacy_configs.get_mut(user_id) {
                Some(existing) => {
                    existing.config = config;
                    existing.updated_at = now;
                }
                None => {
                    inner.legacy_configs.insert(
                        user_id.to_string(),
                        LegacyConfigRow {
                            config,
                            updated_at: now,
                        },
                    );
                }
            }
        }
        #[cfg(test)]
        self.pause_gate(CommitMethod::Bind, false).await;
        Ok(())
    }

    async fn unbind_legacy(&self, user_id: &str) -> Result<bool, StoreError> {
        #[cfg(test)]
        self.pause_gate(CommitMethod::Unbind, true).await;
        #[cfg(test)]
        self.fail_write_if_armed()?;
        let removed = {
            let mut inner = self.lock()?;
            let config_removed = inner.legacy_configs.remove(user_id).is_some();
            let binding_removed = inner
                .accounts
                .get_mut(user_id)
                .map(|row| row.binding.take().is_some())
                .unwrap_or(false);
            config_removed || binding_removed
        };
        #[cfg(test)]
        self.pause_gate(CommitMethod::Unbind, false).await;
        Ok(removed)
    }

    async fn directory_status(
        &self,
        user_id: &str,
    ) -> Result<Option<DirectoryStatusRecord>, StoreError> {
        let inner = self.lock()?;
        Ok(inner.directory.get(user_id).map(|row| {
            let (pro_version, dept_version, member_count, department_count, synced_at) =
                match &row.snapshot {
                    Some(snapshot) => (
                        Some(snapshot.pro_version.clone()),
                        Some(snapshot.dept_version.clone()),
                        snapshot.members.len(),
                        snapshot.departments.len(),
                        Some(snapshot.synced_at),
                    ),
                    None => (None, None, 0, 0, None),
                };
            DirectoryStatusRecord {
                state: row.state,
                failure: row.failure,
                pro_version,
                dept_version,
                member_count,
                department_count,
                synced_at,
                last_attempt_at: row.last_attempt_at,
            }
        }))
    }

    async fn replace_directory(
        &self,
        user_id: &str,
        snapshot: &modern_rtx_legacy_protocol::DirectorySnapshot,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        validate_directory_snapshot(snapshot)?;
        // The replacement row is built before the lock is taken and inserted in
        // one step, so a reader never observes a partially written directory and
        // a validation failure leaves the previous snapshot untouched.
        let replacement = DirectoryRow {
            snapshot: Some(DirectorySnapshotRow {
                pro_version: snapshot.pro_version.clone(),
                dept_version: snapshot.dept_version.clone(),
                synced_at: now,
                departments: snapshot
                    .departments
                    .iter()
                    .map(|department| (department.id.clone(), department.version.clone()))
                    .collect(),
                members: snapshot
                    .members
                    .iter()
                    .map(|member| {
                        (
                            member.uin,
                            DirectoryMemberRow {
                                account: member.nick.clone(),
                                display_name: member.name.clone(),
                                departments: member.departments.clone(),
                            },
                        )
                    })
                    .collect(),
            }),
            state: DirectorySyncState::Synced,
            failure: None,
            last_attempt_at: now,
        };
        let mut inner = self.lock()?;
        if !inner.accounts.contains_key(user_id) {
            return Err(StoreError::NotFound { entity: "account" });
        }
        inner.directory.insert(user_id.to_string(), replacement);
        Ok(())
    }

    async fn record_directory_failure(
        &self,
        user_id: &str,
        code: DirectoryFailureCode,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut inner = self.lock()?;
        if !inner.accounts.contains_key(user_id) {
            return Err(StoreError::NotFound { entity: "account" });
        }
        let row = inner
            .directory
            .entry(user_id.to_string())
            .or_insert_with(|| DirectoryRow::empty(now));
        row.state = DirectorySyncState::Failed;
        row.failure = Some(code);
        row.last_attempt_at = now;
        Ok(())
    }

    async fn directory_entries(
        &self,
        user_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError> {
        validate_directory_page(limit)?;
        let inner = self.lock()?;
        Ok(page_of_entries(
            inner
                .directory
                .get(user_id)
                .and_then(|row| row.snapshot.as_ref()),
            offset,
            limit,
            None,
        ))
    }

    async fn search_directory(
        &self,
        user_id: &str,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError> {
        validate_directory_query(query)?;
        validate_directory_page(limit)?;
        if query.is_empty() {
            return Ok(Vec::new());
        }
        let needle = query.to_ascii_lowercase();
        let inner = self.lock()?;
        Ok(page_of_entries(
            inner
                .directory
                .get(user_id)
                .and_then(|row| row.snapshot.as_ref()),
            offset,
            limit,
            Some(needle.as_str()),
        ))
    }

    async fn directory_departments(
        &self,
        user_id: &str,
        uin: u32,
    ) -> Result<Vec<String>, StoreError> {
        let inner = self.lock()?;
        inner
            .directory
            .get(user_id)
            .and_then(|row| row.snapshot.as_ref())
            .and_then(|snapshot| snapshot.members.get(&uin))
            .map(|member| member.departments.clone())
            .ok_or(StoreError::NotFound {
                entity: "directory member",
            })
    }
}

/// One bounded page of a snapshot, ordered by account and then UIN.
///
/// `needle` is an already lowercased ASCII substring; `None` lists everything.
fn page_of_entries(
    snapshot: Option<&DirectorySnapshotRow>,
    offset: usize,
    limit: usize,
    needle: Option<&str>,
) -> Vec<DirectoryEntryRecord> {
    let Some(snapshot) = snapshot else {
        return Vec::new();
    };
    let mut entries: Vec<(u32, &DirectoryMemberRow)> = snapshot
        .members
        .iter()
        .map(|(uin, member)| (*uin, member))
        .filter(|(_, member)| match needle {
            None => true,
            Some(needle) => {
                member.account.to_ascii_lowercase().contains(needle)
                    || member.display_name.to_ascii_lowercase().contains(needle)
            }
        })
        .collect();
    entries.sort_by(|(left_uin, left), (right_uin, right)| {
        left.account
            .cmp(&right.account)
            .then(left_uin.cmp(right_uin))
    });
    entries
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(uin, member)| DirectoryEntryRecord {
            uin,
            account: member.account.clone(),
            display_name: member.display_name.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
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
}
