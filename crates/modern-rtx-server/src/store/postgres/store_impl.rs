//! The `Store` trait implementation of the PostgreSQL backend.
//!
//! The backend keeps its own methods in domain modules (`identity`, `sessions`,
//! `contacts`, `messages`, `attachments`, `legacy`, `directory`), so this file
//! only wires those methods to the trait. It is a mechanical mapping: every
//! trait method delegates to the backend method of the same name, and no
//! business rule is duplicated here.
//!
//! Rust allows one trait implementation per type, so the trait boundary is
//! implemented once, in one place, and the domain modules keep their own
//! organisation.

use time::OffsetDateTime;

use super::super::{
    AccountLogout, AccountRecord, ContactRecord, ConversationSummaryRecord, DirectoryEntryRecord,
    DirectoryFailureCode, DirectoryStatusRecord, LegacyBinding, LegacyConfig, Message, NewMessage,
    NewMessageAttachment, Realm, SessionRecord, Store, StoreError, StoredMessageFile,
    StoredMessageImage, TokenDigest,
};
use super::PostgresStore;

#[async_trait::async_trait]
impl Store for PostgresStore {
    async fn upsert_account(
        &self,
        user_id: &str,
        display_name: &str,
        realm: Realm,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.upsert_account(user_id, display_name, realm, now).await
    }

    async fn account(&self, user_id: &str) -> Result<Option<AccountRecord>, StoreError> {
        self.account(user_id).await
    }

    async fn list_accounts(&self) -> Result<Vec<AccountRecord>, StoreError> {
        self.list_accounts().await
    }

    async fn set_enrolled(&self, user_id: &str, now: OffsetDateTime) -> Result<(), StoreError> {
        self.set_enrolled(user_id, now).await
    }

    async fn clear_enrolled(&self, user_id: &str, now: OffsetDateTime) -> Result<(), StoreError> {
        self.clear_enrolled(user_id, now).await
    }

    async fn is_enrolled(&self, user_id: &str) -> Result<bool, StoreError> {
        self.is_enrolled(user_id).await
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
        self.create_session(token, user_id, now, expires_at, max_sessions, provisional)
            .await
    }

    async fn session(&self, token: &TokenDigest) -> Result<Option<SessionRecord>, StoreError> {
        self.session(token).await
    }

    async fn session_exists_for_user(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        self.session_exists_for_user(user_id, now).await
    }

    async fn delete_session(&self, token: &TokenDigest) -> Result<bool, StoreError> {
        self.delete_session(token).await
    }

    async fn logout_account(
        &self,
        user_id: &str,
        cutoff: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<AccountLogout, StoreError> {
        self.logout_account(user_id, cutoff, now).await
    }

    async fn is_session_suppressed(&self, user_id: &str) -> Result<bool, StoreError> {
        self.is_session_suppressed(user_id).await
    }

    async fn clear_session_suppressed(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.clear_session_suppressed(user_id, now).await
    }

    async fn consume_provisional_session(
        &self,
        token: &TokenDigest,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        self.consume_provisional_session(token, now).await
    }

    async fn purge_expired(&self, now: OffsetDateTime) -> Result<usize, StoreError> {
        self.purge_expired(now).await
    }

    async fn session_count(&self) -> Result<usize, StoreError> {
        self.session_count().await
    }

    async fn upsert_contact(
        &self,
        user_id: &str,
        peer_id: &str,
        alias: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.upsert_contact(user_id, peer_id, alias, now).await
    }

    async fn contacts(&self, user_id: &str) -> Result<Vec<ContactRecord>, StoreError> {
        self.contacts(user_id).await
    }

    async fn upsert_legacy_peer(
        &self,
        account_id: &str,
        rtx_wire_id: &str,
        alias: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.upsert_legacy_peer(account_id, rtx_wire_id, alias, now)
            .await
    }

    async fn legacy_peers(&self, account_id: &str) -> Result<Vec<ContactRecord>, StoreError> {
        self.legacy_peers(account_id).await
    }

    async fn add_manual_contact(
        &self,
        account_id: &str,
        peer_id: &str,
        remark: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<ContactRecord, StoreError> {
        self.add_manual_contact(account_id, peer_id, remark, now)
            .await
    }

    async fn set_contact_remark(
        &self,
        account_id: &str,
        peer_id: &str,
        remark: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<ContactRecord, StoreError> {
        self.set_contact_remark(account_id, peer_id, remark, now)
            .await
    }

    async fn delete_contact(&self, account_id: &str, peer_id: &str) -> Result<bool, StoreError> {
        self.delete_contact(account_id, peer_id).await
    }

    async fn delete_conversation(&self, user_id: &str, peer_id: &str) -> Result<usize, StoreError> {
        self.delete_conversation(user_id, peer_id).await
    }

    async fn recent_conversations(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationSummaryRecord>, StoreError> {
        self.recent_conversations(user_id, limit).await
    }

    async fn find_by_client_id(
        &self,
        sender_id: &str,
        client_message_id: &str,
    ) -> Result<Option<Message>, StoreError> {
        self.find_by_client_id(sender_id, client_message_id).await
    }

    async fn message_count(&self) -> Result<usize, StoreError> {
        self.message_count().await
    }

    async fn insert_message(
        &self,
        message: NewMessage<'_>,
        max_messages: usize,
    ) -> Result<Message, StoreError> {
        self.insert_message(message, max_messages).await
    }

    async fn insert_message_with_attachment(
        &self,
        message: NewMessage<'_>,
        attachment: Option<NewMessageAttachment<'_>>,
        max_messages: usize,
    ) -> Result<Message, StoreError> {
        self.insert_message_with_attachment(message, attachment, max_messages)
            .await
    }

    async fn record_gateway_outcome(
        &self,
        message_id: &str,
        outcome: modern_rtx_protocol::GatewayOutcome,
    ) -> Result<Message, StoreError> {
        self.record_gateway_outcome(message_id, outcome).await
    }

    async fn conversation(&self, user_id: &str, peer_id: &str) -> Result<Vec<Message>, StoreError> {
        self.conversation(user_id, peer_id).await
    }

    async fn messages(&self) -> Result<Vec<Message>, StoreError> {
        self.messages().await
    }

    async fn message(&self, message_id: &str) -> Result<Option<Message>, StoreError> {
        self.message(message_id).await
    }

    async fn save_message_image(
        &self,
        message_id: &str,
        content_type: &str,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.save_message_image(message_id, content_type, bytes, now)
            .await
    }

    async fn message_image(
        &self,
        message_id: &str,
    ) -> Result<Option<StoredMessageImage>, StoreError> {
        self.message_image(message_id).await
    }

    async fn save_message_file(
        &self,
        message_id: &str,
        file_name: &str,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.save_message_file(message_id, file_name, bytes, now)
            .await
    }

    async fn message_file(
        &self,
        message_id: &str,
    ) -> Result<Option<StoredMessageFile>, StoreError> {
        self.message_file(message_id).await
    }

    async fn legacy_binding(&self, user_id: &str) -> Result<Option<LegacyBinding>, StoreError> {
        self.legacy_binding(user_id).await
    }

    async fn set_legacy_binding(
        &self,
        user_id: &str,
        binding: LegacyBinding,
    ) -> Result<(), StoreError> {
        self.set_legacy_binding(user_id, binding).await
    }

    async fn clear_legacy_binding(&self, user_id: &str) -> Result<bool, StoreError> {
        self.clear_legacy_binding(user_id).await
    }

    async fn legacy_config(&self, user_id: &str) -> Result<Option<LegacyConfig>, StoreError> {
        self.legacy_config(user_id).await
    }

    async fn legacy_binding_and_config(
        &self,
        user_id: &str,
    ) -> Result<Option<(LegacyConfig, Option<LegacyBinding>)>, StoreError> {
        self.legacy_binding_and_config(user_id).await
    }

    async fn legacy_config_owner(&self, rtx_account: &str) -> Result<Option<String>, StoreError> {
        self.legacy_config_owner(rtx_account).await
    }

    async fn set_legacy_config(
        &self,
        user_id: &str,
        config: LegacyConfig,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.set_legacy_config(user_id, config, now).await
    }

    async fn delete_legacy_config(&self, user_id: &str) -> Result<bool, StoreError> {
        self.delete_legacy_config(user_id).await
    }

    async fn bind_legacy(
        &self,
        user_id: &str,
        binding: LegacyBinding,
        config: LegacyConfig,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.bind_legacy(user_id, binding, config, now).await
    }

    async fn unbind_legacy(&self, user_id: &str) -> Result<bool, StoreError> {
        self.unbind_legacy(user_id).await
    }

    async fn directory_status(
        &self,
        user_id: &str,
    ) -> Result<Option<DirectoryStatusRecord>, StoreError> {
        self.directory_status(user_id).await
    }

    async fn replace_directory(
        &self,
        user_id: &str,
        snapshot: &modern_rtx_legacy_protocol::DirectorySnapshot,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.replace_directory(user_id, snapshot, now).await
    }

    async fn record_directory_failure(
        &self,
        user_id: &str,
        code: DirectoryFailureCode,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.record_directory_failure(user_id, code, now).await
    }

    async fn directory_entries(
        &self,
        user_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError> {
        self.directory_entries(user_id, offset, limit).await
    }

    async fn search_directory(
        &self,
        user_id: &str,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError> {
        self.search_directory(user_id, query, offset, limit).await
    }

    async fn directory_departments(
        &self,
        user_id: &str,
        uin: u32,
    ) -> Result<Vec<String>, StoreError> {
        self.directory_departments(user_id, uin).await
    }
}
