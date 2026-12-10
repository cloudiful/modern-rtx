use modern_rtx_protocol::{Contact, ContactSource, ConversationSummary, Realm};
use time::OffsetDateTime;

use crate::error::ApiError;
use crate::gateway::validate_recipient_name;
use crate::store::MAX_RECENT_CONVERSATIONS;

use super::AppState;
use super::config::MAX_REMARK_CHARS;
use super::directory::format_time;

impl AppState {
    /// Contacts visible to `user_id`.
    ///
    /// The address book is exactly the caller's peers: names recorded by
    /// traffic and manual entries the user added. No compiled directory is
    /// mixed in, so an account that never exchanged traffic is not a contact.
    pub async fn contacts(&self, user_id: &str) -> Result<Vec<Contact>, ApiError> {
        let mut contacts = self.peers(user_id).await?;
        contacts.sort_by(|left, right| left.user_id.cmp(&right.user_id));
        Ok(contacts)
    }

    /// Peers the caller has actually addressed or heard from.
    ///
    /// The union of the recorded legacy peers and every peer with a stored
    /// message, so a name that only received an inbound legacy message is
    /// present even before anything is sent to it. The RTX server's own roster
    /// is not synced.
    pub async fn peers(&self, user_id: &str) -> Result<Vec<Contact>, ApiError> {
        let mut peers = Vec::new();
        for record in self.store.legacy_peers(user_id).await? {
            if record.peer_id == user_id {
                continue;
            }
            peers.push(
                self.contact_user(
                    &record.peer_id,
                    record.alias.as_deref(),
                    contact_source(record.source),
                    record.remark.as_deref(),
                )
                .await?,
            );
        }
        for summary in self
            .recent_conversations(user_id, MAX_RECENT_CONVERSATIONS)
            .await?
        {
            if peers.iter().any(|peer| peer.user_id == summary.peer_id) {
                continue;
            }
            peers.push(
                self.contact_user(&summary.peer_id, None, ContactSource::Rtx, None)
                    .await?,
            );
        }
        peers.sort_by(|left, right| left.user_id.cmp(&right.user_id));
        Ok(peers)
    }

    /// Builds an address-book entry, preferring a stored account over a name.
    ///
    /// `remark` is carried through untouched: it is a local label and takes
    /// part in no identity, routing or wire decision.
    async fn contact_user(
        &self,
        peer_id: &str,
        alias: Option<&str>,
        source: ContactSource,
        remark: Option<&str>,
    ) -> Result<Contact, ApiError> {
        let remark = remark.map(str::to_string);
        if let Some(record) = self.store.account(peer_id).await? {
            return Ok(Contact {
                user_id: record.user_id,
                display_name: alias.map(str::to_string).unwrap_or(record.display_name),
                realm: record.realm,
                native_enrolled: record.native_enrolled,
                source,
                remark,
            });
        }
        Ok(Contact {
            user_id: peer_id.to_string(),
            display_name: alias
                .map(str::to_string)
                .unwrap_or_else(|| peer_id.to_string()),
            realm: Realm::Rtx,
            native_enrolled: false,
            source,
            remark,
        })
    }

    /// Adds a manual contact, or refreshes an existing manual entry.
    ///
    /// Adding a name that traffic already recorded is refused with `409`
    /// instead of quietly attaching the remark to an `rtx` row. The row is a
    /// single peer record owned by the protocol; promoting it would make a
    /// traffic-derived entry editable and a later traffic upsert would have to
    /// either lose the remark or take ownership of the user's label. Refusing
    /// loses nothing and tells the caller why.
    pub async fn add_contact(
        &self,
        user_id: &str,
        peer_id: &str,
        remark: Option<&str>,
    ) -> Result<Contact, ApiError> {
        let peer_id = peer_id.trim();
        validate_recipient_name(peer_id)
            .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
        if peer_id == user_id {
            return Err(ApiError::InvalidRequest(
                "contact must differ from self".to_string(),
            ));
        }
        let remark = validate_remark(remark)?;
        let record = self
            .store
            .add_manual_contact(
                user_id,
                peer_id,
                remark.as_deref(),
                OffsetDateTime::now_utc(),
            )
            .await?;
        // The store leaves a traffic-derived row untouched; the caller sees a
        // typed conflict rather than a silent no-op.
        if record.source == crate::store::ContactSource::Rtx {
            return Err(ApiError::Conflict(
                "this name already exists as an RTX contact and cannot be added to 我的联系人"
                    .to_string(),
            ));
        }
        self.contact_user(
            &record.peer_id,
            record.alias.as_deref(),
            ContactSource::Manual,
            record.remark.as_deref(),
        )
        .await
    }

    /// Sets or clears the local remark of a manual contact.
    ///
    /// A traffic-derived peer is refused with `409`: the read-only address book
    /// is owned by the protocol, not by this user.
    pub async fn set_contact_remark(
        &self,
        user_id: &str,
        peer_id: &str,
        remark: Option<&str>,
    ) -> Result<Contact, ApiError> {
        let remark = validate_remark(remark)?;
        let record = self
            .store
            .set_contact_remark(
                user_id,
                peer_id,
                remark.as_deref(),
                OffsetDateTime::now_utc(),
            )
            .await?;
        self.contact_user(
            &record.peer_id,
            record.alias.as_deref(),
            contact_source(record.source),
            record.remark.as_deref(),
        )
        .await
    }

    /// Removes a manual contact. Its messages are untouched.
    pub async fn delete_contact(&self, user_id: &str, peer_id: &str) -> Result<bool, ApiError> {
        Ok(self.store.delete_contact(user_id, peer_id).await?)
    }

    /// Deletes the caller's messages with one peer and reports how many rows
    /// were removed. The contact entry and the peer's own rows stay.
    pub async fn delete_conversation(
        &self,
        user_id: &str,
        peer_id: &str,
    ) -> Result<usize, ApiError> {
        if peer_id == user_id {
            return Err(ApiError::InvalidRequest(
                "peer must differ from self".to_string(),
            ));
        }
        Ok(self.store.delete_conversation(user_id, peer_id).await?)
    }

    /// The caller's conversations, newest first.
    pub async fn recent_conversations(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationSummary>, ApiError> {
        Ok(self
            .store
            .recent_conversations(user_id, limit)
            .await?
            .into_iter()
            .map(|record| ConversationSummary {
                peer_id: record.peer_id,
                last_message_at: format_time(record.last_message_at),
                last_body: record.last_body,
                last_route: record.last_route,
                native: record.native,
            })
            .collect())
    }
}

/// Converts a stored contact source to its wire-facing value.///
/// The two are deliberately separate types: the store owns the persisted
/// vocabulary, the protocol owns the API vocabulary.
fn contact_source(source: crate::store::ContactSource) -> ContactSource {
    match source {
        crate::store::ContactSource::Rtx => ContactSource::Rtx,
        crate::store::ContactSource::Manual => ContactSource::Manual,
    }
}

/// Validates and normalises a local contact remark.
///
/// The remark is a display-only label: it never reaches the wire, so it is not
/// validated against the recipient-name rules. It is trimmed, bounded and kept
/// to a single line. An empty or whitespace-only value clears the remark.
fn validate_remark(remark: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = remark else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_REMARK_CHARS {
        return Err(ApiError::InvalidRequest(format!(
            "remark exceeds {MAX_REMARK_CHARS} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ApiError::InvalidRequest(
            "remark must be a single line without control characters".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}
