use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use modern_rtx_legacy_protocol::{AttachmentKind, MAX_FILE_BYTES};
use modern_rtx_protocol::{
    GatewayOutcome, Message, Route, SendMessageFile, SendMessageImage, SendMessageRequest,
};
use time::OffsetDateTime;

use crate::error::ApiError;
use crate::gateway::{
    LegacyDelivery, LegacyFile, LegacyImage, MAX_OUTBOUND_IMAGE_BYTES, validate_recipient_name,
};
use crate::store::{NewMessage, NewMessageAttachment, NewMessageFile, NewMessageImage, StoreError};

use super::config::MAX_BODY_BYTES;
use super::session::Session;
use super::{AppState, ServerEvent};

/// The validated bytes of one outbound attachment.
///
/// One type serves both kinds: the difference is the media type and the wire
/// name an image derives, versus the display name a file keeps.
struct OutboundAttachmentData {
    bytes: Vec<u8>,
    kind: AttachmentKind,
    /// Media type of an image; empty for a file.
    content_type: &'static str,
    /// Wire/display name: generated for an image, the validated basename for a
    /// file.
    file_name: String,
}

/// Decodes, bounds and sniffs one outbound image.
///
/// The media type is derived from magic bytes, so a caller cannot store
/// arbitrary bytes under an `image/*` label. The wire name is generated from a
/// fresh UUID and the sniffed extension, so no caller string can carry a path,
/// a separator or an unbounded name.
fn decode_outbound_image(image: &SendMessageImage) -> Result<OutboundAttachmentData, ApiError> {
    let max_base64 = MAX_OUTBOUND_IMAGE_BYTES
        .saturating_div(3)
        .saturating_mul(4)
        .saturating_add(4);
    if image.data_base64.len() > max_base64 {
        return Err(ApiError::PayloadTooLarge(format!(
            "image exceeds {MAX_OUTBOUND_IMAGE_BYTES} bytes"
        )));
    }
    let bytes = base64_decode_strict(&image.data_base64)
        .ok_or_else(|| ApiError::InvalidRequest("image data is not valid base64".to_string()))?;
    if bytes.is_empty() || bytes.len() > MAX_OUTBOUND_IMAGE_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "image exceeds {MAX_OUTBOUND_IMAGE_BYTES} bytes"
        )));
    }
    let (content_type, extension) = sniff_image_content_type(&bytes).ok_or_else(|| {
        ApiError::InvalidRequest("image is not a recognised PNG, JPEG, GIF or WebP".to_string())
    })?;
    let file_name = format!("{{{}}}.{extension}", uuid::Uuid::new_v4().as_hyphenated());
    Ok(OutboundAttachmentData {
        bytes,
        kind: AttachmentKind::Image,
        content_type,
        file_name,
    })
}

/// Decodes and bounds one outbound ordinary file.
///
/// The base64 length is checked before decoding, so an oversized body is
/// rejected without allocating its decoded form. The display name is validated
/// as a basename by the shared attachment rules, including the upload codec's
/// 127-unit bound, so a name accepted here can never be refused later by the
/// upload or chat codec. It is never used as a path, and the stored bytes are
/// keyed by an opaque server-side id.
fn decode_outbound_file(file: &SendMessageFile) -> Result<OutboundAttachmentData, ApiError> {
    let max_base64 = MAX_FILE_BYTES
        .saturating_div(3)
        .saturating_mul(4)
        .saturating_add(4);
    if file.data_base64.len() > max_base64 {
        return Err(ApiError::PayloadTooLarge(format!(
            "file exceeds {MAX_FILE_BYTES} bytes"
        )));
    }
    let name_units: Vec<u16> = file.file_name.encode_utf16().collect();
    let name = modern_rtx_legacy_protocol::validate_outbound_basename(&name_units)
        .map_err(|error| ApiError::InvalidRequest(format!("file name is not allowed: {error}")))?;
    let file_name = String::from_utf16(name)
        .map_err(|_| ApiError::InvalidRequest("file name is not valid UTF-16".to_string()))?;
    let bytes = base64_decode_strict(&file.data_base64)
        .ok_or_else(|| ApiError::InvalidRequest("file data is not valid base64".to_string()))?;
    if bytes.is_empty() || bytes.len() > MAX_FILE_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "file exceeds {MAX_FILE_BYTES} bytes"
        )));
    }
    Ok(OutboundAttachmentData {
        bytes,
        kind: AttachmentKind::File,
        content_type: "",
        file_name,
    })
}

/// Decodes strict canonical standard base64.
///
/// The standard alphabet with canonical padding is required, and the encoding
/// must be canonical, so trailing bits, embedded padding, whitespace and the
/// URL-safe alphabet are all rejected. The server never accepts unchecked
/// bytes.
fn base64_decode_strict(input: &str) -> Option<Vec<u8>> {
    STANDARD.decode(input).ok()
}

/// The store-side form of one decoded outbound attachment.
fn new_message_attachment(attachment: &OutboundAttachmentData) -> NewMessageAttachment<'_> {
    if attachment.kind.is_image() {
        NewMessageAttachment::Image(NewMessageImage {
            content_type: attachment.content_type,
            bytes: &attachment.bytes,
        })
    } else {
        NewMessageAttachment::File(NewMessageFile {
            file_name: &attachment.file_name,
            bytes: &attachment.bytes,
        })
    }
}

/// The media type and display extension of a recognised image.
fn sniff_image_content_type(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(("image/png", "png"));
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(("image/jpeg", "jpg"));
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(("image/gif", "gif"));
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("image/webp", "webp"));
    }
    None
}

/// One in-flight `(sender, client_message_id)` send lock, held as a guard.
///
/// The entry is removed when the guard is dropped, which includes a caller
/// future being cancelled while it waits for or holds the gate. Pruning in a
/// plain `Drop` (not after the awaited work) is what keeps the map bounded by
/// concurrent sends rather than by cancelled history.
struct SendLockGuard<'a> {
    locks: &'a std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    key: String,
    gate: Arc<tokio::sync::Mutex<()>>,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for SendLockGuard<'_> {
    fn drop(&mut self) {
        // Release the gate before deciding whether the entry is still used.
        self.held.take();
        let mut locks = self
            .locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The map plus this local handle: nobody else holds or waits for it.
        if Arc::strong_count(&self.gate) == 2
            && locks
                .get(&self.key)
                .is_some_and(|entry| Arc::ptr_eq(entry, &self.gate))
        {
            locks.remove(&self.key);
        }
    }
}

impl AppState {
    /// Store and accept a validated message, selecting its route once.
    ///
    /// The recipient is an **RTX account name**. It may or may not have an
    /// account row here: a name that names an enrolled native account stays
    /// native, and every other name is handed to the legacy gateway. No
    /// account row is created for a name that does not exist. The route depends
    /// on the recipient's native enrollment, never on gateway liveness, so an
    /// image to a native recipient is stored locally and never uploaded to
    /// port 8003.
    ///
    /// Accepts a message from an authenticated web session.
    ///
    /// The session's token is revalidated inside the send critical section
    /// ([`Self::accept_message_locked`]), not only when the request arrived: a
    /// request that was authorized before an account-wide logout and resumes
    /// after a newer sign-in has cleared the suppression must still fail
    /// closed, so it can never dispatch through the new session's gate.
    ///
    /// The `(sender, client_message_id)` record is checked before any
    /// route/gateway work. For a legacy recipient the row and its image are
    /// written **before** the gateway is asked to send, and the outcome is
    /// recorded afterwards: a crash, a cancellation or a storage failure after
    /// the gateway accepted therefore cannot erase the idempotency record and
    /// make a retry send a second frame. The row stays `pending` when the
    /// result could not be stored, which claims nothing about the wire.
    /// Capacity is checked before the gateway too, so a rejected message is
    /// never dispatched.
    pub async fn accept_message(
        &self,
        session: &Session,
        request: SendMessageRequest,
    ) -> Result<Message, ApiError> {
        self.accept_message_authorized(&session.user_id, Some(session), request)
            .await
    }

    /// Accepts a message for an account whose identity was established
    /// in-process: the development mock's inbound injection and unit tests.
    ///
    /// There is no token to revalidate here, so the caller is trusted by
    /// construction. The HTTP route uses [`Self::accept_message`] instead.
    #[cfg(any(test, feature = "dev-mock"))]
    pub async fn accept_message_for_account(
        &self,
        sender_id: &str,
        request: SendMessageRequest,
    ) -> Result<Message, ApiError> {
        self.accept_message_authorized(sender_id, None, request)
            .await
    }

    async fn accept_message_authorized(
        &self,
        sender_id: &str,
        session: Option<&Session>,
        request: SendMessageRequest,
    ) -> Result<Message, ApiError> {
        validate_recipient_name(&request.recipient_id)
            .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
        if request.recipient_id == sender_id {
            return Err(ApiError::InvalidRequest(
                "recipient must differ from sender".to_string(),
            ));
        }
        if request.image.is_some() && request.file.is_some() {
            return Err(ApiError::InvalidRequest(
                "one message may carry an image or a file, not both".to_string(),
            ));
        }
        if request.body.trim().is_empty() && request.image.is_none() && request.file.is_none() {
            return Err(ApiError::InvalidRequest(
                "body must not be blank".to_string(),
            ));
        }
        if request.body.len() > MAX_BODY_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "body exceeds {MAX_BODY_BYTES} bytes"
            )));
        }
        if uuid::Uuid::parse_str(&request.client_message_id).is_err() {
            return Err(ApiError::InvalidRequest(
                "client_message_id must be a UUID".to_string(),
            ));
        }

        // One idempotency key is one critical section. The existence check, the
        // gateway dispatch and the row writes must not interleave with
        // themselves, or two concurrent retries both reach the wire.
        let client_message_id = request.client_message_id.clone();
        // Test seam: the caller is authenticated but has not entered the
        // lifecycle gate yet.
        #[cfg(test)]
        self.binding.pause_before_send_gate().await;
        self.with_send_lock(sender_id, &client_message_id, async move {
            self.accept_message_locked(sender_id, session, request)
                .await
        })
        .await
    }

    async fn accept_message_locked(
        &self,
        sender_id: &str,
        session: Option<&Session>,
        request: SendMessageRequest,
    ) -> Result<Message, ApiError> {
        // Take the account's lifecycle gate for reading before validating the
        // token, and keep it for the entire accepted operation. A sign-in or an
        // account-wide logout must take the same gate for writing, so neither
        // can complete between this validation and the dispatch below: the
        // request either dispatches before the change or is rejected by the
        // validation, never both.
        let (_auth_binding, _auth) = self.binding.auth_read(sender_id).await?;
        // Revalidate the caller inside the critical section, before the
        // idempotency lookup: a request paused here across a logout must not
        // even return the earlier row, because its authorization is gone.
        if let Some(session) = session {
            self.ensure_session_live(session).await?;
        }
        // Test seam: the token check passed and the operation is still holding
        // the read gate, before the gate or native insert.
        #[cfg(test)]
        self.binding.pause_after_send_check().await;
        let attachment = match (request.image.as_ref(), request.file.as_ref()) {
            (Some(image), _) => Some(decode_outbound_image(image)?),
            (None, Some(file)) => Some(decode_outbound_file(file)?),
            (None, None) => None,
        };

        if let Some(existing) = self
            .store
            .find_by_client_id(sender_id, &request.client_message_id)
            .await?
        {
            if existing.recipient_id != request.recipient_id || existing.body != request.body {
                return Err(ApiError::Conflict(
                    "client_message_id already used with different content".to_string(),
                ));
            }
            // A row still marked `pending` is a dispatch that began but never
            // recorded a result. It is returned as stored and never re-sent,
            // because the frames may already be on the wire.
            return self
                .confirm_stored_attachment(existing, attachment.as_ref())
                .await;
        }

        // Capacity is checked before any route or gateway work. The store
        // re-checks on insert, which stays the authoritative decision.
        if self.store.message_count().await? >= self.config.message_capacity {
            return Err(ApiError::CapacityExceeded(
                "message capacity reached; server will not evict silently".to_string(),
            ));
        }

        // A recipient that has been activated by a successful sign-in is
        // signed in to this service and stays native; every other name can only
        // be reached through RTX. The account row is the authority: a name that
        // never signed in has no activated row.
        let native = match self.store.account(&request.recipient_id).await? {
            Some(record) => record.native_enrolled,
            None => false,
        };
        let message_id = uuid::Uuid::new_v4().to_string();
        let created_at = OffsetDateTime::now_utc();

        if native {
            // The native route writes no gateway frame and therefore has no
            // epoch gate, so it revalidates the caller here as well: a logout
            // that landed between the check above and this insert must not be
            // overtaken by a native row. An in-process caller has no token.
            if let Some(session) = session {
                self.ensure_session_live(session).await?;
                if self.store.is_session_suppressed(sender_id).await? {
                    return Err(ApiError::ProviderUnavailable(
                        "the account is signed out; sign in again".to_string(),
                    ));
                }
            }
            let inserted = self
                .store
                .insert_message_with_attachment(
                    NewMessage {
                        message_id: &message_id,
                        sender_id,
                        recipient_id: &request.recipient_id,
                        client_message_id: &request.client_message_id,
                        body: &request.body,
                        route: Route::Native,
                        gateway_outcome: GatewayOutcome::NotApplicable,
                        created_at,
                    },
                    attachment.as_ref().map(new_message_attachment),
                    self.config.message_capacity,
                )
                .await?;
            // A writer in another process can win the key between our lookup
            // and the insert; its row is the accepted one, and the same content
            // rules apply.
            let stored = if inserted.message_id == message_id {
                inserted
            } else {
                self.confirm_stored_attachment(inserted, attachment.as_ref())
                    .await?
            };
            if stored.message_id == message_id {
                let _ = self
                    .events
                    .send(ServerEvent::Message(Box::new(stored.clone())));
            }
            return Ok(stored);
        }

        // Build the authorization gate before the deferred read: a quiesce
        // that runs between the read and the gateway use still invalidates the
        // gate, so a stale post-quiescence session is never installed or used.
        let gate = self.binding.session_gate(sender_id).await?;
        // A signed-out account must not reconnect through a stale send. The
        // store write of the suppression happens before the logout bumps the
        // send epoch, so this check and the gate together close the race.
        if self.store.is_session_suppressed(sender_id).await? {
            return Err(ApiError::ProviderUnavailable(
                "the account is signed out; sign in with the RTX password again".to_string(),
            ));
        }
        // A binding whose gateway reconcile was deferred must not send through
        // the stale session. Both preconditions run before the durable row so
        // no `pending` row can exist for a send that was never attempted.
        if self.binding.reconcile_deferred(sender_id).await {
            return Err(ApiError::ProviderUnavailable(
                "the account's legacy binding is still being reconciled; retry shortly".to_string(),
            ));
        }

        // The row and its attachment are one write, and that write happens before
        // the dispatch: the outcome update below may fail, but the evidence
        // that this key was accepted does not depend on it.
        let inserted = self
            .store
            .insert_message_with_attachment(
                NewMessage {
                    message_id: &message_id,
                    sender_id,
                    recipient_id: &request.recipient_id,
                    client_message_id: &request.client_message_id,
                    body: &request.body,
                    route: Route::LegacyGateway,
                    gateway_outcome: GatewayOutcome::Pending,
                    created_at,
                },
                attachment.as_ref().map(new_message_attachment),
                self.config.message_capacity,
            )
            .await?;
        let pending = if inserted.message_id == message_id {
            inserted
        } else {
            // Another writer owns this key; it owns the dispatch too, so this
            // request must not reach the wire.
            return self
                .confirm_stored_attachment(inserted, attachment.as_ref())
                .await;
        };

        let delivery = LegacyDelivery {
            recipient: &request.recipient_id,
            body: &request.body,
            image: attachment
                .as_ref()
                .filter(|attachment| attachment.kind.is_image())
                .map(|image| LegacyImage {
                    file_name: &image.file_name,
                    bytes: &image.bytes,
                }),
            file: attachment
                .as_ref()
                .filter(|attachment| attachment.kind.is_file())
                .map(|file| LegacyFile {
                    file_name: &file.file_name,
                    bytes: &file.bytes,
                }),
        };
        let outcome = self.gateway.deliver_gated(sender_id, &delivery, gate).await;
        let stored = match self
            .store
            .record_gateway_outcome(&message_id, outcome)
            .await
        {
            Ok(updated) => updated,
            Err(error) => {
                // The result could not be made durable. The row keeps
                // `pending`, which claims nothing about the wire and keeps the
                // key so a retry never sends a second frame; it must not be
                // reported as the observed success either.
                tracing::warn!(
                    error = %error,
                    outcome = ?outcome,
                    "gateway outcome could not be stored; message stays pending"
                );
                pending
            }
        };

        // A name accepted for the legacy gateway becomes one of the sender's
        // peers, so it appears in 最近聊天/通讯录 even if the thread is later
        // trimmed from memory. Native recipients are accounts, not legacy peers.
        if let Err(error) = self
            .store
            .upsert_legacy_peer(
                sender_id,
                &request.recipient_id,
                Some(&request.recipient_id),
                OffsetDateTime::now_utc(),
            )
            .await
        {
            tracing::warn!(error = %error, "outbound legacy peer could not be recorded");
        }

        let _ = self
            .events
            .send(ServerEvent::Message(Box::new(stored.clone())));
        Ok(stored)
    }

    /// Accepts an identical retry only when it really carries the same content.
    ///
    /// The inline attachment is part of the message content, not an optional
    /// extra: the same key with different bytes, a different kind, a different
    /// media type or a different attachment presence is a conflict, never a
    /// silent replacement or an upgrade of a stored text message.
    async fn confirm_stored_attachment(
        &self,
        existing: Message,
        attachment: Option<&OutboundAttachmentData>,
    ) -> Result<Message, ApiError> {
        match (
            existing.image.is_some(),
            existing.file.is_some(),
            attachment,
        ) {
            (false, false, None) => Ok(existing),
            (true, false, Some(image)) if image.kind.is_image() => {
                let stored = self
                    .store
                    .message_image(&existing.message_id)
                    .await?
                    .ok_or(ApiError::Internal)?;
                if stored.content_type == image.content_type && stored.bytes == image.bytes {
                    Ok(existing)
                } else {
                    Err(ApiError::Conflict(
                        "client_message_id already used with a different image".to_string(),
                    ))
                }
            }
            (false, true, Some(file)) if file.kind.is_file() => {
                let stored = self
                    .store
                    .message_file(&existing.message_id)
                    .await?
                    .ok_or(ApiError::Internal)?;
                if stored.file_name == file.file_name && stored.bytes == file.bytes {
                    Ok(existing)
                } else {
                    Err(ApiError::Conflict(
                        "client_message_id already used with a different file".to_string(),
                    ))
                }
            }
            _ => Err(ApiError::Conflict(
                "client_message_id already used with different content".to_string(),
            )),
        }
    }

    /// Runs `work` under the per-key send lock.
    ///
    /// The entry is reference-counted and removed by [`SendLockGuard`] on drop,
    /// including when this future is cancelled while it waits for or holds the
    /// gate. The map is therefore bounded by concurrent sends, never by
    /// cancelled history.
    async fn with_send_lock<T>(
        &self,
        sender_id: &str,
        client_message_id: &str,
        work: impl Future<Output = T>,
    ) -> T {
        let key = format!("{sender_id}\u{1f}{client_message_id}");
        let gate = {
            let mut locks = self
                .send_locks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Arc::clone(
                locks
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        // The guard is built before awaiting the gate, so a cancellation while
        // waiting still runs its `Drop` and prunes the entry. The gate handle
        // lives only in the guard, so an unused entry is exactly the map's
        // reference plus this one.
        let mut guard = SendLockGuard {
            locks: &self.send_locks,
            key,
            gate,
            held: None,
        };
        let held = Arc::clone(&guard.gate).lock_owned().await;
        guard.held = Some(held);
        work.await
    }

    /// Messages exchanged between `user_id` and `peer`, oldest first.
    ///
    /// A peer is accepted when it has an account row or the caller already
    /// has rows with it. A legacy peer that only wrote to (or was written by)
    /// this caller therefore keeps its history readable, while a name that
    /// never appears in any row is still rejected.
    pub async fn conversation(&self, user_id: &str, peer: &str) -> Result<Vec<Message>, ApiError> {
        if peer == user_id {
            return Err(ApiError::InvalidRequest(
                "peer must differ from self".to_string(),
            ));
        }
        let messages = self.store.conversation(user_id, peer).await?;
        if messages.is_empty() && self.store.account(peer).await?.is_none() {
            return Err(ApiError::InvalidRequest("unknown peer".to_string()));
        }
        Ok(messages)
    }

    /// Every stored message, oldest first (diagnostics and tests).
    pub async fn messages(&self) -> Result<Vec<Message>, ApiError> {
        Ok(self.store.messages().await?)
    }

    /// The stored image of one message, when the caller is a participant.
    ///
    /// A message that does not exist, a caller who is neither sender nor
    /// recipient, and a message with no image all return `None`, so the route
    /// cannot be used to probe which message ids exist.
    pub async fn message_image(
        &self,
        user_id: &str,
        message_id: &str,
    ) -> Result<Option<crate::store::StoredMessageImage>, ApiError> {
        let Some(message) = self.store.message(message_id).await? else {
            return Ok(None);
        };
        if message.sender_id != user_id && message.recipient_id != user_id {
            return Ok(None);
        }
        Ok(self.store.message_image(message_id).await?)
    }

    /// The stored ordinary file of one message, when the caller is a
    /// participant.
    ///
    /// The same participation rule as [`Self::message_image`]: a missing message,
    /// a non-participant and a message without a file all return `None`, so the
    /// route cannot probe which message ids exist.
    pub async fn message_file(
        &self,
        user_id: &str,
        message_id: &str,
    ) -> Result<Option<crate::store::StoredMessageFile>, ApiError> {
        let Some(message) = self.store.message(message_id).await? else {
            return Ok(None);
        };
        if message.sender_id != user_id && message.recipient_id != user_id {
            return Ok(None);
        }
        Ok(self.store.message_file(message_id).await?)
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound { entity } => ApiError::NotFound(format!("{entity} not found")),
            StoreError::IdempotencyConflict => ApiError::Conflict(
                "client_message_id already used with different content".to_string(),
            ),
            StoreError::SessionCapacity { max } => ApiError::CapacityExceeded(format!(
                "session capacity of {max} reached; retry after sessions expire"
            )),
            StoreError::MessageCapacity { max } => ApiError::CapacityExceeded(format!(
                "message capacity of {max} reached; server will not evict silently"
            )),
            StoreError::ForeignKeyViolation(ref detail) => {
                // A foreign key violation means the server wrote a row that
                // references an account the store does not know. That is a
                // programming error, not a client mistake: it stays a 500,
                // but the log line says what happened instead of hiding it
                // behind a generic backend failure.
                tracing::error!(error = %error, detail = %detail, "durable store foreign key violation");
                ApiError::Internal
            }
            StoreError::CredentialLength { .. }
            | StoreError::OpaqueDwordRange { .. }
            | StoreError::Backend(_) => {
                // The message is a backend/SQLite diagnostic and never carries
                // credential bytes; the client only sees `internal`.
                tracing::error!(error = %error, "durable store failure");
                ApiError::Internal
            }
            StoreError::ImageTooLarge { max, actual } => {
                tracing::error!(max, actual, "an accepted image exceeded the store bound");
                ApiError::CapacityExceeded(format!(
                    "image of {actual} bytes exceeds the {max}-byte limit"
                ))
            }
            StoreError::InvalidImageContentType => {
                tracing::error!("an invalid image media type reached the store");
                ApiError::Internal
            }
            StoreError::ImageUnavailable => {
                // The row exists but its bytes cannot be read. This is a
                // deployment fault (a lost or replaced file); it is reported as
                // a server failure rather than pretending the image is absent.
                tracing::error!("a referenced image file is missing or unreadable");
                ApiError::Internal
            }
            StoreError::FileTooLarge { max, actual } => {
                tracing::error!(max, actual, "an accepted file exceeded the store bound");
                ApiError::CapacityExceeded(format!(
                    "file of {actual} bytes exceeds the {max}-byte limit"
                ))
            }
            StoreError::InvalidFileName => {
                tracing::error!("an invalid file name reached the store");
                ApiError::Internal
            }
            StoreError::FileUnavailable => {
                // As for images: a committed row whose bytes cannot be read is a
                // deployment fault, never a 404 that hides it.
                tracing::error!("a referenced file is missing or unreadable");
                ApiError::Internal
            }
            StoreError::LegacyAccountInUse => ApiError::Conflict(
                "this RTX account is already bound to another web account".to_string(),
            ),
            StoreError::ContactReadOnly => ApiError::Conflict(
                "this contact comes from RTX and cannot be edited here".to_string(),
            ),
            StoreError::InvalidLegacyConfig(_) => {
                // Only reachable through `set_legacy_config` called directly;
                // the HTTP path validates first and maps this to 400 there.
                tracing::error!(error = %error, "invalid legacy configuration accepted");
                ApiError::Internal
            }
            StoreError::DirectoryPageTooLarge { max } => {
                ApiError::InvalidRequest(format!("directory page exceeds the {max}-row limit"))
            }
            StoreError::InvalidDirectoryQuery => {
                ApiError::InvalidRequest("directory query is not acceptable".to_string())
            }
            StoreError::InvalidDirectorySnapshot(reason) => {
                // A caller handed the store a snapshot the parser would never
                // produce: a programming error, not a client mistake.
                tracing::error!(reason, "an invalid directory snapshot reached the store");
                ApiError::Internal
            }
            StoreError::DevMockDatabaseOwnership(_) => {
                tracing::error!(error = %error, "refused a schema that the dev mock does not own");
                ApiError::Internal
            }
        }
    }
}
