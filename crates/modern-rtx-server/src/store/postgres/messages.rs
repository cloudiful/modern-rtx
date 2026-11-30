use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, Set,
    TransactionTrait,
};

use super::super::codec::{decode_outcome, decode_route, encode_outcome, encode_route};
use super::super::{
    GatewayOutcome, Message, NewMessage, NewMessageAttachment, StoreError, conversation_key,
    stored_message, validate_file_size, validate_image_content_type, validate_image_size,
    validate_stored_file_name,
};
use super::{PostgresStore, backend, entities::message};

impl PostgresStore {
    pub async fn insert_message(
        &self,
        input: NewMessage<'_>,
        max_messages: usize,
    ) -> Result<Message, StoreError> {
        let tx = self.db.begin().await.map_err(backend)?;
        PostgresStore::lock_messages(&tx).await?;
        if let Some(old) = by_client(&tx, input.sender_id, input.client_message_id).await? {
            // The idempotency rule of a plain insert compares the recipient and
            // the body only, exactly as the store contract and the SQLite
            // backend do. The attachment's kind and presence are compared by
            // the attachment-carrying insert, which is the only path that
            // stores them.
            if old.body != input.body || old.recipient_id != input.recipient_id {
                return Err(StoreError::IdempotencyConflict);
            }
            tx.commit().await.map_err(backend)?;
            return Ok(old);
        }
        if message::Entity::find().count(&tx).await.map_err(backend)? >= max_messages as u64 {
            return Err(StoreError::MessageCapacity { max: max_messages });
        }
        let inserted = message::Entity::insert(message::ActiveModel {
            id: Set(input.message_id.into()),
            conversation_key: Set(conversation_key(input.sender_id, input.recipient_id)),
            sender_id: Set(input.sender_id.into()),
            recipient_id: Set(input.recipient_id.into()),
            client_message_id: Set(input.client_message_id.into()),
            body: Set(input.body.into()),
            route: Set(encode_route(input.route).into()),
            legacy_outcome: Set(encode_outcome(input.gateway_outcome).map(str::to_owned)),
            created_at: Set(input.created_at),
            ..Default::default()
        })
        .on_conflict(
            OnConflict::columns([message::Column::SenderId, message::Column::ClientMessageId])
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(&tx)
        .await
        .map_err(backend)?;
        if inserted == 0 {
            // A writer that does not take the table lock stored the same key
            // between our lookup and our insert. Its row is the accepted one,
            // and the same content rules apply.
            let old = by_client(&tx, input.sender_id, input.client_message_id)
                .await?
                .ok_or_else(|| {
                    StoreError::Backend(
                        "insert conflicted but the stored message is missing".to_string(),
                    )
                })?;
            if old.body != input.body || old.recipient_id != input.recipient_id {
                return Err(StoreError::IdempotencyConflict);
            }
            tx.commit().await.map_err(backend)?;
            return Ok(old);
        }
        let row = message::Entity::find_by_id(input.message_id.to_string())
            .one(&tx)
            .await
            .map_err(backend)?
            .ok_or(StoreError::Backend(
                "the inserted message could not be read back".to_string(),
            ))?;
        let result = record(row)?;
        tx.commit().await.map_err(backend)?;
        Ok(result)
    }

    /// Records a message and its inline attachment as one atomic write.
    ///
    /// A stored row may announce an image or a file only when its bytes were
    /// stored with it, so a failure before the commit was submitted stores
    /// **nothing**. A failure after the commit was submitted has an unknown
    /// outcome and keeps the bytes. The idempotency rule compares the
    /// attachment's kind and presence as well as the body and recipient: the
    /// same `(sender, client_message_id)` with a different kind, or with an
    /// attachment where the stored row has none (or the reverse), is
    /// [`StoreError::IdempotencyConflict`].
    pub async fn insert_message_with_attachment(
        &self,
        input: NewMessage<'_>,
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
        let tx = self.db.begin().await.map_err(backend)?;
        PostgresStore::lock_messages(&tx).await?;
        // Idempotency before capacity, exactly as a plain insert: a retry of an
        // already accepted message succeeds even when the log is full.
        if let Some(old) = by_client(&tx, input.sender_id, input.client_message_id).await? {
            let result = idempotent_with_attachment(old, &input, attachment.as_ref())?;
            tx.commit().await.map_err(backend)?;
            return Ok(result);
        }
        if message::Entity::find().count(&tx).await.map_err(backend)? >= max_messages as u64 {
            return Err(StoreError::MessageCapacity { max: max_messages });
        }
        let inserted = message::Entity::insert(message::ActiveModel {
            id: Set(input.message_id.into()),
            conversation_key: Set(conversation_key(input.sender_id, input.recipient_id)),
            sender_id: Set(input.sender_id.into()),
            recipient_id: Set(input.recipient_id.into()),
            client_message_id: Set(input.client_message_id.into()),
            body: Set(input.body.into()),
            route: Set(encode_route(input.route).into()),
            legacy_outcome: Set(encode_outcome(input.gateway_outcome).map(str::to_owned)),
            created_at: Set(input.created_at),
            ..Default::default()
        })
        .on_conflict(
            OnConflict::columns([message::Column::SenderId, message::Column::ClientMessageId])
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(&tx)
        .await
        .map_err(backend)?;
        if inserted == 0 {
            // A writer that does not take the table lock stored the same key
            // between our lookup and our insert. Rolling back leaves nothing of
            // ours behind, and its row is the accepted one.
            drop(tx);
            let old = by_client(&self.db, input.sender_id, input.client_message_id)
                .await?
                .ok_or_else(|| {
                    StoreError::Backend(
                        "insert conflicted but the stored message is missing".to_string(),
                    )
                })?;
            return idempotent_with_attachment(old, &input, attachment.as_ref());
        }
        let row = message::Entity::find_by_id(input.message_id.to_string())
            .one(&tx)
            .await
            .map_err(backend)?
            .ok_or(StoreError::Backend(
                "the inserted message could not be read back".to_string(),
            ))?;
        let mut result = record(row)?;
        // The bytes are published before the metadata row and claimed before the
        // commit, so a failure before the commit was submitted leaves neither a
        // row nor a file behind. A failure after the commit was submitted
        // leaves an unknown outcome: the row and the idempotency key may
        // exist, and the bytes are kept rather than deleted. Such a write is
        // reconciled by retrying with the same key.
        match attachment.as_ref() {
            Some(NewMessageAttachment::Image(image)) => {
                self.write_image_row(
                    &tx,
                    input.message_id,
                    image.content_type,
                    image.bytes,
                    input.created_at,
                )
                .await?;
                result.image = Some(modern_rtx_protocol::MessageImageInfo {
                    content_type: image.content_type.to_string(),
                    byte_len: u32::try_from(image.bytes.len()).unwrap_or(u32::MAX),
                });
            }
            Some(NewMessageAttachment::File(file)) => {
                self.write_file_row(
                    &tx,
                    input.message_id,
                    file.file_name,
                    file.bytes,
                    input.created_at,
                )
                .await?;
                result.file = Some(modern_rtx_protocol::MessageFileInfo {
                    file_name: file.file_name.to_string(),
                    byte_len: u32::try_from(file.bytes.len()).unwrap_or(u32::MAX),
                });
            }
            None => {}
        }
        self.commit_attachment(tx).await?;
        Ok(result)
    }

    pub async fn find_by_client_id(
        &self,
        sender: &str,
        key: &str,
    ) -> Result<Option<Message>, StoreError> {
        by_client(&self.db, sender, key).await
    }

    pub async fn message_count(&self) -> Result<usize, StoreError> {
        Ok(message::Entity::find()
            .count(&self.db)
            .await
            .map_err(backend)? as usize)
    }

    pub async fn message(&self, id: &str) -> Result<Option<Message>, StoreError> {
        message::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(backend)?
            .map(record)
            .transpose()
    }

    pub async fn record_gateway_outcome(
        &self,
        id: &str,
        outcome: GatewayOutcome,
    ) -> Result<Message, StoreError> {
        let tx = self.db.begin().await.map_err(backend)?;
        message::Entity::update_many()
            .filter(message::Column::Id.eq(id))
            .filter(message::Column::LegacyOutcome.eq("pending"))
            .col_expr(
                message::Column::LegacyOutcome,
                Expr::value(encode_outcome(outcome).map(str::to_owned)),
            )
            .exec(&tx)
            .await
            .map_err(backend)?;
        let result = record(
            message::Entity::find_by_id(id)
                .one(&tx)
                .await
                .map_err(backend)?
                .ok_or(StoreError::NotFound { entity: "message" })?,
        )?;
        tx.commit().await.map_err(backend)?;
        Ok(result)
    }

    pub async fn conversation(&self, user: &str, peer: &str) -> Result<Vec<Message>, StoreError> {
        message::Entity::find()
            .filter(message::Column::ConversationKey.eq(conversation_key(user, peer)))
            .order_by_asc(message::Column::CreatedAt)
            .order_by_asc(message::Column::Id)
            .all(&self.db)
            .await
            .map_err(backend)?
            .into_iter()
            .map(record)
            .collect()
    }

    pub async fn messages(&self) -> Result<Vec<Message>, StoreError> {
        message::Entity::find()
            .order_by_asc(message::Column::CreatedAt)
            .order_by_asc(message::Column::Id)
            .all(&self.db)
            .await
            .map_err(backend)?
            .into_iter()
            .map(record)
            .collect()
    }
}

pub(super) async fn by_client(
    db: &impl ConnectionTrait,
    sender: &str,
    key: &str,
) -> Result<Option<Message>, StoreError> {
    message::Entity::find()
        .filter(message::Column::SenderId.eq(sender))
        .filter(message::Column::ClientMessageId.eq(key))
        .one(db)
        .await
        .map_err(backend)?
        .map(record)
        .transpose()
}

/// The idempotency rule of an attachment-carrying insert: the attachment's
/// kind and presence are part of the content, so an image row, a file row and
/// an attachment-less row never merge.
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
    if matches && existing.recipient_id == message.recipient_id && existing.body == message.body {
        Ok(existing)
    } else {
        Err(StoreError::IdempotencyConflict)
    }
}

fn record(row: message::Model) -> Result<Message, StoreError> {
    let invalid = || StoreError::Backend("invalid PostgreSQL message record".into());
    let mut result = stored_message(&NewMessage {
        message_id: &row.id,
        client_message_id: &row.client_message_id,
        sender_id: &row.sender_id,
        recipient_id: &row.recipient_id,
        body: &row.body,
        created_at: row.created_at,
        route: decode_route(&row.route).map_err(|_| invalid())?,
        gateway_outcome: decode_outcome(row.legacy_outcome.as_deref()).map_err(|_| invalid())?,
    });
    if let Some(content_type) = row.image_content_type {
        result.image = Some(modern_rtx_protocol::MessageImageInfo {
            content_type,
            byte_len: u32::try_from(row.image_byte_len.ok_or_else(invalid)?)
                .map_err(|_| invalid())?,
        });
    }
    if let Some(file_name) = row.file_name {
        result.file = Some(modern_rtx_protocol::MessageFileInfo {
            file_name,
            byte_len: u32::try_from(row.file_byte_len.ok_or_else(invalid)?)
                .map_err(|_| invalid())?,
        });
    }
    Ok(result)
}
