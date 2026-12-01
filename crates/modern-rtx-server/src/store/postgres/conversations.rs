use sea_orm::sea_query::Condition;
use sea_orm::{
    ColumnTrait, DbBackend, EntityTrait, FromQueryResult, QueryFilter, Statement, TransactionTrait,
};

use super::super::codec::decode_route;
use super::super::{ConversationSummaryRecord, MAX_RECENT_CONVERSATIONS, StoreError, preview_body};
use super::attachments::attachment_keys;
use super::entities::{file, image, message};
use super::{PostgresStore, backend};

#[derive(FromQueryResult)]
struct SummaryRow {
    peer_id: String,
    created_at: time::OffsetDateTime,
    body: String,
    route: String,
    native: bool,
}

impl PostgresStore {
    pub async fn recent_conversations(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationSummaryRecord>, StoreError> {
        let limit = limit.min(MAX_RECENT_CONVERSATIONS);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let query = Statement::from_sql_and_values(
            DbBackend::Postgres,
            include_str!("recent_conversations.sql"),
            [user_id.into(), (limit as i64).into()],
        );
        SummaryRow::find_by_statement(query)
            .all(&self.db)
            .await
            .map_err(backend)?
            .into_iter()
            .map(|row| {
                Ok(ConversationSummaryRecord {
                    peer_id: row.peer_id,
                    last_message_at: row.created_at,
                    last_body: preview_body(&row.body),
                    last_route: decode_route(&row.route)
                        .map_err(|_| StoreError::Backend("invalid stored message route".into()))?,
                    native: row.native,
                })
            })
            .collect()
    }

    pub async fn delete_conversation(
        &self,
        user_id: &str,
        peer_id: &str,
    ) -> Result<usize, StoreError> {
        let tx = self.db.begin().await.map_err(backend)?;
        PostgresStore::lock_messages(&tx).await?;
        let participants = Condition::any()
            .add(
                Condition::all()
                    .add(message::Column::SenderId.eq(user_id))
                    .add(message::Column::RecipientId.eq(peer_id)),
            )
            .add(
                Condition::all()
                    .add(message::Column::SenderId.eq(peer_id))
                    .add(message::Column::RecipientId.eq(user_id)),
            );
        let rows = message::Entity::delete_many()
            .filter(participants)
            .exec_with_returning(&tx)
            .await
            .map_err(backend)?;
        // The attachment rows go with the messages, and their files go with
        // the rows. The keys are collected before the rows are deleted, so no
        // file of a surviving message can be removed.
        let mut image_keys = Vec::new();
        let mut file_keys = Vec::new();
        for batch in rows.chunks(500) {
            let ids: Vec<String> = batch.iter().map(|row| row.id.clone()).collect();
            let (images, files) = attachment_keys(&tx, &ids).await?;
            image_keys.extend(images);
            file_keys.extend(files);
            image::Entity::delete_many()
                .filter(image::Column::MessageId.is_in(ids.clone()))
                .exec(&tx)
                .await
                .map_err(backend)?;
            file::Entity::delete_many()
                .filter(file::Column::MessageId.is_in(ids))
                .exec(&tx)
                .await
                .map_err(backend)?;
        }
        tx.commit().await.map_err(backend)?;
        // The rows are gone, so a failed removal leaves an unreferenced file
        // rather than a reference without bytes.
        self.remove_attachment_files(&image_keys, &file_keys).await;
        Ok(rows.len())
    }
}
