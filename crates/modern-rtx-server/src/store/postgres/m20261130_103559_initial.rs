use sea_orm::{DbBackend, EntityName, Schema};
use sea_orm_migration::prelude::*;

use super::directory_entities::{department, member, membership, snapshot, sync_state};
use super::entities::{
    account, contact, file, image, legacy_config, legacy_peer, message, session,
};

#[derive(DeriveMigrationName)]
pub(super) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let schema = Schema::new(DbBackend::Postgres);
        for table in [
            schema.create_table_from_entity(account::Entity),
            schema.create_table_from_entity(session::Entity),
            schema.create_table_from_entity(contact::Entity),
            schema.create_table_from_entity(legacy_peer::Entity),
            schema.create_table_from_entity(legacy_config::Entity),
            schema.create_table_from_entity(message::Entity),
            schema.create_table_from_entity(image::Entity),
            schema.create_table_from_entity(file::Entity),
            schema.create_table_from_entity(snapshot::Entity),
            schema.create_table_from_entity(department::Entity),
            schema.create_table_from_entity(member::Entity),
            schema.create_table_from_entity(membership::Entity),
            schema.create_table_from_entity(sync_state::Entity),
        ] {
            manager.create_table(table).await?;
        }
        manager
            .create_index(
                Index::create()
                    .name("messages_sender_client_id")
                    .table(message::Entity)
                    .col(message::Column::SenderId)
                    .col(message::Column::ClientMessageId)
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("messages_by_conversation")
                    .table(message::Entity)
                    .col(message::Column::ConversationKey)
                    .col(message::Column::CreatedAt)
                    .col(message::Column::Id)
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("sessions_by_expiry")
                    .table(session::Entity)
                    .col(session::Column::ExpiresAt)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [
            sync_state::Entity.table_name(),
            membership::Entity.table_name(),
            member::Entity.table_name(),
            department::Entity.table_name(),
            snapshot::Entity.table_name(),
            file::Entity.table_name(),
            image::Entity.table_name(),
            message::Entity.table_name(),
            legacy_config::Entity.table_name(),
            legacy_peer::Entity.table_name(),
            contact::Entity.table_name(),
            session::Entity.table_name(),
            account::Entity.table_name(),
        ] {
            manager
                .drop_table(Table::drop().table(Alias::new(table)).to_owned())
                .await?;
        }
        Ok(())
    }
}
