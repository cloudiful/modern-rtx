use std::path::Path;

use sea_orm::{ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend};
use sea_orm_migration::MigratorTrait;

use super::StoreError;

mod attachments;
mod contacts;
mod conversations;
mod directory;
mod directory_entities;
mod directory_queries;
mod entities;
mod identity;
mod legacy;
mod m20261130_103559_initial;
mod messages;
mod ownership;
mod peers;
mod sessions;
mod store_impl;

pub struct PostgresStore {
    db: DatabaseConnection,
    attachments: Option<attachments::AttachmentStorage>,
}

impl PostgresStore {
    /// Locks the `messages` table for the rest of the transaction.
    ///
    /// This is the one coarse lock that every path which creates or removes a
    /// reference to a message row takes, and it is always taken **first**: the
    /// message insert, the attachment save and the conversation deletion all
    /// begin with it, so no two of them can hold a lock the other needs and no
    /// deadlock can arise from an opposite lock order.
    ///
    /// `SHARE ROW EXCLUSIVE` conflicts with itself, so two of those paths
    /// serialise against each other instead of interleaving.
    pub(super) async fn lock_messages(tx: &DatabaseTransaction) -> Result<(), StoreError> {
        tx.execute_unprepared("LOCK TABLE messages IN SHARE ROW EXCLUSIVE MODE")
            .await
            .map_err(backend)?;
        Ok(())
    }

    /// Wraps a PostgreSQL connection without attachment storage.
    ///
    /// Attachment bytes live on the filesystem, so a store that is asked to
    /// persist an image or a file without an attachment root refuses the write
    /// instead of pretending the bytes were stored.
    pub fn from_connection(db: DatabaseConnection) -> Result<Self, StoreError> {
        ensure_postgres(&db)?;
        Ok(Self {
            db,
            attachments: None,
        })
    }

    /// Wraps a PostgreSQL connection and opens the attachment directories
    /// below `root`.
    ///
    /// The image and file bytes are stored on the filesystem; PostgreSQL holds
    /// their metadata and their association to the message. `root` is created
    /// when it does not exist.
    pub async fn from_connection_with_attachments(
        db: DatabaseConnection,
        root: &Path,
    ) -> Result<Self, StoreError> {
        ensure_postgres(&db)?;
        let attachments = attachments::AttachmentStorage::open(root).await?;
        tracing::info!(
            images = %attachments.images.root().display(),
            files = %attachments.files.root().display(),
            "opening the durable attachment store"
        );
        Ok(Self {
            db,
            attachments: Some(attachments),
        })
    }
}

fn backend(_: sea_orm::DbErr) -> StoreError {
    StoreError::Backend("PostgreSQL store operation failed".into())
}

fn ensure_postgres(db: &DatabaseConnection) -> Result<(), StoreError> {
    if db.get_database_backend() != DbBackend::Postgres {
        return Err(StoreError::Backend("PostgreSQL is required".into()));
    }
    Ok(())
}

struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn sea_orm_migration::MigrationTrait>> {
        vec![Box::new(m20261130_103559_initial::Migration)]
    }
}

pub async fn migrate(db: &DatabaseConnection) -> Result<(), StoreError> {
    ensure_postgres(db)?;
    Migrator::up(db, None)
        .await
        .map_err(|_| StoreError::Backend("PostgreSQL migration failed".into()))
}

pub use ownership::{
    DEV_MOCK_SCHEMA_MARKER, claim_dev_mock_schema, ensure_not_dev_mock, read_owner,
};
