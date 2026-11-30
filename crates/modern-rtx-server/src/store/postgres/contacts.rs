use sea_orm::sea_query::{Expr, ExprTrait, OnConflict};
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect, Set, TransactionTrait,
};
use time::OffsetDateTime;

use super::super::{ContactRecord, ContactSource, StoreError};
use super::entities::{account, contact, legacy_peer as peer};
use super::{PostgresStore, backend};

impl PostgresStore {
    pub async fn upsert_contact(
        &self,
        user_id: &str,
        peer_id: &str,
        alias: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        for (id, entity) in [(user_id, "account"), (peer_id, "contact peer")] {
            if account::Entity::find_by_id(id)
                .one(&self.db)
                .await
                .map_err(backend)?
                .is_none()
            {
                return Err(StoreError::NotFound { entity });
            }
        }
        if user_id == peer_id {
            return Err(StoreError::Backend(
                "contact cannot reference its owner".into(),
            ));
        }
        contact::Entity::insert(contact::ActiveModel {
            account_id: Set(user_id.into()),
            peer_id: Set(peer_id.into()),
            alias: Set(alias.map(str::to_owned)),
            created_at: Set(now),
            updated_at: Set(now),
        })
        .on_conflict(
            OnConflict::columns([contact::Column::AccountId, contact::Column::PeerId])
                .update_columns([contact::Column::Alias, contact::Column::UpdatedAt])
                .to_owned(),
        )
        .exec_without_returning(&self.db)
        .await
        .map_err(backend)?;
        Ok(())
    }

    pub async fn contacts(&self, user_id: &str) -> Result<Vec<ContactRecord>, StoreError> {
        let mut rows = contact::Entity::find()
            .filter(contact::Column::AccountId.eq(user_id))
            .all(&self.db)
            .await
            .map_err(backend)?;
        rows.sort_unstable_by(|a, b| a.peer_id.cmp(&b.peer_id));
        Ok(rows
            .into_iter()
            .map(|row| ContactRecord {
                peer_id: row.peer_id,
                alias: row.alias,
                remark: None,
                source: ContactSource::Manual,
                updated_at: row.updated_at,
            })
            .collect())
    }

    pub async fn add_manual_contact(
        &self,
        account_id: &str,
        peer_id: &str,
        remark: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<ContactRecord, StoreError> {
        let tx = self.db.begin().await.map_err(backend)?;
        if account::Entity::find_by_id(account_id)
            .one(&tx)
            .await
            .map_err(backend)?
            .is_none()
        {
            return Err(StoreError::NotFound { entity: "account" });
        }
        peer::Entity::insert(peer::ActiveModel {
            account_id: Set(account_id.into()),
            rtx_wire_id: Set(peer_id.into()),
            display_name: Set(None),
            online: Set(false),
            source: Set(ContactSource::Manual.as_str().into()),
            remark: Set(remark.map(str::to_owned)),
            updated_at: Set(now),
        })
        .on_conflict(
            OnConflict::columns([peer::Column::AccountId, peer::Column::RtxWireId])
                .update_columns([peer::Column::Remark, peer::Column::UpdatedAt])
                .action_and_where(
                    Expr::col((peer::Entity, peer::Column::Source))
                        .eq(ContactSource::Manual.as_str()),
                )
                .to_owned(),
        )
        .exec_without_returning(&tx)
        .await
        .map_err(backend)?;
        let row = load_contact(&tx, account_id, peer_id).await?;
        let result = peer_record(row)?;
        tx.commit().await.map_err(backend)?;
        Ok(result)
    }

    pub async fn set_contact_remark(
        &self,
        account_id: &str,
        peer_id: &str,
        remark: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<ContactRecord, StoreError> {
        let tx = self.db.begin().await.map_err(backend)?;
        ensure_manual(&load_contact(&tx, account_id, peer_id).await?)?;
        let row = peer::Entity::update_many()
            .filter(peer::Column::AccountId.eq(account_id))
            .filter(peer::Column::RtxWireId.eq(peer_id))
            .col_expr(peer::Column::Remark, Expr::value(remark.map(str::to_owned)))
            .col_expr(peer::Column::UpdatedAt, Expr::value(now))
            .exec_with_returning(&tx)
            .await
            .map_err(backend)?
            .pop()
            .ok_or(StoreError::NotFound { entity: "contact" })?;
        let result = peer_record(row)?;
        tx.commit().await.map_err(backend)?;
        Ok(result)
    }

    pub async fn delete_contact(
        &self,
        account_id: &str,
        peer_id: &str,
    ) -> Result<bool, StoreError> {
        let tx = self.db.begin().await.map_err(backend)?;
        ensure_manual(&load_contact(&tx, account_id, peer_id).await?)?;
        let result = peer::Entity::delete_by_id((account_id.to_owned(), peer_id.to_owned()))
            .exec(&tx)
            .await
            .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        Ok(result.rows_affected != 0)
    }
}

async fn load_contact(
    tx: &DatabaseTransaction,
    account_id: &str,
    peer_id: &str,
) -> Result<peer::Model, StoreError> {
    peer::Entity::find_by_id((account_id.to_owned(), peer_id.to_owned()))
        .lock_exclusive()
        .one(tx)
        .await
        .map_err(backend)?
        .ok_or(StoreError::NotFound { entity: "contact" })
}

fn ensure_manual(row: &peer::Model) -> Result<(), StoreError> {
    if source(row)? != ContactSource::Manual {
        return Err(StoreError::ContactReadOnly);
    }
    Ok(())
}

fn source(row: &peer::Model) -> Result<ContactSource, StoreError> {
    ContactSource::parse(&row.source)
        .map_err(|_| StoreError::Backend("invalid PostgreSQL contact source".into()))
}

pub(super) fn peer_record(row: peer::Model) -> Result<ContactRecord, StoreError> {
    let source = source(&row)?;
    Ok(ContactRecord {
        peer_id: row.rtx_wire_id,
        alias: row.display_name,
        remark: row.remark,
        source,
        updated_at: row.updated_at,
    })
}
