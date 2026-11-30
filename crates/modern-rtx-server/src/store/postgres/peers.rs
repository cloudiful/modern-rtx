use sea_orm::sea_query::OnConflict;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, Set};
use time::OffsetDateTime;

use super::super::{ContactRecord, ContactSource, StoreError};
use super::entities::{account, legacy_peer as peer};
use super::{PostgresStore, backend};

impl PostgresStore {
    pub async fn upsert_legacy_peer(
        &self,
        account_id: &str,
        rtx_wire_id: &str,
        alias: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        if account::Entity::find_by_id(account_id)
            .one(&self.db)
            .await
            .map_err(backend)?
            .is_none()
        {
            return Err(StoreError::NotFound { entity: "account" });
        }
        let mut conflict = OnConflict::columns([peer::Column::AccountId, peer::Column::RtxWireId]);
        conflict.update_column(peer::Column::UpdatedAt);
        if alias.is_some() {
            conflict.update_column(peer::Column::DisplayName);
        }
        peer::Entity::insert(peer::ActiveModel {
            account_id: Set(account_id.into()),
            rtx_wire_id: Set(rtx_wire_id.into()),
            display_name: Set(alias.map(str::to_owned)),
            online: Set(false),
            source: Set(ContactSource::Rtx.as_str().into()),
            remark: Set(None),
            updated_at: Set(now),
        })
        .on_conflict(conflict.to_owned())
        .exec_without_returning(&self.db)
        .await
        .map_err(backend)?;
        Ok(())
    }

    pub async fn legacy_peers(&self, account_id: &str) -> Result<Vec<ContactRecord>, StoreError> {
        let mut rows = peer::Entity::find()
            .filter(peer::Column::AccountId.eq(account_id))
            .all(&self.db)
            .await
            .map_err(backend)?;
        rows.sort_unstable_by(|a, b| a.rtx_wire_id.cmp(&b.rtx_wire_id));
        rows.into_iter()
            .map(|row| {
                Ok(ContactRecord {
                    peer_id: row.rtx_wire_id,
                    alias: row.display_name,
                    remark: row.remark,
                    source: ContactSource::parse(&row.source).map_err(|_| {
                        StoreError::Backend("invalid PostgreSQL contact source".into())
                    })?,
                    updated_at: row.updated_at,
                })
            })
            .collect()
    }
}
