use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set};
use time::OffsetDateTime;

use super::super::{AccountRecord, Realm, StoreError};
use super::{PostgresStore, backend, entities::account};

impl PostgresStore {
    pub async fn upsert_account(
        &self,
        user_id: &str,
        display_name: &str,
        realm: Realm,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let realm = match realm {
            Realm::Rtx => "rtx",
        };
        account::Entity::insert(account::ActiveModel {
            id: Set(user_id.into()),
            username: Set(user_id.into()),
            display_name: Set(display_name.into()),
            realm: Set(realm.into()),
            native_enrolled: Set(false),
            session_suppressed: Set(false),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        })
        .on_conflict(
            OnConflict::column(account::Column::Id)
                .update_columns([
                    account::Column::DisplayName,
                    account::Column::Realm,
                    account::Column::UpdatedAt,
                ])
                .to_owned(),
        )
        .exec_without_returning(&self.db)
        .await
        .map_err(backend)?;
        Ok(())
    }

    pub async fn account(&self, user_id: &str) -> Result<Option<AccountRecord>, StoreError> {
        account::Entity::find_by_id(user_id)
            .one(&self.db)
            .await
            .map_err(backend)?
            .map(record)
            .transpose()
    }

    pub async fn list_accounts(&self) -> Result<Vec<AccountRecord>, StoreError> {
        let mut records = account::Entity::find()
            .order_by_asc(account::Column::Id)
            .all(&self.db)
            .await
            .map_err(backend)?
            .into_iter()
            .map(record)
            .collect::<Result<Vec<_>, _>>()?;
        records.sort_unstable_by(|a, b| a.user_id.cmp(&b.user_id));
        Ok(records)
    }

    pub async fn set_enrolled(&self, user_id: &str, now: OffsetDateTime) -> Result<(), StoreError> {
        self.update_enrollment(user_id, now, true).await
    }

    pub async fn clear_enrolled(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.update_enrollment(user_id, now, false).await
    }

    pub async fn is_enrolled(&self, user_id: &str) -> Result<bool, StoreError> {
        Ok(self
            .account(user_id)
            .await?
            .is_some_and(|row| row.native_enrolled))
    }

    async fn update_enrollment(
        &self,
        user_id: &str,
        now: OffsetDateTime,
        enrolled: bool,
    ) -> Result<(), StoreError> {
        let result = account::Entity::update_many()
            .filter(account::Column::Id.eq(user_id))
            .col_expr(account::Column::NativeEnrolled, Expr::value(enrolled))
            .col_expr(account::Column::UpdatedAt, Expr::value(now))
            .exec(&self.db)
            .await
            .map_err(backend)?;
        if result.rows_affected == 0 {
            return Err(StoreError::NotFound { entity: "account" });
        }
        Ok(())
    }
}

fn record(model: account::Model) -> Result<AccountRecord, StoreError> {
    let realm = match model.realm.as_str() {
        "rtx" => Realm::Rtx,
        _ => {
            return Err(StoreError::Backend(
                "invalid PostgreSQL account realm".into(),
            ));
        }
    };
    Ok(AccountRecord {
        user_id: model.id,
        display_name: model.display_name,
        realm,
        native_enrolled: model.native_enrolled,
    })
}
