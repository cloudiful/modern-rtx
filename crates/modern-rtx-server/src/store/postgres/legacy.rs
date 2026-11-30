use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    AccessMode, ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, IsolationLevel,
    QueryFilter, Set, TransactionTrait,
};
use time::OffsetDateTime;

use super::super::{LegacyBinding, LegacyConfig, StoreError};
use super::entities::{account, legacy_config as config};
use super::{PostgresStore, backend};

impl PostgresStore {
    async fn lock_configs(&self) -> Result<DatabaseTransaction, StoreError> {
        let tx = self.db.begin().await.map_err(backend)?;
        tx.execute_unprepared("LOCK TABLE legacy_config IN SHARE ROW EXCLUSIVE MODE")
            .await
            .map_err(backend)?;
        Ok(tx)
    }

    pub async fn legacy_binding(&self, user_id: &str) -> Result<Option<LegacyBinding>, StoreError> {
        load_binding(&self.db, user_id).await
    }

    pub async fn set_legacy_binding(
        &self,
        user_id: &str,
        binding: LegacyBinding,
    ) -> Result<(), StoreError> {
        write_binding(&self.db, user_id, binding).await
    }

    pub async fn clear_legacy_binding(&self, user_id: &str) -> Result<bool, StoreError> {
        clear_binding(&self.db, user_id).await
    }

    pub async fn legacy_config(&self, user_id: &str) -> Result<Option<LegacyConfig>, StoreError> {
        load_config(&self.db, user_id).await
    }

    pub async fn legacy_binding_and_config(
        &self,
        user_id: &str,
    ) -> Result<Option<(LegacyConfig, Option<LegacyBinding>)>, StoreError> {
        let tx = self
            .db
            .begin_with_config(
                Some(IsolationLevel::RepeatableRead),
                Some(AccessMode::ReadOnly),
            )
            .await
            .map_err(backend)?;
        let Some(config) = load_config(&tx, user_id).await? else {
            return Ok(None);
        };
        let binding = load_binding(&tx, user_id).await?;
        tx.commit().await.map_err(backend)?;
        Ok(Some((config, binding)))
    }

    pub async fn legacy_config_owner(
        &self,
        rtx_account: &str,
    ) -> Result<Option<String>, StoreError> {
        owner(&self.db, rtx_account).await
    }

    pub async fn set_legacy_config(
        &self,
        user_id: &str,
        config: LegacyConfig,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        LegacyConfig::validate(&config.rtx_host, config.rtx_port, &config.rtx_account)?;
        let tx = self.lock_configs().await?;
        write_config(&tx, user_id, config, now).await?;
        tx.commit().await.map_err(backend)
    }

    pub async fn delete_legacy_config(&self, user_id: &str) -> Result<bool, StoreError> {
        delete_config(&self.db, user_id).await
    }

    pub async fn bind_legacy(
        &self,
        user_id: &str,
        binding: LegacyBinding,
        config: LegacyConfig,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        LegacyConfig::validate(&config.rtx_host, config.rtx_port, &config.rtx_account)?;
        let tx = self.lock_configs().await?;
        write_config(&tx, user_id, config, now).await?;
        write_binding(&tx, user_id, binding).await?;
        tx.commit().await.map_err(backend)
    }

    pub async fn unbind_legacy(&self, user_id: &str) -> Result<bool, StoreError> {
        let tx = self.lock_configs().await?;
        let config = delete_config(&tx, user_id).await?;
        let binding = clear_binding(&tx, user_id).await?;
        tx.commit().await.map_err(backend)?;
        Ok(config || binding)
    }
}

async fn load_binding(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<LegacyBinding>, StoreError> {
    let Some(row) = account::Entity::find_by_id(user_id)
        .one(db)
        .await
        .map_err(backend)?
    else {
        return Ok(None);
    };
    row.credential_primary
        .as_deref()
        .map(|bytes| {
            LegacyBinding::from_blobs(
                bytes,
                row.credential_secondary.as_deref(),
                row.legacy_opaque_dword,
            )
        })
        .transpose()
}

async fn write_binding(
    db: &impl ConnectionTrait,
    user_id: &str,
    binding: LegacyBinding,
) -> Result<(), StoreError> {
    let result = account::Entity::update_many()
        .filter(account::Column::Id.eq(user_id))
        .col_expr(
            account::Column::CredentialPrimary,
            Expr::value(binding.primary().to_vec()),
        )
        .col_expr(
            account::Column::CredentialSecondary,
            Expr::value(binding.secondary().map(|b| b.to_vec())),
        )
        .col_expr(
            account::Column::LegacyOpaqueDword,
            Expr::value(binding.opaque_dword().map(i64::from)),
        )
        .exec(db)
        .await
        .map_err(backend)?;
    if result.rows_affected == 0 {
        return Err(StoreError::NotFound { entity: "account" });
    }
    Ok(())
}

async fn clear_binding(db: &impl ConnectionTrait, user_id: &str) -> Result<bool, StoreError> {
    Ok(account::Entity::update_many()
        .filter(account::Column::Id.eq(user_id))
        .filter(account::Column::CredentialPrimary.is_not_null())
        .col_expr(
            account::Column::CredentialPrimary,
            Expr::value(None::<Vec<u8>>),
        )
        .col_expr(
            account::Column::CredentialSecondary,
            Expr::value(None::<Vec<u8>>),
        )
        .col_expr(account::Column::LegacyOpaqueDword, Expr::value(None::<i64>))
        .exec(db)
        .await
        .map_err(backend)?
        .rows_affected
        != 0)
}

async fn load_config(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<LegacyConfig>, StoreError> {
    config::Entity::find_by_id(user_id)
        .one(db)
        .await
        .map_err(backend)?
        .map(|row| {
            Ok(LegacyConfig {
                rtx_host: row.rtx_host,
                rtx_account: row.rtx_account,
                rtx_port: u16::try_from(row.rtx_port)
                    .map_err(|_| StoreError::Backend("invalid PostgreSQL RTX port".into()))?,
            })
        })
        .transpose()
}

async fn owner(db: &impl ConnectionTrait, rtx_account: &str) -> Result<Option<String>, StoreError> {
    Ok(config::Entity::find()
        .filter(config::Column::RtxAccount.eq(rtx_account))
        .one(db)
        .await
        .map_err(backend)?
        .map(|row| row.account_id))
}

async fn write_config(
    db: &impl ConnectionTrait,
    user_id: &str,
    config: LegacyConfig,
    now: OffsetDateTime,
) -> Result<(), StoreError> {
    if account::Entity::find_by_id(user_id)
        .one(db)
        .await
        .map_err(backend)?
        .is_none()
    {
        return Err(StoreError::NotFound { entity: "account" });
    }
    if owner(db, &config.rtx_account)
        .await?
        .is_some_and(|owner| owner != user_id)
    {
        return Err(StoreError::LegacyAccountInUse);
    }
    config::Entity::insert(config::ActiveModel {
        account_id: Set(user_id.into()),
        rtx_host: Set(config.rtx_host),
        rtx_port: Set(i32::from(config.rtx_port)),
        rtx_account: Set(config.rtx_account),
        created_at: Set(now),
        updated_at: Set(now),
    })
    .on_conflict(
        OnConflict::column(config::Column::AccountId)
            .update_columns([
                config::Column::RtxHost,
                config::Column::RtxPort,
                config::Column::RtxAccount,
                config::Column::UpdatedAt,
            ])
            .to_owned(),
    )
    .exec_without_returning(db)
    .await
    .map_err(backend)?;
    Ok(())
}

async fn delete_config(db: &impl ConnectionTrait, user_id: &str) -> Result<bool, StoreError> {
    Ok(config::Entity::delete_by_id(user_id)
        .exec(db)
        .await
        .map_err(backend)?
        .rows_affected
        != 0)
}
