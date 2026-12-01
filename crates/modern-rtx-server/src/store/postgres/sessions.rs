use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, PaginatorTrait, QueryFilter,
    Set, TransactionTrait,
};
use time::OffsetDateTime;

use super::super::{AccountLogout, SessionRecord, StoreError, TokenDigest};
use super::entities::{account, session};
use super::{PostgresStore, backend};

impl PostgresStore {
    async fn lock_sessions(&self) -> Result<DatabaseTransaction, StoreError> {
        let tx = self.db.begin().await.map_err(backend)?;
        tx.execute_unprepared("LOCK TABLE sessions IN SHARE ROW EXCLUSIVE MODE")
            .await
            .map_err(backend)?;
        Ok(tx)
    }

    pub async fn create_session(
        &self,
        token: TokenDigest,
        user_id: &str,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
        max_sessions: usize,
        provisional: bool,
    ) -> Result<SessionRecord, StoreError> {
        let tx = self.lock_sessions().await?;
        purge(&tx, now).await?;
        if session::Entity::find().count(&tx).await.map_err(backend)? >= max_sessions as u64 {
            return Err(StoreError::SessionCapacity { max: max_sessions });
        }
        if account::Entity::find_by_id(user_id)
            .one(&tx)
            .await
            .map_err(backend)?
            .is_none()
        {
            return Err(StoreError::NotFound { entity: "account" });
        }
        let result = session::Entity::insert(session::ActiveModel {
            token_digest: Set(token.to_hex()),
            account_id: Set(user_id.into()),
            created_at: Set(now),
            expires_at: Set(floor_microsecond(expires_at)),
            provisional: Set(provisional),
        })
        .exec_with_returning(&tx)
        .await
        .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        Ok(record(result))
    }

    pub async fn session(&self, token: &TokenDigest) -> Result<Option<SessionRecord>, StoreError> {
        Ok(session::Entity::find_by_id(token.to_hex())
            .one(&self.db)
            .await
            .map_err(backend)?
            .map(record))
    }

    pub async fn session_exists_for_user(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        Ok(session::Entity::find()
            .filter(session::Column::AccountId.eq(user_id))
            .filter(session::Column::ExpiresAt.gt(floor_microsecond(now)))
            .one(&self.db)
            .await
            .map_err(backend)?
            .is_some())
    }

    pub async fn delete_session(&self, token: &TokenDigest) -> Result<bool, StoreError> {
        Ok(session::Entity::delete_by_id(token.to_hex())
            .exec(&self.db)
            .await
            .map_err(backend)?
            .rows_affected
            != 0)
    }

    pub async fn logout_account(
        &self,
        user_id: &str,
        cutoff: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<AccountLogout, StoreError> {
        let tx = self.lock_sessions().await?;
        let deleted = session::Entity::delete_many()
            .filter(session::Column::AccountId.eq(user_id))
            .filter(session::Column::CreatedAt.lte(floor_microsecond(cutoff)))
            .exec(&tx)
            .await
            .map_err(backend)?;
        let suppressed = session::Entity::find()
            .filter(session::Column::AccountId.eq(user_id))
            .filter(session::Column::Provisional.eq(false))
            .filter(session::Column::ExpiresAt.gt(floor_microsecond(now)))
            .one(&tx)
            .await
            .map_err(backend)?
            .is_none();
        if suppressed && set_suppressed(&tx, user_id, now, true).await? == 0 {
            return Err(StoreError::NotFound { entity: "account" });
        }
        tx.commit().await.map_err(backend)?;
        Ok(AccountLogout {
            revoked_sessions: deleted.rows_affected as usize,
            suppressed,
        })
    }

    pub async fn is_session_suppressed(&self, user_id: &str) -> Result<bool, StoreError> {
        Ok(account::Entity::find_by_id(user_id)
            .one(&self.db)
            .await
            .map_err(backend)?
            .is_some_and(|row| row.session_suppressed))
    }

    pub async fn clear_session_suppressed(
        &self,
        user_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        set_suppressed(&self.db, user_id, now, false).await?;
        Ok(())
    }

    pub async fn consume_provisional_session(
        &self,
        token: &TokenDigest,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let tx = self.lock_sessions().await?;
        let Some(row) = session::Entity::find_by_id(token.to_hex())
            .filter(session::Column::ExpiresAt.gt(floor_microsecond(now)))
            .one(&tx)
            .await
            .map_err(backend)?
        else {
            return Ok(false);
        };
        if row.provisional {
            session::Entity::update_many()
                .filter(session::Column::TokenDigest.eq(row.token_digest))
                .col_expr(session::Column::Provisional, Expr::value(false))
                .exec(&tx)
                .await
                .map_err(backend)?;
        }
        set_suppressed(&tx, &row.account_id, now, false).await?;
        tx.commit().await.map_err(backend)?;
        Ok(true)
    }

    pub async fn purge_expired(&self, now: OffsetDateTime) -> Result<usize, StoreError> {
        purge(&self.db, now).await
    }

    pub async fn session_count(&self) -> Result<usize, StoreError> {
        Ok(session::Entity::find()
            .count(&self.db)
            .await
            .map_err(backend)? as usize)
    }
}

async fn set_suppressed(
    db: &impl ConnectionTrait,
    user_id: &str,
    now: OffsetDateTime,
    suppressed: bool,
) -> Result<u64, StoreError> {
    Ok(account::Entity::update_many()
        .filter(account::Column::Id.eq(user_id))
        .col_expr(account::Column::SessionSuppressed, Expr::value(suppressed))
        .col_expr(account::Column::UpdatedAt, Expr::value(now))
        .exec(db)
        .await
        .map_err(backend)?
        .rows_affected)
}

async fn purge(db: &impl ConnectionTrait, now: OffsetDateTime) -> Result<usize, StoreError> {
    Ok(session::Entity::delete_many()
        .filter(session::Column::ExpiresAt.lte(floor_microsecond(now)))
        .exec(db)
        .await
        .map_err(backend)?
        .rows_affected as usize)
}

fn floor_microsecond(value: OffsetDateTime) -> OffsetDateTime {
    value - time::Duration::nanoseconds(i64::from(value.nanosecond() % 1_000))
}

fn record(row: session::Model) -> SessionRecord {
    SessionRecord {
        user_id: row.account_id,
        created_at: row.created_at,
        expires_at: row.expires_at,
        provisional: row.provisional,
    }
}
