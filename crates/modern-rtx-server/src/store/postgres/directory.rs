use modern_rtx_legacy_protocol::DirectorySnapshot;
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    AccessMode, ColumnTrait, DatabaseTransaction, EntityTrait, IsolationLevel, QueryFilter,
    QuerySelect, Set, TransactionTrait,
};
use time::OffsetDateTime;

use super::super::{
    DirectoryFailureCode, DirectoryStatusRecord, DirectorySyncState, StoreError,
    validate_directory_snapshot,
};
use super::directory_entities::{department, member, membership, snapshot, sync_state};
use super::{PostgresStore, backend, entities::account};

impl PostgresStore {
    async fn directory_write(&self, user_id: &str) -> Result<DatabaseTransaction, StoreError> {
        let tx = self.db.begin().await.map_err(backend)?;
        account::Entity::find_by_id(user_id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(backend)?
            .ok_or(StoreError::NotFound { entity: "account" })?;
        Ok(tx)
    }

    pub async fn directory_status(
        &self,
        user_id: &str,
    ) -> Result<Option<DirectoryStatusRecord>, StoreError> {
        let tx = self
            .db
            .begin_with_config(
                Some(IsolationLevel::RepeatableRead),
                Some(AccessMode::ReadOnly),
            )
            .await
            .map_err(backend)?;
        let Some(sync) = sync_state::Entity::find_by_id(user_id)
            .one(&tx)
            .await
            .map_err(backend)?
        else {
            return Ok(None);
        };
        let snap = snapshot::Entity::find_by_id(user_id)
            .one(&tx)
            .await
            .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        let state = DirectorySyncState::parse(&sync.state).map_err(|_| invalid_status())?;
        let failure = sync
            .failure_code
            .as_deref()
            .map(DirectoryFailureCode::parse)
            .transpose()
            .map_err(|_| invalid_status())?;
        let (pro_version, dept_version, member_count, department_count, synced_at) = match snap {
            Some(row) => (
                Some(row.pro_version),
                Some(row.dept_version),
                usize::try_from(row.member_count).map_err(|_| invalid_status())?,
                usize::try_from(row.department_count).map_err(|_| invalid_status())?,
                Some(row.synced_at),
            ),
            None => (None, None, 0, 0, None),
        };
        Ok(Some(DirectoryStatusRecord {
            state,
            failure,
            pro_version,
            dept_version,
            member_count,
            department_count,
            synced_at,
            last_attempt_at: sync.last_attempt_at,
        }))
    }

    pub async fn replace_directory(
        &self,
        user_id: &str,
        data: &DirectorySnapshot,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        validate_directory_snapshot(data)?;
        let tx = self.directory_write(user_id).await?;
        membership::Entity::delete_many()
            .filter(membership::Column::AccountId.eq(user_id))
            .exec(&tx)
            .await
            .map_err(backend)?;
        member::Entity::delete_many()
            .filter(member::Column::AccountId.eq(user_id))
            .exec(&tx)
            .await
            .map_err(backend)?;
        department::Entity::delete_many()
            .filter(department::Column::AccountId.eq(user_id))
            .exec(&tx)
            .await
            .map_err(backend)?;
        snapshot::Entity::delete_by_id(user_id)
            .exec(&tx)
            .await
            .map_err(backend)?;
        snapshot::Entity::insert(snapshot::ActiveModel {
            account_id: Set(user_id.into()),
            pro_version: Set(data.pro_version.clone()),
            dept_version: Set(data.dept_version.clone()),
            member_count: Set(data.members.len() as i32),
            department_count: Set(data.departments.len() as i32),
            synced_at: Set(now),
        })
        .exec_without_returning(&tx)
        .await
        .map_err(backend)?;
        for (chunk, rows) in data.departments.chunks(500).enumerate() {
            department::Entity::insert_many(rows.iter().enumerate().map(|(index, row)| {
                department::ActiveModel {
                    account_id: Set(user_id.into()),
                    department_id: Set(row.id.clone()),
                    version: Set(row.version.clone()),
                    position: Set((chunk * 500 + index) as i32),
                }
            }))
            .exec_without_returning(&tx)
            .await
            .map_err(backend)?;
        }
        for (chunk, rows) in data.members.chunks(500).enumerate() {
            member::Entity::insert_many(rows.iter().enumerate().map(|(index, row)| {
                member::ActiveModel {
                    account_id: Set(user_id.into()),
                    uin: Set(i64::from(row.uin)),
                    account_name: Set(row.nick.clone()),
                    display_name: Set(row.name.clone()),
                    position: Set((chunk * 500 + index) as i32),
                }
            }))
            .exec_without_returning(&tx)
            .await
            .map_err(backend)?;
        }
        let mut rows = Vec::new();
        for row in &data.members {
            for (index, id) in row.departments.iter().enumerate() {
                rows.push(membership::ActiveModel {
                    account_id: Set(user_id.into()),
                    uin: Set(i64::from(row.uin)),
                    department_id: Set(id.clone()),
                    position: Set(index as i32),
                });
            }
        }
        for batch in rows.chunks(500) {
            membership::Entity::insert_many(batch.to_vec())
                .exec_without_returning(&tx)
                .await
                .map_err(backend)?;
        }
        write_status(&tx, user_id, DirectorySyncState::Synced, None, now).await?;
        tx.commit().await.map_err(backend)
    }

    pub async fn record_directory_failure(
        &self,
        user_id: &str,
        code: DirectoryFailureCode,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let tx = self.directory_write(user_id).await?;
        write_status(&tx, user_id, DirectorySyncState::Failed, Some(code), now).await?;
        tx.commit().await.map_err(backend)
    }
}

fn invalid_status() -> StoreError {
    StoreError::Backend("invalid PostgreSQL directory status".into())
}

async fn write_status(
    tx: &DatabaseTransaction,
    user_id: &str,
    state: DirectorySyncState,
    failure: Option<DirectoryFailureCode>,
    now: OffsetDateTime,
) -> Result<(), StoreError> {
    sync_state::Entity::insert(sync_state::ActiveModel {
        account_id: Set(user_id.into()),
        state: Set(state.as_str().into()),
        failure_code: Set(failure.map(|code| code.as_str().to_owned())),
        last_attempt_at: Set(now),
    })
    .on_conflict(
        OnConflict::column(sync_state::Column::AccountId)
            .update_columns([
                sync_state::Column::State,
                sync_state::Column::FailureCode,
                sync_state::Column::LastAttemptAt,
            ])
            .to_owned(),
    )
    .exec_without_returning(tx)
    .await
    .map_err(backend)?;
    Ok(())
}
