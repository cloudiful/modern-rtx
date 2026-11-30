use sea_orm::sea_query::{Condition, Expr, Order};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Select};

use super::super::{
    DirectoryEntryRecord, StoreError, validate_directory_page, validate_directory_query,
};
use super::directory_entities::{member, membership};
use super::{PostgresStore, backend};

impl PostgresStore {
    pub async fn directory_entries(
        &self,
        user_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError> {
        validate_directory_page(limit)?;
        self.directory_page(
            member::Entity::find().filter(member::Column::AccountId.eq(user_id)),
            offset,
            limit,
        )
        .await
    }

    pub async fn search_directory(
        &self,
        user_id: &str,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError> {
        validate_directory_query(query)?;
        validate_directory_page(limit)?;
        if query.is_empty() {
            return Ok(Vec::new());
        }
        let pattern = format!(
            "%{}%",
            query
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let filter = Condition::any()
            .add(Expr::cust_with_values(
                "account_name COLLATE \"C\" ILIKE $1",
                [pattern.clone()],
            ))
            .add(Expr::cust_with_values(
                "display_name COLLATE \"C\" ILIKE $1",
                [pattern],
            ));
        self.directory_page(
            member::Entity::find()
                .filter(member::Column::AccountId.eq(user_id))
                .filter(filter),
            offset,
            limit,
        )
        .await
    }

    async fn directory_page(
        &self,
        query: Select<member::Entity>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DirectoryEntryRecord>, StoreError> {
        query
            .order_by(Expr::cust("account_name COLLATE \"C\""), Order::Asc)
            .order_by_asc(member::Column::Uin)
            .offset((offset as u64).min(i64::MAX as u64))
            .limit(limit as u64)
            .all(&self.db)
            .await
            .map_err(backend)?
            .into_iter()
            .map(|row| {
                Ok(DirectoryEntryRecord {
                    uin: u32::try_from(row.uin).map_err(|_| {
                        StoreError::Backend("invalid PostgreSQL directory UIN".into())
                    })?,
                    account: row.account_name,
                    display_name: row.display_name,
                })
            })
            .collect()
    }

    pub async fn directory_departments(
        &self,
        user_id: &str,
        uin: u32,
    ) -> Result<Vec<String>, StoreError> {
        let rows = membership::Entity::find()
            .filter(membership::Column::AccountId.eq(user_id))
            .filter(membership::Column::Uin.eq(i64::from(uin)))
            .order_by_asc(membership::Column::Position)
            .all(&self.db)
            .await
            .map_err(backend)?;
        if rows.is_empty() {
            return Err(StoreError::NotFound {
                entity: "directory member",
            });
        }
        Ok(rows.into_iter().map(|row| row.department_id).collect())
    }
}
