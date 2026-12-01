//! Schema ownership markers.
//!
//! The dev mock and the ordinary server share one PostgreSQL database, so the
//! mock must never write into the schema the real application uses and the
//! real application must never write into the mock's synthetic state.
//!
//! The rule is a marker table:
//!
//! * A **fresh** schema (no objects of any kind at all) can be claimed. The
//!   claim is a single transaction that creates the marker table and writes
//!   the marker, so two claimants cannot both win: the loser's insert
//!   conflicts and its read-back sees the winner's marker instead of its own.
//! * A schema that already holds the marker table is accepted only when the
//!   marker is exactly [`DEV_MOCK_SCHEMA_MARKER`]. That is the dev mock's own
//!   schema, so a restart is allowed.
//! * Every other schema is refused. The inspection only reads, so a refused
//!   schema and its data are left exactly as they were.
//!
//! "Fresh" means free of *every* pre-existing object of the namespace, not
//! only free of base tables: a foreign view, sequence, user type or routine
//! is somebody else's data as much as a table is.
//!
//! The ordinary runtime refuses a schema that carries the marker, so the
//! synthetic state of the dev mock stays synthetic.

use sea_orm::sea_query::{
    Alias, ColumnDef, Expr, ExprTrait, InsertStatement, OnConflict, Query, SelectStatement, Table,
    TableCreateStatement,
};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement, TransactionTrait};

use super::backend;
use crate::store::StoreError;

/// The exact ownership marker of a dev-mock schema.
pub const DEV_MOCK_SCHEMA_MARKER: &str = "modern-rtx-dev-mock";

/// The table that records which process owns a schema.
const DEV_MOCK_MARKER_TABLE: &str = "dev_mock_meta";

/// The key of the ownership marker row.
const DEV_MOCK_OWNER_KEY: &str = "owner";

/// The key column of the marker table.
fn key_column() -> Alias {
    Alias::new("key")
}

/// The value column of the marker table.
fn value_column() -> Alias {
    Alias::new("value")
}

/// The declaration of the marker table.
///
/// The table holds one row per marker key. The key is the primary key and
/// both columns are not null, exactly as the hand-written statement used to
/// declare it.
fn marker_table() -> TableCreateStatement {
    let mut key = ColumnDef::new(key_column());
    key.text().not_null().primary_key();
    let mut value = ColumnDef::new(value_column());
    value.text().not_null();
    let mut statement = Table::create();
    statement.table(Alias::new(DEV_MOCK_MARKER_TABLE));
    statement.col(key);
    statement.col(value);
    statement.if_not_exists();
    statement
}

/// The statement that writes the ownership marker.
///
/// A conflicting key is left untouched, so the loser of a claim reads the
/// winner's marker instead of overwriting it.
fn marker_insert() -> InsertStatement {
    let mut insert = Query::insert();
    insert.into_table(Alias::new(DEV_MOCK_MARKER_TABLE));
    insert.columns([key_column(), value_column()]);
    insert.values_panic([DEV_MOCK_OWNER_KEY.into(), DEV_MOCK_SCHEMA_MARKER.into()]);
    insert.on_conflict(OnConflict::column(key_column()).do_nothing().to_owned());
    insert
}

/// The statement that reads the ownership marker.
fn marker_select() -> SelectStatement {
    let mut select = Query::select();
    select.column(value_column());
    select.from(Alias::new(DEV_MOCK_MARKER_TABLE));
    select.and_where(Expr::col(key_column()).eq(DEV_MOCK_OWNER_KEY));
    select
}

/// Reads the ownership marker of the selected schema.
///
/// `Ok(None)` means the schema carries no marker table at all.
pub async fn read_owner(db: &DatabaseConnection) -> Result<Option<String>, StoreError> {
    if !marker_table_exists(db).await? {
        return Ok(None);
    }
    let row = db.query_one(&marker_select()).await.map_err(backend)?;
    match row {
        Some(row) => Ok(Some(row.try_get::<String>("", "value").map_err(|_| {
            StoreError::Backend("invalid dev-mock ownership marker".into())
        })?)),
        None => Ok(None),
    }
}

/// Claims the selected schema for the dev mock.
///
/// # Errors
///
/// [`StoreError::DevMockDatabaseOwnership`] when the schema already holds
/// another database, or when it holds a marker that is not this mock's.
pub async fn claim_dev_mock_schema(db: &DatabaseConnection) -> Result<(), StoreError> {
    if marker_table_exists(db).await? {
        return match read_owner(db).await? {
            Some(marker) if marker == DEV_MOCK_SCHEMA_MARKER => Ok(()),
            _ => Err(StoreError::DevMockDatabaseOwnership(
                "the ownership marker does not match".to_string(),
            )),
        };
    }
    if foreign_objects_exist(db).await? {
        return Err(StoreError::DevMockDatabaseOwnership(
            "the selected schema already holds objects that this mock does not own".to_string(),
        ));
    }
    claim_fresh_schema(db).await
}

/// Refuses a schema that the dev mock owns.
///
/// The ordinary runtime must not write into synthetic state.
pub async fn ensure_not_dev_mock(db: &DatabaseConnection) -> Result<(), StoreError> {
    match read_owner(db).await? {
        Some(marker) if marker == DEV_MOCK_SCHEMA_MARKER => {
            Err(StoreError::DevMockDatabaseOwnership(
                "the selected schema belongs to the dev mock".to_string(),
            ))
        }
        _ => Ok(()),
    }
}

/// The catalogs whose objects belong to a namespace.
///
/// Every entry pairs a catalog with the column that holds the namespace
/// object id. The generic dependency scan alone does not cover every catalog:
/// a text search configuration or a default privilege carries no namespace
/// dependency of its own, so the catalogs are scanned directly as well.
async fn namespace_catalogs(db: &DatabaseConnection) -> Result<Vec<(String, String)>, StoreError> {
    let rows = db
        .query_all_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT c.relname AS catalog, a.attname AS column \
             FROM pg_attribute a \
             JOIN pg_class c ON c.oid = a.attrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = 'pg_catalog' AND c.relkind = 'r' AND c.relname ~ '^pg_' \
             AND a.attnum > 0 AND NOT a.attisdropped \
             AND a.atttypid = 'pg_catalog.oid'::regtype::oid AND a.attname LIKE '%namespace' \
             ORDER BY c.relname, a.attname",
        ))
        .await
        .map_err(backend)?;
    let mut catalogs = Vec::with_capacity(rows.len());
    for row in rows {
        let catalog = row.try_get::<String>("", "catalog").unwrap_or_default();
        let column = row.try_get::<String>("", "column").unwrap_or_default();
        // The names come from the server catalog, but they are interpolated
        // into a statement, so only plain identifiers are used.
        let plain = |name: &str| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        };
        if plain(&catalog) && plain(&column) {
            catalogs.push((catalog, column));
        }
    }
    Ok(catalogs)
}

/// Whether the selected schema holds the marker table.
async fn marker_table_exists(db: &DatabaseConnection) -> Result<bool, StoreError> {
    let row = db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            format!(
                "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
                 WHERE table_schema = current_schema() AND table_name = '{DEV_MOCK_MARKER_TABLE}' \
                 AND table_type = 'BASE TABLE') AS present"
            ),
        ))
        .await
        .map_err(backend)?;
    let present = row
        .and_then(|row| row.try_get::<bool>("", "present").ok())
        .unwrap_or(false);
    Ok(present)
}

/// Whether the selected schema holds any object that this mock does not own.
///
/// The namespace dependency scan covers the relations, the user types and the
/// routines that carry a dependency on their namespace; the catalog scan
/// covers the objects that do not. Both read the selected schema only, so a
/// foreign schema is never touched.
async fn foreign_objects_exist(db: &DatabaseConnection) -> Result<bool, StoreError> {
    let namespace = "(SELECT oid FROM pg_namespace WHERE nspname = current_schema())";
    let mut clauses = vec![format!(
        "EXISTS (SELECT 1 FROM pg_depend d \
         WHERE d.refclassid = 'pg_namespace'::regclass AND d.refobjid = {namespace} \
         AND d.deptype = 'n')"
    )];
    for (catalog, column) in namespace_catalogs(db).await? {
        clauses.push(format!(
            "EXISTS (SELECT 1 FROM {catalog} c WHERE c.{column} = {namespace})"
        ));
    }
    let row = db
        .query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            format!("SELECT {} AS present", clauses.join(" OR ")),
        ))
        .await
        .map_err(backend)?;
    let present = row
        .and_then(|row| row.try_get::<bool>("", "present").ok())
        .unwrap_or(false);
    Ok(present)
}

/// Claims an empty schema in one transaction.
async fn claim_fresh_schema(db: &DatabaseConnection) -> Result<(), StoreError> {
    let tx = db.begin().await.map_err(backend)?;
    tx.execute(&marker_table()).await.map_err(backend)?;
    tx.execute(&marker_insert()).await.map_err(backend)?;
    let row = tx.query_one(&marker_select()).await.map_err(backend)?;
    let value = row
        .and_then(|row| row.try_get::<String>("", "value").ok())
        .ok_or_else(|| {
            StoreError::DevMockDatabaseOwnership(
                "the ownership marker could not be written".to_string(),
            )
        })?;
    if value != DEV_MOCK_SCHEMA_MARKER {
        return Err(StoreError::DevMockDatabaseOwnership(
            "the schema was claimed by another process".to_string(),
        ));
    }
    tx.commit().await.map_err(backend)
}
