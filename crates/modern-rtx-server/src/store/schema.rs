//! Durable-store schema metadata.
//!
//! The schema itself is no longer duplicated here as Rust string constants.
//! `migrations/0001_init.sql` is the single source of truth, because a copy in
//! Rust and a copy in the migration could silently disagree while only one of
//! them is ever executed. `sqlx::migrate!("./migrations")` embeds the files into
//! the binary and records each applied version, checksum and outcome in
//! `_sqlx_migrations`.
//!
//! This module keeps the version the code is written against, plus the rules a
//! new migration must follow.

/// Schema version the code expects.
///
/// Must equal the highest `NNNN` prefix in `migrations/`. Migration files are
/// applied in ascending order and are never edited after being applied: a
/// change is a new `0002_<description>.sql` file.
pub const SCHEMA_VERSION: u32 = 15;

/// Directory, relative to this crate, that `sqlx::migrate!` embeds.
pub const MIGRATIONS_DIR: &str = "./migrations";
