-- modern-rtx durable store, schema version 1.
--
-- Applied by `sqlx::migrate!("./migrations")` from `store/sqlite.rs`. sqlx
-- records the version, checksum and outcome in `_sqlx_migrations`, so this file
-- needs no `schema_version` table of its own: the migrations table *is* the
-- version record, and editing an applied file is detected as a checksum
-- mismatch instead of being silently ignored.
--
-- Connection PRAGMAs are set through `SqliteConnectOptions` in `sqlite.rs`
-- (applied to every pooled connection, not just the first one):
--   journal_mode = WAL         one writer with concurrent readers
--   foreign_keys = ON          per connection, and OFF by default in SQLite
--   busy_timeout = 5000 ms     bound a blocked writer instead of failing at once
--
-- Every *_at column is TEXT holding RFC 3339 UTC at a fixed width with nine
-- fractional digits, for example `2026-10-28T09:15:00.123456789Z`. TEXT is
-- readable in both SQLite and Postgres and needs no driver-specific type; the
-- fixed width is what makes lexical order equal chronological order, which
-- `ORDER BY created_at, id` relies on.
--
-- Credential columns hold exactly 16 bytes of MD5-derived legacy compatibility
-- material (selector-1 primary = A+0x24, secondary = A+0xee). It is never a
-- password, is not reversible into one, and must never be expanded, logged or
-- re-derived here. A database file containing these columns is a credential
-- store: the pair alone is enough to impersonate that account against a legacy
-- server.

-- One row per account, native (web) or legacy.
--
-- `id` is the stable identity used everywhere else (sessions.account_id,
-- contacts.peer_id, messages.sender_id/recipient_id); `username` is the login
-- name. They carry the same string today because the compiled providers use one
-- string for both, and are kept apart so a future web account can rename its
-- login without rewriting message history.
CREATE TABLE accounts (
    id                   TEXT    NOT NULL PRIMARY KEY,
    username             TEXT    NOT NULL UNIQUE,
    display_name         TEXT    NOT NULL,
    realm                TEXT    NOT NULL CHECK (realm IN ('demo-rtx', 'rtx')),
    credential_primary   BLOB    CHECK (credential_primary IS NULL
                                        OR length(credential_primary) = 16),
    credential_secondary BLOB    CHECK (credential_secondary IS NULL
                                        OR length(credential_secondary) = 16),
    legacy_opaque_dword  INTEGER CHECK (legacy_opaque_dword IS NULL
                                        OR (legacy_opaque_dword >= 0
                                            AND legacy_opaque_dword <= 4294967295)),
    native_enrolled      INTEGER NOT NULL DEFAULT 0 CHECK (native_enrolled IN (0, 1)),
    created_at           TEXT    NOT NULL,
    updated_at           TEXT    NOT NULL
);

-- Live sessions. The bearer token itself is never stored: token_digest is the
-- lowercase hex SHA-256 of the token, so a copied database cannot be replayed
-- against the API. Lookup by digest is the only access path the server needs.
--
-- The index on expires_at serves both purge_expired (range delete) and the
-- "is there room for another session" count.
CREATE TABLE sessions (
    token_digest TEXT NOT NULL PRIMARY KEY,
    account_id   TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);

CREATE INDEX sessions_by_expiry ON sessions(expires_at);

-- Explicit contact-list entries, one row per directed pair.
--
-- The composite primary key provides both the uniqueness rule and the
-- owner-prefixed scan, so no extra index is needed this phase. The reverse
-- direction (who has me as a contact) is not a query the server makes.
CREATE TABLE contacts (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    peer_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    alias      TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (account_id, peer_id),
    CHECK (account_id <> peer_id)
);

-- Accepted messages, one row per `(sender_id, client_message_id)`.
--
-- `id` is the wire message id, so a retry that finds the row can return it
-- verbatim. `conversation_key` is the storage-side canonical pair key
-- (order-independent, participant ids joined by U+001F), deliberately not the
-- wire `conversation` field: every stored message still carries the protocol
-- namespace there, while the key lets a conversation read be one range scan
-- instead of an OR over sender/recipient.
--
-- UNIQUE(sender_id, client_message_id) is the idempotency boundary: its implicit
-- index answers find_by_client_id, and it makes a duplicate insert impossible
-- even if two writers race past the caller's check. The route is stored, not
-- recomputed, so a retry returns the frozen route and gateway outcome.
-- messages_by_conversation is the index behind conversation reads; `id` is the
-- tie-break that makes the order total when two rows share an instant.
CREATE TABLE messages (
    id                TEXT NOT NULL PRIMARY KEY,
    conversation_key  TEXT NOT NULL,
    sender_id         TEXT NOT NULL REFERENCES accounts(id),
    recipient_id      TEXT NOT NULL REFERENCES accounts(id),
    client_message_id TEXT NOT NULL,
    body              TEXT NOT NULL,
    route             TEXT NOT NULL CHECK (route IN ('native', 'legacy_gateway')),
    legacy_outcome    TEXT CHECK (legacy_outcome IS NULL
                                  OR legacy_outcome IN ('not_applicable',
                                                        'simulated',
                                                        'unavailable')),
    created_at        TEXT NOT NULL,
    UNIQUE (sender_id, client_message_id)
);

CREATE INDEX messages_by_conversation ON messages(conversation_key, created_at, id);

-- Legacy peers seen for an account, declared now so migration 1 matches the
-- phase-1 data model; no writer exists in this phase.
--
-- rtx_wire_id stays TEXT because the legacy receiver field is an opaque
-- semicolon-delimited token, not a proven integer; recording it as a number
-- would assert a width nobody has verified.
CREATE TABLE legacy_peers (
    account_id   TEXT    NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    rtx_wire_id  TEXT    NOT NULL,
    display_name TEXT,
    online       INTEGER NOT NULL DEFAULT 0 CHECK (online IN (0, 1)),
    updated_at   TEXT    NOT NULL,
    PRIMARY KEY (account_id, rtx_wire_id)
);
