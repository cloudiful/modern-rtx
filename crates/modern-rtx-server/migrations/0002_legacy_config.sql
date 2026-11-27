-- modern-rtx durable store, schema version 2.
--
-- Adds the per-account legacy RTX configuration (`legacy_config`) and widens
-- the stored gateway outcomes on `messages`. Applied by
-- `sqlx::migrate!("./migrations")` after `0001_init.sql`; editing `0001` is a
-- checksum mismatch, so all phase-2 changes live here.
--
-- Timestamps follow the `0001` convention: fixed-width RFC 3339 UTC TEXT with
-- nine fractional digits, so lexical order stays chronological order.
--
-- Credential columns are unchanged and keep their `0001` rule: they hold
-- derived compatibility material, never a password. `legacy_config` holds no
-- credential at all — only the server address and the RTX account name — so a
-- database containing it is still a credential store because of the `accounts`
-- digests, not because of this table.

-- One row per owning web account: which RTX server to reach and which RTX
-- identity to drive there.
--
-- `account_id` is the owning account's id (the web account), so unbinding or
-- deleting the account removes its configuration. The `rtx_account` UNIQUE
-- constraint is the one-RTX-account-per-web-account rule: two web accounts
-- bound to the same RTX identity would drive the same legacy identity and
-- displace each other's sessions, so the second binding is rejected here even
-- if two writers race past the caller's lookup.
CREATE TABLE legacy_config (
    account_id   TEXT    NOT NULL PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    rtx_host     TEXT    NOT NULL,
    rtx_port     INTEGER NOT NULL CHECK (rtx_port >= 1 AND rtx_port <= 65535),
    rtx_account  TEXT    NOT NULL UNIQUE,
    created_at   TEXT    NOT NULL,
    updated_at   TEXT    NOT NULL
);

-- Widen `messages.legacy_outcome` for the honest phase-2 outcomes.
--
-- `unreachable` records a configured gateway whose connection or LOGIN
-- handshake failed; `delivery_not_implemented` records a live session with no
-- message delivery in this phase. Neither is delivery, and `simulated` stays
-- reserved for the compiled mock. The check is widened by rebuilding the table
-- (SQLite cannot alter a CHECK constraint in place); the column set, rows and
-- the idempotency key are preserved exactly.
CREATE TABLE messages_new (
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
                                                        'unavailable',
                                                        'unreachable',
                                                        'delivery_not_implemented')),
    created_at        TEXT NOT NULL,
    UNIQUE (sender_id, client_message_id)
);

INSERT INTO messages_new
    (id, conversation_key, sender_id, recipient_id, client_message_id,
     body, route, legacy_outcome, created_at)
SELECT
    id, conversation_key, sender_id, recipient_id, client_message_id,
    body, route, legacy_outcome, created_at
FROM messages;

DROP TABLE messages;

ALTER TABLE messages_new RENAME TO messages;

CREATE INDEX messages_by_conversation ON messages(conversation_key, created_at, id);
