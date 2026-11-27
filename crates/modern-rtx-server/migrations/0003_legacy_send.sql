-- modern-rtx durable store, schema version 3.
--
-- Adds the live legacy send outcomes and lets a message name a legacy peer
-- that is not a web account. Applied by `sqlx::migrate!("./migrations")` after
-- `0002_legacy_config.sql`; editing an applied file is a checksum mismatch, so
-- all phase-3 changes live here.
--
-- Timestamps follow the `0001` convention: fixed-width RFC 3339 UTC TEXT with
-- nine fractional digits, so lexical order stays chronological order.
--
-- # Why `messages.recipient_id` loses its foreign key
--
-- A legacy-routed message names the peer's **RTX account name**. That name
-- may be absent from the native directory: it is a legacy peer, not a web
-- account. Keeping the foreign key would force the server to invent an
-- `accounts` row for a non-existent account, which would claim an account
-- exists when it does not. The row is therefore allowed to reference a name
-- the directory does not know.
--
-- `messages.sender_id` keeps its foreign key: the sender is always a real web
-- account with a session.
--
-- SQLite cannot drop a foreign key in place, so the table is rebuilt. The
-- column set, rows, the idempotency key and the conversation index are
-- preserved exactly.

CREATE TABLE messages_new (
    id                TEXT NOT NULL PRIMARY KEY,
    conversation_key  TEXT NOT NULL,
    sender_id         TEXT NOT NULL REFERENCES accounts(id),
    recipient_id      TEXT NOT NULL,
    client_message_id TEXT NOT NULL,
    body              TEXT NOT NULL,
    route             TEXT NOT NULL CHECK (route IN ('native', 'legacy_gateway')),
    legacy_outcome    TEXT CHECK (legacy_outcome IS NULL
                                  OR legacy_outcome IN ('not_applicable',
                                                        'simulated',
                                                        'unavailable',
                                                        'unreachable',
                                                        'connection_lost',
                                                        'not_encodable',
                                                        'accepted',
                                                        'refused',
                                                        'unrecognised_reply',
                                                        'reply_timeout',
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
