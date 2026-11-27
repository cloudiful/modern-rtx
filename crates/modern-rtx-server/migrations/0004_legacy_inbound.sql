-- modern-rtx durable store, schema version 4.
--
-- Lets a message name a legacy peer on both sides and records the inbound
-- route and outcome. Applied by `sqlx::migrate!("./migrations")` after
-- `0003_legacy_send.sql`; editing an applied file is a checksum mismatch, so
-- all phase-4 changes live here.
--
-- Timestamps follow the `0001` convention: fixed-width RFC 3339 UTC TEXT with
-- nine fractional digits, so lexical order stays chronological order.
--
-- # Why `messages.sender_id` loses its foreign key
--
-- An inbound legacy message names its sender by the peer's **RTX account
-- name**. That name is a legacy peer, not a web account, exactly like the
-- recipient of an outbound legacy message. Keeping the foreign key would
-- force the server to invent an `accounts` row for an account that does not
-- exist.
--
-- The web account that owns the session stays the `recipient_id` of an inbound
-- message, so the event still reaches exactly that account's subscribers.
--
-- SQLite cannot drop a foreign key in place, so the table is rebuilt. The
-- column set, rows, the idempotency key and the conversation index are
-- preserved exactly.

CREATE TABLE messages_new (
    id                TEXT NOT NULL PRIMARY KEY,
    conversation_key  TEXT NOT NULL,
    sender_id         TEXT NOT NULL,
    recipient_id      TEXT NOT NULL,
    client_message_id TEXT NOT NULL,
    body              TEXT NOT NULL,
    route             TEXT NOT NULL CHECK (route IN ('native',
                                                      'legacy_gateway',
                                                      'legacy_inbound')),
    legacy_outcome    TEXT CHECK (legacy_outcome IS NULL
                                  OR legacy_outcome IN ('not_applicable',
                                                        'simulated',
                                                        'unavailable',
                                                        'unreachable',
                                                        'connection_lost',
                                                        'not_encodable',
                                                        'accepted',
                                                        'refused',
                                                        'prelude_refused',
                                                        'unrecognised_reply',
                                                        'reply_timeout',
                                                        'delivery_not_implemented',
                                                        'received')),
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
