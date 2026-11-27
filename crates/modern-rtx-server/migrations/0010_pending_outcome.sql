-- modern-rtx durable store, schema version 10.
--
-- Adds `pending` to `messages.legacy_outcome`.
--
-- A legacy message row is now written *before* the gateway dispatch and its
-- outcome is recorded afterwards. The pre-dispatch value must be storable and
-- must not claim anything about the wire, so the vocabulary gains an explicit
-- `pending`. SQLite cannot alter a CHECK constraint in place, so the table is
-- rebuilt exactly as in `0009_legacy_outcomes.sql`, carrying the image columns
-- added by `0007_message_images.sql` and every row unchanged.
--
-- `message_images` references `messages(id)` with `ON DELETE CASCADE` and the
-- connection runs with foreign keys enabled, so the rows are copied to a
-- temporary table first and restored after the rebuild, so no bytes are lost.

CREATE TEMP TABLE message_images_backup AS SELECT * FROM message_images;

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
                                                        'image_upload_failed',
                                                        'pending',
                                                        'unrecognised_reply',
                                                        'reply_timeout',
                                                        'delivery_not_implemented',
                                                        'received')),
    created_at        TEXT NOT NULL,
    image_content_type TEXT,
    image_byte_len     INTEGER CHECK (image_byte_len IS NULL
                                      OR (image_byte_len > 0
                                          AND image_byte_len <= 4294967295)),
    UNIQUE (sender_id, client_message_id)
);

INSERT INTO messages_new
    (id, conversation_key, sender_id, recipient_id, client_message_id,
     body, route, legacy_outcome, created_at,
     image_content_type, image_byte_len)
SELECT
    id, conversation_key, sender_id, recipient_id, client_message_id,
    body, route, legacy_outcome, created_at,
    image_content_type, image_byte_len
FROM messages;

DROP TABLE messages;

ALTER TABLE messages_new RENAME TO messages;

INSERT INTO message_images
    (message_id, content_type, byte_len, storage_key, bytes, created_at)
SELECT
    message_id, content_type, byte_len, storage_key, bytes, created_at
FROM message_images_backup;

DROP TABLE message_images_backup;

CREATE INDEX messages_by_conversation ON messages(conversation_key, created_at, id);
CREATE INDEX messages_by_sender ON messages(sender_id, created_at, id);
CREATE INDEX messages_by_recipient ON messages(recipient_id, created_at, id);
