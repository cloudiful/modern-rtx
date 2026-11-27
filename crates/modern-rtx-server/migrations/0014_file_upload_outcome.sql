-- modern-rtx durable store, schema version 14.
--
-- Adds `file_upload_failed` to `messages.legacy_outcome`.
--
-- A legacy send that carries an ordinary file uploads it on port 8003 before
-- the chat frame, exactly like an image. When that upload does not complete,
-- the gateway records `file_upload_failed`; the value must therefore be
-- storable. SQLite cannot alter a CHECK constraint in place, so the table is
-- rebuilt exactly as in `0010_pending_outcome.sql`, carrying the image columns
-- added by `0007_message_images.sql` and every row unchanged.
--
-- `message_images` and `message_files` both reference `messages(id)` with
-- `ON DELETE CASCADE` and the connection runs with foreign keys enabled, so
-- both are copied to temporary tables first and restored after the rebuild,
-- so no bytes or references are lost.

CREATE TEMP TABLE message_images_backup AS SELECT * FROM message_images;
CREATE TEMP TABLE message_files_backup AS SELECT * FROM message_files;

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
                                                        'file_upload_failed',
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
    file_name          TEXT CHECK (file_name IS NULL
                                   OR length(file_name) BETWEEN 1 AND 1020),
    file_byte_len      INTEGER CHECK (file_byte_len IS NULL
                                   OR (file_byte_len > 0
                                       AND file_byte_len <= 4294967295)),
    UNIQUE (sender_id, client_message_id)
);

INSERT INTO messages_new
    (id, conversation_key, sender_id, recipient_id, client_message_id,
     body, route, legacy_outcome, created_at,
     image_content_type, image_byte_len, file_name, file_byte_len)
SELECT
    id, conversation_key, sender_id, recipient_id, client_message_id,
    body, route, legacy_outcome, created_at,
    image_content_type, image_byte_len, file_name, file_byte_len
FROM messages;

DROP TABLE messages;

ALTER TABLE messages_new RENAME TO messages;

INSERT INTO message_images
    (message_id, content_type, byte_len, storage_key, bytes, created_at)
SELECT
    message_id, content_type, byte_len, storage_key, bytes, created_at
FROM message_images_backup;

INSERT INTO message_files
    (message_id, file_name, byte_len, storage_key, bytes, created_at)
SELECT
    message_id, file_name, byte_len, storage_key, bytes, created_at
FROM message_files_backup;

DROP TABLE message_images_backup;
DROP TABLE message_files_backup;

CREATE INDEX messages_by_conversation ON messages(conversation_key, created_at, id);
CREATE INDEX messages_by_sender ON messages(sender_id, created_at, id);
CREATE INDEX messages_by_recipient ON messages(recipient_id, created_at, id);
