-- Inline image metadata and bytes for an accepted message.
--
-- The declared size and media type live on the message row so every message
-- read can report `image` without a second query. The bytes live in their own
-- table, so a conversation query never loads image blobs.
--
-- The legacy transfer KEY is deliberately absent: it is a per-transfer secret,
-- used only while fetching, and is never stored or returned.

ALTER TABLE messages ADD COLUMN image_content_type TEXT;

ALTER TABLE messages ADD COLUMN image_byte_len INTEGER
    CHECK (image_byte_len IS NULL
           OR (image_byte_len > 0 AND image_byte_len <= 4294967295));

CREATE TABLE message_images (
    message_id TEXT NOT NULL PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    bytes      BLOB NOT NULL CHECK (length(bytes) > 0),
    created_at TEXT NOT NULL
);
