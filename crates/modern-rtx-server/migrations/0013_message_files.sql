-- Inline ordinary-file metadata and bytes for an accepted message.
--
-- This mirrors `message_images` (ownership, stored length, optional on-disk
-- reference, at most one row per message) because both kinds share the same
-- port-8003 data plane and the same publication rule: a committed row always
-- denotes complete bytes. The message row carries the display name and length so
-- a conversation query reports `file` without a second read.
--
-- The legacy transfer KEY is deliberately absent: it is a per-transfer secret,
-- used only while fetching, and is never stored or returned.

ALTER TABLE messages ADD COLUMN file_name TEXT
    CHECK (file_name IS NULL OR length(file_name) BETWEEN 1 AND 1020);

ALTER TABLE messages ADD COLUMN file_byte_len INTEGER
    CHECK (file_byte_len IS NULL
           OR (file_byte_len > 0 AND file_byte_len <= 4294967295));

CREATE TABLE message_files (
    message_id  TEXT NOT NULL PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    file_name   TEXT NOT NULL CHECK (length(file_name) BETWEEN 1 AND 1020),
    byte_len    INTEGER NOT NULL CHECK (byte_len > 0 AND byte_len <= 4294967295),
    storage_key TEXT CHECK (storage_key IS NULL OR length(storage_key) BETWEEN 1 AND 255),
    bytes       BLOB CHECK (bytes IS NULL OR length(bytes) = byte_len),
    created_at  TEXT NOT NULL,
    CHECK ((storage_key IS NULL) <> (bytes IS NULL))
);
