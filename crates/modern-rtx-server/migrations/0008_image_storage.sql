-- Move inline image bytes to an optional on-disk reference.
--
-- A durable SQLite server writes the bytes to a file under its images
-- directory and stores only the generated `storage_key` (a relative file name)
-- plus the length and media type. `bytes` stays for two compatibility cases:
--
--   * rows created by migration 0007, which are copied here unchanged and are
--     still readable; a startup pass moves them to files when it can;
--   * an in-memory SQLite store (tests), which has no directory to write to.
--
-- Exactly one of `storage_key` and `bytes` is set, so a row can never claim
-- both a file and inline bytes and a missing file can never look like an empty
-- image.

CREATE TABLE message_images_disk (
    message_id  TEXT NOT NULL PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    content_type TEXT NOT NULL CHECK (length(content_type) BETWEEN 1 AND 255),
    byte_len    INTEGER NOT NULL CHECK (byte_len > 0 AND byte_len <= 4294967295),
    storage_key TEXT CHECK (storage_key IS NULL OR length(storage_key) BETWEEN 1 AND 255),
    bytes       BLOB CHECK (bytes IS NULL OR length(bytes) = byte_len),
    created_at  TEXT NOT NULL,
    CHECK ((storage_key IS NULL) <> (bytes IS NULL))
);

INSERT INTO message_images_disk
    (message_id, content_type, byte_len, storage_key, bytes, created_at)
SELECT
    i.message_id,
    COALESCE(m.image_content_type, 'application/octet-stream'),
    length(i.bytes),
    NULL,
    i.bytes,
    i.created_at
FROM message_images i
JOIN messages m ON m.id = i.message_id;

DROP TABLE message_images;

ALTER TABLE message_images_disk RENAME TO message_images;
