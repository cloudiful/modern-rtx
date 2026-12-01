//! On-disk storage for accepted attachment bytes (images and ordinary files).
//!
//! The SQLite backend keeps attachment bytes as files under one directory per
//! kind and only a generated storage key in the database. Three properties drive
//! the design:
//!
//! * **No user-controlled path.** The key is a fresh UUID rendered as 32
//!   lowercase hex characters plus the kind's suffix (`.img` or `.bin`). It is
//!   generated here, never derived from a message id, a file name, an RTX
//!   transfer field or a request. A read re-validates the shape before joining
//!   it to the root, so a corrupted or malicious row cannot escape the directory
//!   with `..`, a separator or an absolute path.
//! * **Atomic publication.** Bytes are written to a fresh temporary file in the
//!   same directory, flushed and synced, then renamed onto the final key. The
//!   database row is inserted only after the rename succeeds, so a committed
//!   reference always denotes a complete file. An interrupted write leaves at
//!   most an unreferenced temporary or final file, never a partial attachment
//!   behind a committed row.
//! * **Fail closed on read.** A key that no longer names a regular file of the
//!   recorded length is reported as unavailable for that kind; the row is left
//!   alone for an operator to inspect. Unreferenced files are never swept
//!   automatically.
//!
//! Symlinks are rejected by the read path (`symlink_metadata`), because the
//! directory is server-owned; a symlink there can only have been planted, and
//! following it could serve an arbitrary host file.

use std::path::{Path, PathBuf};

use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use super::StoreError;

/// Which attachment table a directory serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachmentDiskKind {
    /// Inline image bytes.
    Image,
    /// Inline ordinary-file bytes.
    File,
}

impl AttachmentDiskKind {
    /// The key suffix this kind generates and accepts.
    pub(crate) fn suffix(self) -> &'static str {
        match self {
            Self::Image => ".img",
            Self::File => ".bin",
        }
    }

    /// The typed failure for a missing, unreadable or mismatched file.
    pub(crate) fn unavailable(self) -> StoreError {
        match self {
            Self::Image => StoreError::ImageUnavailable,
            Self::File => StoreError::FileUnavailable,
        }
    }
}

/// The directory that holds attachment files of one kind for a durable store.
#[derive(Debug, Clone)]
pub(crate) struct AttachmentDir {
    kind: AttachmentDiskKind,
    root: PathBuf,
}

impl AttachmentDir {
    /// Creates the directory if needed.
    pub(crate) async fn open(kind: AttachmentDiskKind, root: PathBuf) -> Result<Self, StoreError> {
        tokio::fs::create_dir_all(&root).await.map_err(|error| {
            StoreError::Backend(format!(
                "could not create the attachment directory: {error}"
            ))
        })?;
        Ok(Self { kind, root })
    }

    /// The directory this store writes to, for diagnostics and documentation.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    fn path_for(&self, key: &str) -> Result<PathBuf, StoreError> {
        if !is_valid_key(self.kind, key) {
            return Err(self.kind.unavailable());
        }
        Ok(self.root.join(key))
    }

    /// Stages `bytes` under a fresh key, publishing them atomically.
    ///
    /// The caller has already applied the kind's size bound. The returned
    /// [`StagedAttachment`] owns the file until it is
    /// [`claim`](StagedAttachment::claim)ed; dropping it unclaimed removes the
    /// file, so a database failure or a cancelled request cannot leave a
    /// referenced file behind.
    pub(crate) async fn stage(&self, bytes: &[u8]) -> Result<StagedAttachment, StoreError> {
        for _ in 0..8 {
            let key = new_key(self.kind);
            let final_path = self.path_for(&key)?;
            if tokio::fs::try_exists(&final_path)
                .await
                .map_err(file_error)?
            {
                continue;
            }
            let temp_path = self.root.join(format!(".tmp-{}", Uuid::new_v4().simple()));
            let mut staged = StagedAttachment {
                temp: Some(temp_path),
                final_path,
                key,
                claimed: false,
            };
            let temp = staged.temp.as_ref().expect("temporary path").clone();
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)
                .await
                .map_err(file_error)?;
            file.write_all(bytes).await.map_err(file_error)?;
            file.sync_all().await.map_err(file_error)?;
            drop(file);
            tokio::fs::rename(&temp, &staged.final_path)
                .await
                .map_err(file_error)?;
            staged.temp = None;
            sync_directory(&self.root).await;
            return Ok(staged);
        }
        Err(StoreError::Backend(
            "could not allocate a unique attachment storage key".to_string(),
        ))
    }

    /// Removes the file of `key`, if it is still there.
    ///
    /// The key is re-validated, so a corrupted row can never name a path
    /// outside the directory. A missing file is not an error: the row that
    /// referenced it is already gone, and the goal is only to leave no orphan
    /// behind.
    pub(crate) async fn remove(&self, key: &str) {
        let Ok(path) = self.path_for(key) else {
            return;
        };
        let _ = tokio::fs::remove_file(path).await;
    }

    /// Reads the file for `key`, verifying it is a regular file of the recorded
    /// length.
    pub(crate) async fn read(&self, key: &str, expected_len: u64) -> Result<Vec<u8>, StoreError> {
        let path = self.path_for(key)?;
        let metadata = tokio::fs::symlink_metadata(&path).await.map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                self.kind.unavailable()
            } else {
                file_error(error)
            }
        })?;
        if !metadata.file_type().is_file() {
            return Err(self.kind.unavailable());
        }
        if metadata.len() != expected_len {
            return Err(self.kind.unavailable());
        }
        let bytes = tokio::fs::read(&path).await.map_err(file_error)?;
        if bytes.len() as u64 != expected_len {
            return Err(self.kind.unavailable());
        }
        Ok(bytes)
    }
}

/// A staged attachment file: published under its final key, but not yet owned by
/// a committed database row.
#[derive(Debug)]
pub(crate) struct StagedAttachment {
    temp: Option<PathBuf>,
    final_path: PathBuf,
    key: String,
    claimed: bool,
}

impl StagedAttachment {
    /// The key to persist with the row.
    pub(crate) fn key(&self) -> &str {
        &self.key
    }

    /// Marks the file as referenced, so dropping it leaves it on disk.
    pub(crate) fn claim(&mut self) {
        self.claimed = true;
    }
}

impl Drop for StagedAttachment {
    fn drop(&mut self) {
        if self.claimed {
            return;
        }
        if let Some(temp) = self.temp.take() {
            let _ = std::fs::remove_file(temp);
        }
        let _ = std::fs::remove_file(&self.final_path);
    }
}

/// Whether a stored key has exactly the shape this module generates.
///
/// Deliberately strict: 32 lowercase hex characters and the kind's suffix,
/// nothing else. This is the only gate between a database value and a filesystem
/// path.
pub(crate) fn is_valid_key(kind: AttachmentDiskKind, key: &str) -> bool {
    let bytes = key.as_bytes();
    bytes.len() == 36
        && bytes[32..] == *kind.suffix().as_bytes()
        && bytes[..32]
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn new_key(kind: AttachmentDiskKind) -> String {
    format!("{}{}", Uuid::new_v4().simple(), kind.suffix())
}

/// Flushes the directory entry after a rename where the platform supports it.
///
/// The file itself is already `sync_all`ed, so its **contents** are durable on
/// every platform. On Unix the renamed directory entry is additionally synced
/// with `fsync` on the directory. On Windows there is no portable directory
/// `fsync` in `std`; the call is a no-op there, so rename durability depends on
/// the filesystem and no power-loss guarantee is claimed.
async fn sync_directory(path: &Path) {
    #[cfg(unix)]
    {
        let path = path.to_path_buf();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(directory) = std::fs::File::open(&path) {
                let _ = directory.sync_all();
            }
        })
        .await;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn file_error(error: std::io::Error) -> StoreError {
    StoreError::Backend(format!("attachment file operation failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::{AttachmentDir, AttachmentDiskKind, is_valid_key};

    fn scratch(name: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "modern-rtx-attachment-files-{}-{name}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        path
    }

    #[test]
    fn keys_have_one_strict_shape_per_kind() {
        assert!(is_valid_key(
            AttachmentDiskKind::Image,
            &format!("{}.img", "a".repeat(32))
        ));
        assert!(is_valid_key(
            AttachmentDiskKind::File,
            &format!("{}.bin", "0123456789abcdef".repeat(2))
        ));
        for bad in [
            "",
            "image.img",
            "../../etc/passwd",
            "0123456789abcdef0123456789abcdef.img/../../x",
            "0123456789ABCDEF0123456789abcdef.img",
            "0123456789abcdef0123456789abcdef.png",
            "0123456789abcdef0123456789abcde.img",
        ] {
            assert!(
                !is_valid_key(AttachmentDiskKind::Image, bad),
                "must reject {bad:?}"
            );
        }
        // A key of the other kind is not accepted: the suffix is part of the
        // shape, so an image key cannot name a file and vice versa.
        assert!(!is_valid_key(
            AttachmentDiskKind::File,
            &format!("{}.img", "a".repeat(32))
        ));
        assert!(!is_valid_key(
            AttachmentDiskKind::Image,
            &format!("{}.bin", "a".repeat(32))
        ));
        // A multibyte character that crosses byte 32 must not panic the shape
        // check (it reads bytes, never a `str` slice).
        assert!(!is_valid_key(
            AttachmentDiskKind::Image,
            &format!("{}\u{e9}..g", "a".repeat(31))
        ));
    }

    #[tokio::test]
    async fn a_staged_file_is_removed_unless_claimed() {
        let root = scratch("staged");
        let dir = AttachmentDir::open(AttachmentDiskKind::File, root.clone())
            .await
            .expect("attachment dir");
        let staged = dir.stage(b"synthetic-bytes").await.expect("stage");
        let path = dir.root().join(staged.key());
        assert!(path.exists(), "the file is published under its final key");
        assert!(staged.key().ends_with(".bin"));
        drop(staged);
        assert!(!path.exists(), "an unclaimed file is removed on drop");
        assert_eq!(
            std::fs::read_dir(dir.root()).expect("read dir").count(),
            0,
            "a dropped stage leaves no file (not even a temporary one)"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_claimed_file_survives_its_guard() {
        let root = scratch("claimed");
        let dir = AttachmentDir::open(AttachmentDiskKind::Image, root.clone())
            .await
            .expect("attachment dir");
        let mut staged = dir.stage(b"synthetic-bytes").await.expect("stage");
        let key = staged.key().to_string();
        staged.claim();
        drop(staged);
        let path = dir.root().join(&key);
        assert!(path.exists(), "a claimed file is owned by the row");
        assert_eq!(dir.read(&key, 15).await.expect("read"), b"synthetic-bytes");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_missing_directory_fails_without_leaving_a_file() {
        let root = scratch("missing");
        let dir = AttachmentDir::open(AttachmentDiskKind::File, root.clone())
            .await
            .expect("attachment dir");
        std::fs::remove_dir_all(&root).expect("remove the directory");
        assert!(dir.stage(b"synthetic-bytes").await.is_err());
        assert!(
            !root.exists(),
            "a failed publication does not recreate a partial directory"
        );
    }

    #[tokio::test]
    async fn a_mismatched_or_escaping_key_is_refused() {
        let root = scratch("refuse");
        let dir = AttachmentDir::open(AttachmentDiskKind::File, root.clone())
            .await
            .expect("attachment dir");
        let mut staged = dir.stage(b"synthetic-bytes").await.expect("stage");
        staged.claim();
        let key = staged.key().to_string();
        drop(staged);

        assert!(matches!(
            dir.read(&key, 99).await,
            Err(super::StoreError::FileUnavailable)
        ));
        assert!(matches!(
            dir.read("../escape.bin", 1).await,
            Err(super::StoreError::FileUnavailable)
        ));
        let _ = std::fs::remove_dir_all(&root);
    }
}
