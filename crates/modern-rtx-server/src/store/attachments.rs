use modern_rtx_protocol::{MessageFileInfo, MessageImageInfo};

use super::StoreError;

/// Largest image the store accepts.
///
/// This mirrors the gateway's inbound inline bound, so a caller that already
/// validated a transfer cannot be rejected here, while a direct store caller
/// still cannot write an unbounded blob or file.
pub const MAX_STORED_IMAGE_BYTES: usize = crate::gateway::MAX_INLINE_IMAGE_BYTES;

/// Validates a media type before it is persisted and later emitted as a header.
///
/// Only a short printable ASCII token is accepted; anything containing a
/// control character or a line break could split a response header.
pub(crate) fn validate_image_content_type(content_type: &str) -> Result<(), StoreError> {
    if content_type.is_empty()
        || content_type.len() > 255
        || !content_type.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(StoreError::InvalidImageContentType);
    }
    Ok(())
}

/// Validates the size bound shared by every backend.
pub(crate) fn validate_image_size(len: usize) -> Result<(), StoreError> {
    if len == 0 || len > MAX_STORED_IMAGE_BYTES {
        return Err(StoreError::ImageTooLarge {
            max: MAX_STORED_IMAGE_BYTES,
            actual: len,
        });
    }
    Ok(())
}

/// Largest ordinary file the store accepts.
///
/// Mirrors the shared attachment policy, so a caller that already validated a
/// transfer cannot be rejected here.
pub const MAX_STORED_FILE_BYTES: usize = modern_rtx_legacy_protocol::MAX_FILE_BYTES;

/// Validates an ordinary-file display name before it is persisted.
///
/// A stored name is later echoed in JSON and in a `Content-Disposition` header,
/// so the shared basename rules (no NUL, control unit or path separator, bounded
/// UTF-16 length) are enforced here as the last line of defence, not only at the
/// HTTP edge.
pub(crate) fn validate_stored_file_name(file_name: &str) -> Result<(), StoreError> {
    let units: Vec<u16> = file_name.encode_utf16().collect();
    modern_rtx_legacy_protocol::validate_file_name(&units).map_err(|_| StoreError::InvalidFileName)
}

/// Validates the ordinary-file size bound shared by every backend.
pub(crate) fn validate_file_size(len: usize) -> Result<(), StoreError> {
    if len == 0 || len > MAX_STORED_FILE_BYTES {
        return Err(StoreError::FileTooLarge {
            max: MAX_STORED_FILE_BYTES,
            actual: len,
        });
    }
    Ok(())
}

/// Image bytes written together with a new message row.
///
/// Deliberately has no `Debug`: image bytes must not reach a log through a
/// debug print of the caller's request.
pub struct NewMessageImage<'a> {
    /// Media type derived from the bytes by the caller.
    pub content_type: &'a str,
    /// Bounded image bytes.
    pub bytes: &'a [u8],
}

/// Ordinary-file bytes written together with a new message row.
///
/// Deliberately has no `Debug`: file bytes must not reach a log through a debug
/// print of the caller's request.
pub struct NewMessageFile<'a> {
    /// Validated display name (a basename, never a path).
    pub file_name: &'a str,
    /// Bounded file bytes.
    pub bytes: &'a [u8],
}

/// The one inline object a message row can own.
///
/// A message carries at most one object, so the backends store either an image
/// or a file, never both.
pub enum NewMessageAttachment<'a> {
    /// Inline image bytes.
    Image(NewMessageImage<'a>),
    /// Inline ordinary-file bytes.
    File(NewMessageFile<'a>),
}

/// One stored inline image; the bytes are never formatted.
///
/// No `Debug`/`Display`: image bytes and their transfer key must not reach a
/// log through a store error or a debug print.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredMessageImage {
    /// Media type recorded with the bytes.
    pub content_type: String,
    /// The image bytes.
    pub bytes: Vec<u8>,
}

impl StoredMessageImage {
    /// The bounded metadata carried by a message row.
    pub fn info(&self) -> MessageImageInfo {
        MessageImageInfo {
            content_type: self.content_type.clone(),
            byte_len: u32::try_from(self.bytes.len()).unwrap_or(u32::MAX),
        }
    }
}

/// One stored inline ordinary file; the bytes are never formatted.
///
/// No `Debug`/`Display`: file bytes and their transfer key must not reach a log
/// through a store error or a debug print.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredMessageFile {
    /// Validated display name recorded with the bytes.
    pub file_name: String,
    /// The file bytes.
    pub bytes: Vec<u8>,
}

impl StoredMessageFile {
    /// The bounded metadata carried by a message row.
    pub fn info(&self) -> MessageFileInfo {
        MessageFileInfo {
            file_name: self.file_name.clone(),
            byte_len: u32::try_from(self.bytes.len()).unwrap_or(u32::MAX),
        }
    }
}
