//! Port-8003 upload request/reply codec.
//!
//! The native upload is `cmd 1` (handshake) → `cmd 2` (apply) → `cmd 3`×N
//! (plaintext chunks) → `cmd 8` (finish), following `FileCom.dll` and the
//! observed transfer:
//!
//! * `cmd 2` plaintext is
//!   `BE16 receiverCount | BE16 receiverCount | BE32 fileSize | BE16 0 |
//!    BE16+UTF-16 basename | BE8+UTF-16 ownerString | BE16+UTF-16 receiverString`,
//!   protected with `oi_symmetry_encrypt2` under the connection session key.
//!   The two equal words are `Trans2Svr`'s `ReceiverCount`, not a constant
//!   (§28.3/§28.4); the fourth word is the literal `0` the only observed send
//!   path passes (§27.4).
//! * the `cmd 2` reply opens to
//!   `BE32 status | BE16+UTF-16 FID | BE16+UTF-16 KEY | BE32 0` (§26.4); the
//!   server assigns FID/KEY and the client only echoes them (§28.7).
//! * `cmd 3` is **plaintext**:
//!   `BE16+UTF-16 FID | BE32 totalChunks | BE32 index | BE32 0 |
//!    BE16 chunkLen | bytes`, with at most 1024 bytes per fragment (§26.5).
//! * `cmd 8` request is `BE16+UTF-16 FID` protected with the session key; its
//!   reply opens to `BE32 status`, then on status `0` a `BE16 len` and `len`
//!   bytes (§26.6). Native accepts only `0`, fails on `< 0`, and silently
//!   ignores `> 0`; [`parse_upload_finish_reply`] reports `> 0` as
//!   [`ImageUploadError::UnexpectedStatus`] so a caller can bound it instead of
//!   hanging.
//!
//! The two auxiliary strings of `cmd 2` come from native fields whose runtime
//! values are **not** established by the evidence (§27.2/§28.4): the owner
//! getter value and `szReceiver`. They are explicit [`UploadApply::owner_text`]
//! / [`UploadApply::receiver_text`] inputs so a caller never invents them
//! silently.
//!
//! # Secrets
//!
//! The session key and the server-assigned `KEY` are secrets. [`UploadGrant`]
//! has no `Debug`/`Display`, and no error in this module carries key bytes.

use core::fmt;

use crate::frame::{FrameError, FrameHeader, encode};
use crate::info_server::symmetry::{self, DecryptError};
use crate::tea::Key16;

/// Command word of the upload apply request/reply.
pub const IMAGE_UPLOAD_APPLY_COMMAND: u16 = 0x0002;

/// Command word of one plaintext upload chunk.
pub const IMAGE_UPLOAD_CHUNK_COMMAND: u16 = 0x0003;

/// Command word of the upload finish request/reply.
pub const IMAGE_UPLOAD_FINISH_COMMAND: u16 = 0x0008;

/// Largest payload of one `cmd 3` fragment, proven by the native builder.
pub const IMAGE_UPLOAD_CHUNK_BYTES: usize = 1024;

/// Largest accepted FID, KEY or filename, in UTF-16 code units.
///
/// The native builder truncates the one-byte length of the owner string at 127
/// code units and can overflow the two-byte fields; this module rejects
/// oversized strings instead of reproducing either truncation (§27.9).
pub const MAX_UPLOAD_STRING_UNITS: usize = 127;

/// Failure while building an upload frame or opening a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageUploadError {
    /// A request string is empty.
    EmptyField {
        /// Offending field name.
        field: &'static str,
    },
    /// A request string exceeds [`MAX_UPLOAD_STRING_UNITS`].
    FieldTooLong {
        /// Offending field name.
        field: &'static str,
        /// Supplied code units.
        units: usize,
    },
    /// A request string contains a NUL code unit.
    NulInField {
        /// Offending field name.
        field: &'static str,
    },
    /// A length or chunk size does not fit the wire field.
    LengthOverflow,
    /// A chunk carries more than [`IMAGE_UPLOAD_CHUNK_BYTES`] bytes.
    ChunkTooLarge {
        /// Supplied payload length.
        actual: usize,
    },
    /// The reply ciphertext failed structural validation.
    Decrypt(DecryptError),
    /// A reply plaintext is too short for the field it must carry.
    ReplyLength {
        /// Derived plaintext length.
        len: usize,
    },
    /// A text field of a reply is not the expected UTF-16 shape.
    ReplyText {
        /// Offending field name.
        field: &'static str,
    },
    /// The server assigned an empty FID or KEY.
    EmptyGrant {
        /// Offending field name.
        field: &'static str,
    },
    /// The reply status is negative.
    Refused {
        /// Signed status from the reply.
        status: i32,
    },
    /// The finish reply carried an unproven positive status.
    ///
    /// Native silently stalls on this value; this type surfaces it so a caller
    /// can fail within a timeout instead.
    UnexpectedStatus {
        /// Signed status from the reply.
        status: i32,
    },
    /// The frame could not be encoded.
    Frame(FrameError),
}

impl fmt::Display for ImageUploadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField { field } => write!(f, "image upload {field} is empty"),
            Self::FieldTooLong { field, units } => {
                write!(f, "image upload {field} has {units} code units")
            }
            Self::NulInField { field } => write!(f, "image upload {field} contains a NUL"),
            Self::LengthOverflow => f.write_str("image upload length overflow"),
            Self::ChunkTooLarge { actual } => {
                write!(
                    f,
                    "image upload chunk of {actual} bytes exceeds {IMAGE_UPLOAD_CHUNK_BYTES}"
                )
            }
            Self::Decrypt(error) => write!(f, "image upload reply decrypt: {error}"),
            Self::ReplyLength { len } => write!(f, "image upload reply length {len} is too short"),
            Self::ReplyText { field } => write!(f, "image upload reply {field} is malformed"),
            Self::EmptyGrant { field } => write!(f, "image upload reply has an empty {field}"),
            Self::Refused { status } => write!(f, "image upload refused with status {status}"),
            Self::UnexpectedStatus { status } => {
                write!(f, "image upload reply carried unexpected status {status}")
            }
            Self::Frame(error) => write!(f, "image upload frame: {error}"),
        }
    }
}

impl std::error::Error for ImageUploadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decrypt(error) => Some(error),
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DecryptError> for ImageUploadError {
    fn from(value: DecryptError) -> Self {
        Self::Decrypt(value)
    }
}

impl From<FrameError> for ImageUploadError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

/// Number of `cmd 3` fragments for a file size.
///
/// Mirrors `FUN_100086F0`: `0` bytes upload no chunk, an exact multiple of 1024
/// has no extra empty chunk, and anything else rounds up.
pub fn upload_chunk_count(file_size: u32) -> u32 {
    file_size.div_ceil(IMAGE_UPLOAD_CHUNK_BYTES as u32)
}

/// The `cmd 2` request fields whose values come from native runtime state.
///
/// No `Debug`: `file_name` is caller data, and the two labels may carry
/// account-derived text. Nothing here is a secret, but this type is not meant
/// for incidental logs either.
pub struct UploadApply<'a> {
    /// The message's receiver count (`Trans2Svr`'s `ReceiverCount`).
    pub receiver_count: u16,
    /// Local file size in bytes.
    pub file_size: u32,
    /// Basename plus extension, already reduced by the caller.
    pub file_name: &'a [u16],
    /// Native `desc+0x210` (owner getter value); semantics unproven.
    pub owner_text: &'a [u16],
    /// Native `desc+0x292` (`szReceiver`); semantics unproven.
    pub receiver_text: &'a [u16],
}

impl UploadApply<'_> {
    /// Builds the unprotected `cmd 2` plaintext.
    pub fn plaintext(&self) -> Result<Vec<u8>, ImageUploadError> {
        check_text("file name", self.file_name, true)?;
        check_text("owner string", self.owner_text, false)?;
        check_text("receiver string", self.receiver_text, false)?;
        let mut body = Vec::with_capacity(
            15 + 2 * (self.file_name.len() + self.owner_text.len() + self.receiver_text.len()),
        );
        body.extend_from_slice(&self.receiver_count.to_be_bytes());
        body.extend_from_slice(&self.receiver_count.to_be_bytes());
        body.extend_from_slice(&self.file_size.to_be_bytes());
        body.extend_from_slice(&0_u16.to_be_bytes());
        push_text16(&mut body, self.file_name)?;
        push_text8(&mut body, self.owner_text)?;
        push_text16(&mut body, self.receiver_text)?;
        Ok(body)
    }

    /// Builds the protected `cmd 2` body.
    ///
    /// `prefix` is the 8-byte `enc2` prefix; a live caller must fill it from a
    /// CSPRNG.
    pub fn body(&self, session_key: &Key16, prefix: [u8; 8]) -> Result<Vec<u8>, ImageUploadError> {
        let plaintext = self.plaintext()?;
        Ok(symmetry::encrypt2(
            &plaintext,
            session_key.as_bytes(),
            prefix,
        ))
    }
}

/// The server-assigned transfer identity from a `cmd 2` reply.
///
/// No `Debug`/`Display`: the `KEY` is a per-transfer secret.
pub struct UploadGrant {
    fid: Vec<u16>,
    file_key: Vec<u16>,
}

impl UploadGrant {
    /// Transfer identifier repeated by every `cmd 3`/`cmd 8` frame.
    pub fn fid(&self) -> &[u16] {
        &self.fid
    }

    /// Per-transfer `KEY` echoed in the IM descriptor.
    pub fn file_key(&self) -> &[u16] {
        &self.file_key
    }
}

/// Opens a `cmd 2` reply: `status | FID | KEY | BE32 0`.
pub fn parse_upload_apply_reply(
    body: &[u8],
    session_key: &Key16,
) -> Result<UploadGrant, ImageUploadError> {
    let plaintext = symmetry::decrypt2(body, session_key.as_bytes())?;
    let mut cursor = Cursor::new(&plaintext);
    let status = cursor.i32()?;
    if status < 0 {
        return Err(ImageUploadError::Refused { status });
    }
    let fid = cursor.text16("FID")?;
    let file_key = cursor.text16("KEY")?;
    cursor.u32()?;
    if fid.is_empty() {
        return Err(ImageUploadError::EmptyGrant { field: "FID" });
    }
    if file_key.is_empty() {
        return Err(ImageUploadError::EmptyGrant { field: "KEY" });
    }
    Ok(UploadGrant { fid, file_key })
}

/// Builds one plaintext `cmd 3` body.
pub fn build_upload_chunk_body(
    fid: &[u16],
    total_chunks: u32,
    index: u32,
    data: &[u8],
) -> Result<Vec<u8>, ImageUploadError> {
    check_text("FID", fid, true)?;
    if data.len() > IMAGE_UPLOAD_CHUNK_BYTES {
        return Err(ImageUploadError::ChunkTooLarge { actual: data.len() });
    }
    let chunk_len = u16::try_from(data.len()).map_err(|_| ImageUploadError::LengthOverflow)?;
    let mut body = Vec::with_capacity(2 + 2 * fid.len() + 2 + 12 + 2 + data.len());
    push_text16(&mut body, fid)?;
    body.extend_from_slice(&total_chunks.to_be_bytes());
    body.extend_from_slice(&index.to_be_bytes());
    body.extend_from_slice(&0_u32.to_be_bytes());
    body.extend_from_slice(&chunk_len.to_be_bytes());
    body.extend_from_slice(data);
    Ok(body)
}

/// Builds the protected `cmd 8` body: the UTF-16 FID only.
pub fn build_upload_finish_body(
    fid: &[u16],
    session_key: &Key16,
    prefix: [u8; 8],
) -> Result<Vec<u8>, ImageUploadError> {
    check_text("FID", fid, true)?;
    let mut plaintext = Vec::with_capacity(2 + 2 * fid.len() + 2);
    push_text16(&mut plaintext, fid)?;
    Ok(symmetry::encrypt2(
        &plaintext,
        session_key.as_bytes(),
        prefix,
    ))
}

/// A `cmd 8` reply that accepted the upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadFinishReply {
    /// Server-supplied detail bytes; native skips them.
    pub detail: Vec<u8>,
}

/// Opens a `cmd 8` reply and applies the proven status rules.
///
/// `status == 0` is success, `< 0` is a refusal, and `> 0` is surfaced as
/// [`ImageUploadError::UnexpectedStatus`].
pub fn parse_upload_finish_reply(
    body: &[u8],
    session_key: &Key16,
) -> Result<UploadFinishReply, ImageUploadError> {
    let plaintext = symmetry::decrypt2(body, session_key.as_bytes())?;
    let mut cursor = Cursor::new(&plaintext);
    let status = cursor.i32()?;
    if status < 0 {
        return Err(ImageUploadError::Refused { status });
    }
    if status > 0 {
        return Err(ImageUploadError::UnexpectedStatus { status });
    }
    let detail_len = cursor.u16()? as usize;
    let detail = cursor.bytes(detail_len)?.to_vec();
    Ok(UploadFinishReply { detail })
}

/// Encoded length of a `push_text16` field.
///
/// The frame carries a two-byte length prefix, the UTF-16 code units, and a
/// two-byte NUL terminator.
pub fn text16_encoded_len(units: usize) -> Option<usize> {
    units.checked_mul(2)?.checked_add(4)
}

/// Encoded length of a `push_text8` field.
///
/// Same layout as [`text16_encoded_len`] with a one-byte length prefix.
pub fn text8_encoded_len(units: usize) -> Option<usize> {
    units.checked_mul(2)?.checked_add(3)
}

/// Unprotected `cmd 2` plaintext length.
///
/// `BE16 count | BE16 count | BE32 size | BE16 0 | name16 | owner8 | receiver16`.
pub fn upload_apply_plaintext_len(
    file_name_units: usize,
    owner_units: usize,
    receiver_units: usize,
) -> Option<usize> {
    10_usize
        .checked_add(text16_encoded_len(file_name_units)?)?
        .checked_add(text8_encoded_len(owner_units)?)?
        .checked_add(text16_encoded_len(receiver_units)?)
}

/// Plaintext `cmd 3` body length for one fragment carrying `chunk_bytes` bytes.
///
/// `FID16 | BE32 total | BE32 index | BE32 0 | BE16 length | bytes`.
pub fn upload_chunk_body_len(fid_units: usize, chunk_bytes: usize) -> Option<usize> {
    text16_encoded_len(fid_units)?
        .checked_add(12)?
        .checked_add(2)?
        .checked_add(chunk_bytes)
}

/// Unprotected `cmd 8` plaintext length: the UTF-16 FID only.
pub fn upload_finish_plaintext_len(fid_units: usize) -> Option<usize> {
    text16_encoded_len(fid_units)
}

/// Builds and frames one 8003 command with the shared header shape.
pub fn build_upload_frame(
    command: u16,
    body: &[u8],
    sequence: u16,
) -> Result<Vec<u8>, ImageUploadError> {
    encode(
        &FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: command,
            sequence,
            opaque: 0,
        },
        body,
    )
    .map_err(ImageUploadError::Frame)
}

fn check_text(field: &'static str, units: &[u16], required: bool) -> Result<(), ImageUploadError> {
    if units.is_empty() {
        if required {
            return Err(ImageUploadError::EmptyField { field });
        }
        return Ok(());
    }
    if units.len() > MAX_UPLOAD_STRING_UNITS {
        return Err(ImageUploadError::FieldTooLong {
            field,
            units: units.len(),
        });
    }
    if units.contains(&0) {
        return Err(ImageUploadError::NulInField { field });
    }
    Ok(())
}

fn push_text16(out: &mut Vec<u8>, units: &[u16]) -> Result<(), ImageUploadError> {
    let byte_len = units
        .len()
        .checked_mul(2)
        .and_then(|len| len.checked_add(2))
        .ok_or(ImageUploadError::LengthOverflow)?;
    let prefix = u16::try_from(byte_len).map_err(|_| ImageUploadError::LengthOverflow)?;
    out.extend_from_slice(&prefix.to_be_bytes());
    push_units(out, units);
    Ok(())
}

fn push_text8(out: &mut Vec<u8>, units: &[u16]) -> Result<(), ImageUploadError> {
    let byte_len = units
        .len()
        .checked_mul(2)
        .and_then(|len| len.checked_add(2))
        .ok_or(ImageUploadError::LengthOverflow)?;
    let prefix = u8::try_from(byte_len).map_err(|_| ImageUploadError::LengthOverflow)?;
    out.push(prefix);
    push_units(out, units);
    Ok(())
}

fn push_units(out: &mut Vec<u8>, units: &[u16]) {
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0_u16.to_le_bytes());
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ImageUploadError> {
        let end = self
            .at
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(ImageUploadError::ReplyLength {
                len: self.bytes.len(),
            })?;
        let slice = &self.bytes[self.at..end];
        self.at = end;
        Ok(slice)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], ImageUploadError> {
        self.take(len)
    }

    fn u16(&mut self) -> Result<u16, ImageUploadError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ImageUploadError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i32(&mut self) -> Result<i32, ImageUploadError> {
        Ok(self.u32()? as i32)
    }

    fn text16(&mut self, field: &'static str) -> Result<Vec<u16>, ImageUploadError> {
        let byte_len = self.u16()? as usize;
        if !byte_len.is_multiple_of(2) || byte_len < 2 {
            return Err(ImageUploadError::ReplyText { field });
        }
        let raw = self.bytes(byte_len)?;
        if raw[byte_len - 2..] != [0, 0] {
            return Err(ImageUploadError::ReplyText { field });
        }
        let units: Vec<u16> = raw[..byte_len - 2]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        if units.contains(&0) {
            return Err(ImageUploadError::ReplyText { field });
        }
        Ok(units)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::decode;
    use crate::info_server::symmetry::{ciphertext_len, decrypt2, encrypt2};

    const SESSION_KEY: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    const PREFIX: [u8; 8] = [0x5a, 0xa5, 0x0f, 0xf0, 0x3c, 0xc3, 0x69, 0x96];

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn apply() -> UploadApply<'static> {
        UploadApply {
            receiver_count: 1,
            file_size: 7058,
            file_name: &FILE_NAME,
            owner_text: &[],
            receiver_text: &[],
        }
    }

    const FILE_NAME: [u16; 8] = [115, 104, 111, 116, 46, 112, 110, 103];

    fn sample_apply() -> UploadApply<'static> {
        UploadApply {
            receiver_count: 1,
            file_size: 7058,
            file_name: &FILE_NAME,
            owner_text: &[],
            receiver_text: &[],
        }
    }

    #[test]
    fn apply_plaintext_has_the_proven_field_order() {
        let plaintext = sample_apply().plaintext().expect("plaintext");
        assert_eq!(&plaintext[0..2], &[0, 1]);
        assert_eq!(&plaintext[2..4], &[0, 1]);
        assert_eq!(&plaintext[4..8], &7058_u32.to_be_bytes());
        assert_eq!(&plaintext[8..10], &[0, 0]);
        assert_eq!(&plaintext[10..12], &[0, 18]);
        assert_eq!(
            &plaintext[12..28],
            &units("shot.png")
                .iter()
                .flat_map(|u| u.to_le_bytes())
                .collect::<Vec<_>>()[..]
        );
        assert_eq!(&plaintext[28..], &[0, 0, 2, 0, 0, 0, 2, 0, 0]);
    }

    #[test]
    fn apply_plaintext_carries_the_receiver_count_twice_and_param_four_zero() {
        let plaintext = apply().plaintext().expect("plaintext");
        assert_eq!(&plaintext[0..2], &plaintext[2..4]);
        assert_eq!(&plaintext[8..10], &[0, 0]);
    }

    #[test]
    fn apply_body_round_trips_under_the_session_key() {
        let body = sample_apply()
            .body(&Key16::from_bytes(SESSION_KEY), PREFIX)
            .expect("body");
        let plaintext = decrypt2(&body, &SESSION_KEY).expect("open");
        assert_eq!(plaintext, sample_apply().plaintext().expect("plaintext"));
    }

    #[test]
    fn apply_rejects_empty_oversized_and_nul_fields() {
        let mut fields = sample_apply();
        fields.file_name = &[];
        assert_eq!(
            fields.plaintext().err(),
            Some(ImageUploadError::EmptyField { field: "file name" })
        );

        let long = vec![b'a' as u16; MAX_UPLOAD_STRING_UNITS + 1];
        fields.file_name = &long;
        assert_eq!(
            fields.plaintext().err(),
            Some(ImageUploadError::FieldTooLong {
                field: "file name",
                units: MAX_UPLOAD_STRING_UNITS + 1,
            })
        );

        let nul = [b'a' as u16, 0, b'b' as u16];
        fields.file_name = &nul;
        assert_eq!(
            fields.plaintext().err(),
            Some(ImageUploadError::NulInField { field: "file name" })
        );
    }

    #[test]
    fn the_encoded_length_helpers_match_the_builders() {
        let file_name = vec![b'a' as u16; MAX_UPLOAD_STRING_UNITS];
        let owner = units("owner");
        let receiver: Vec<u16> = "192.0.2.10".encode_utf16().collect();
        let apply = UploadApply {
            receiver_count: 1,
            file_size: 4096,
            file_name: &file_name,
            owner_text: &owner,
            receiver_text: &receiver,
        };
        assert_eq!(
            upload_apply_plaintext_len(file_name.len(), owner.len(), receiver.len()),
            Some(apply.plaintext().expect("plaintext").len())
        );
        // The terminator is part of both text forms, so empty fields still cost
        // their prefix plus the two NUL bytes.
        assert_eq!(text16_encoded_len(0), Some(4));
        assert_eq!(text8_encoded_len(0), Some(3));

        let fid = vec![b'f' as u16; MAX_UPLOAD_STRING_UNITS];
        for chunk in [&[][..], &[0x11_u8; 1][..], &[0x22_u8; 1024][..]] {
            let body = build_upload_chunk_body(&fid, 3, 1, chunk).expect("chunk body");
            assert_eq!(
                upload_chunk_body_len(fid.len(), chunk.len()),
                Some(body.len())
            );
        }

        let finish_plaintext = upload_finish_plaintext_len(fid.len()).expect("finish length");
        let finish = build_upload_finish_body(&fid, &Key16::from_bytes(SESSION_KEY), PREFIX)
            .expect("finish body");
        assert_eq!(
            finish.len(),
            ciphertext_len(finish_plaintext).expect("cipher length")
        );
    }

    #[test]
    fn apply_reply_opens_to_fid_and_key() {
        let fid = units("00000000-1111-4222-8333-444444444444");
        let key = units("synthetic-key-01");
        let mut plaintext = 0_i32.to_be_bytes().to_vec();
        push_text16(&mut plaintext, &fid).expect("fid");
        push_text16(&mut plaintext, &key).expect("key");
        plaintext.extend_from_slice(&0_u32.to_be_bytes());
        let body = encrypt2(&plaintext, &SESSION_KEY, PREFIX);
        let grant =
            parse_upload_apply_reply(&body, &Key16::from_bytes(SESSION_KEY)).expect("grant");
        assert_eq!(grant.fid(), &fid[..]);
        assert_eq!(grant.file_key(), &key[..]);
    }

    #[test]
    fn negative_apply_status_is_refused() {
        let mut plaintext = (-3_i32).to_be_bytes().to_vec();
        plaintext.extend_from_slice(&[0, 2, 0, 0]);
        let body = encrypt2(&plaintext, &SESSION_KEY, PREFIX);
        assert_eq!(
            parse_upload_apply_reply(&body, &Key16::from_bytes(SESSION_KEY)).err(),
            Some(ImageUploadError::Refused { status: -3 })
        );
    }

    #[test]
    fn a_truncated_or_empty_grant_is_rejected() {
        let body = encrypt2(&[0, 0, 0, 0], &SESSION_KEY, PREFIX);
        assert_eq!(
            parse_upload_apply_reply(&body, &Key16::from_bytes(SESSION_KEY)).err(),
            Some(ImageUploadError::ReplyLength { len: 4 })
        );

        let mut empty = 0_i32.to_be_bytes().to_vec();
        push_text16(&mut empty, &[]).expect("empty fid");
        push_text16(&mut empty, &units("key")).expect("key");
        empty.extend_from_slice(&0_u32.to_be_bytes());
        let body = encrypt2(&empty, &SESSION_KEY, PREFIX);
        assert_eq!(
            parse_upload_apply_reply(&body, &Key16::from_bytes(SESSION_KEY)).err(),
            Some(ImageUploadError::EmptyGrant { field: "FID" })
        );
    }

    #[test]
    fn a_chunk_has_the_proven_plaintext_layout() {
        let fid = units("FID-1");
        let body = build_upload_chunk_body(&fid, 7, 3, &[1, 2, 3, 4]).expect("chunk");
        assert_eq!(&body[0..2], &[0, 12]);
        assert_eq!(
            &body[2..12],
            &fid.iter().flat_map(|u| u.to_le_bytes()).collect::<Vec<_>>()[..]
        );
        assert_eq!(&body[12..14], &[0, 0]);
        assert_eq!(&body[14..18], &7_u32.to_be_bytes());
        assert_eq!(&body[18..22], &3_u32.to_be_bytes());
        assert_eq!(&body[22..26], &[0, 0, 0, 0]);
        assert_eq!(&body[26..28], &[0, 4]);
        assert_eq!(&body[28..], &[1, 2, 3, 4]);
    }

    #[test]
    fn a_chunk_larger_than_1024_bytes_is_rejected() {
        let data = vec![0_u8; IMAGE_UPLOAD_CHUNK_BYTES + 1];
        assert_eq!(
            build_upload_chunk_body(&units("FID"), 1, 0, &data).err(),
            Some(ImageUploadError::ChunkTooLarge {
                actual: IMAGE_UPLOAD_CHUNK_BYTES + 1,
            })
        );
    }

    #[test]
    fn finish_request_is_the_protected_fid() {
        let fid = units("00000000-1111-4222-8333-444444444444");
        let body = build_upload_finish_body(&fid, &Key16::from_bytes(SESSION_KEY), PREFIX)
            .expect("finish");
        let plaintext = decrypt2(&body, &SESSION_KEY).expect("open");
        assert_eq!(plaintext.len(), 2 + 2 * fid.len() + 2);
        assert_eq!(&plaintext[0..2], &[0, 74]);
    }

    #[test]
    fn finish_reply_status_rules_are_explicit() {
        let key = Key16::from_bytes(SESSION_KEY);
        let success = encrypt2(&[0, 0, 0, 0, 0, 0], &SESSION_KEY, PREFIX);
        assert_eq!(
            parse_upload_finish_reply(&success, &key)
                .expect("status 0")
                .detail,
            Vec::<u8>::new()
        );

        let failure = encrypt2(&(-1_i32).to_be_bytes(), &SESSION_KEY, PREFIX);
        assert_eq!(
            parse_upload_finish_reply(&failure, &key).err(),
            Some(ImageUploadError::Refused { status: -1 })
        );

        let unexpected = encrypt2(&1_i32.to_be_bytes(), &SESSION_KEY, PREFIX);
        assert_eq!(
            parse_upload_finish_reply(&unexpected, &key).err(),
            Some(ImageUploadError::UnexpectedStatus { status: 1 })
        );

        let short = encrypt2(&[0, 0], &SESSION_KEY, PREFIX);
        assert_eq!(
            parse_upload_finish_reply(&short, &key).err(),
            Some(ImageUploadError::ReplyLength { len: 2 })
        );
    }

    #[test]
    fn finish_reply_keeps_the_detail_bytes() {
        let body = encrypt2(&[0, 0, 0, 0, 0, 3, 9, 8, 7], &SESSION_KEY, PREFIX);
        assert_eq!(
            parse_upload_finish_reply(&body, &Key16::from_bytes(SESSION_KEY))
                .expect("detail")
                .detail,
            vec![9, 8, 7]
        );
    }

    #[test]
    fn chunk_counts_follow_the_native_rounding() {
        assert_eq!(upload_chunk_count(0), 0);
        assert_eq!(upload_chunk_count(1), 1);
        assert_eq!(upload_chunk_count(1024), 1);
        assert_eq!(upload_chunk_count(1025), 2);
        assert_eq!(upload_chunk_count(7168), 7);
        assert_eq!(upload_chunk_count(7058), 7);
    }

    #[test]
    fn upload_frames_keep_the_command_and_sequence() {
        let frame = build_upload_frame(IMAGE_UPLOAD_APPLY_COMMAND, &[1, 2, 3], 0).expect("frame");
        let decoded = decode(&frame, 8192).expect("decode");
        assert_eq!(decoded.header.type_word, IMAGE_UPLOAD_APPLY_COMMAND);
        assert_eq!(decoded.header.sequence, 0);
        assert_eq!(decoded.body, &[1, 2, 3]);
    }
}
