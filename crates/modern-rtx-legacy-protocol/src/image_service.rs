//! Port-8003 file-service request/reply codec.
//!
//! The chat `<Img>` descriptor names a transfer by `FID` and authorises it with
//! the per-transfer `KEY`. `FileCom!FUN_1000A130` builds the `0x0004` request
//! as one protected plaintext:
//!
//! ```text
//! BE16(2 * fid.len() + 2) | UTF-16LE FID | 00 00 |
//! BE16(2 * key.len() + 2) | UTF-16LE KEY | 00 00 |
//! BE32(0)
//! ```
//!
//! and protects it with `oi_symmetry_encrypt2` under the 16-byte session key
//! returned by the port's handshake (the same `enc2` wrapper as [`crate::info_server`]).
//! The captured 128-byte body is `enc2` of 116 plaintext bytes.
//!
//! The `0x0004` reply opens to three big-endian dwords; the first is a status
//! (`FileCom!FUN_1000a410` requires it to be non-negative) and the other two are
//! carried but have no established meaning here.
//!
//! # Secrets
//!
//! The `KEY` is a per-transfer secret. [`ImageRequest`] deliberately has no
//! `Debug` or `Display`, and no error in this module carries the key bytes or
//! the session key.
//!
//! # Challenge dword
//!
//! `x` is the first `BE32` of the session's `0x0400` status-0 prelogin reply —
//! the client's UIN, so [`build_image_challenge`] takes it
//! as a caller-supplied value from the same login session. The layout alone is
//! what this module proves.

use core::fmt;

use crate::frame::{FrameError, FrameHeader, encode};
use crate::info_server::symmetry::{self, DecryptError};
use crate::tea::Key16;

/// Command word of the file-service handshake.
pub const IMAGE_HANDSHAKE_COMMAND: u16 = 0x0001;

/// Command word of the transfer request.
pub const IMAGE_REQUEST_COMMAND: u16 = 0x0004;

/// Command word of one transfer fragment.
pub const IMAGE_FRAGMENT_REPLY_COMMAND: u16 = 0x0005;

/// Exact plaintext length of the `0x0004` reply: three big-endian dwords.
pub const IMAGE_REPLY_PLAINTEXT_LEN: usize = 12;

/// Ciphertext length of the `0x0004` reply (`enc2` of 12 bytes).
pub const IMAGE_REPLY_CIPHERTEXT_LEN: usize = 24;

/// Plaintext length of the captured `0x0004` request.
pub const CAPTURED_REQUEST_PLAINTEXT_LEN: usize = 116;

/// Ciphertext length of the captured `0x0004` request.
pub const CAPTURED_REQUEST_CIPHERTEXT_LEN: usize = 128;

/// Largest accepted FID or `KEY`, in UTF-16 code units.
pub const MAX_IMAGE_REQUEST_UNITS: usize = 1024;

/// Failure while building a request or opening a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageServiceError {
    /// A request string is empty.
    EmptyField {
        /// Offending field name.
        field: &'static str,
    },
    /// A request string exceeds [`MAX_IMAGE_REQUEST_UNITS`].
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
    /// The request plaintext does not fit the `BE16` length prefixes.
    LengthOverflow,
    /// The reply ciphertext failed structural validation.
    Decrypt(DecryptError),
    /// The reply plaintext is not exactly [`IMAGE_REPLY_PLAINTEXT_LEN`] bytes.
    ReplyLength {
        /// Derived plaintext length.
        len: usize,
    },
    /// The request frame could not be encoded.
    Frame(FrameError),
}

impl fmt::Display for ImageServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField { field } => write!(f, "image request {field} is empty"),
            Self::FieldTooLong { field, units } => {
                write!(f, "image request {field} has {units} code units")
            }
            Self::NulInField { field } => write!(f, "image request {field} contains a NUL"),
            Self::LengthOverflow => f.write_str("image request length overflow"),
            Self::Decrypt(error) => write!(f, "image reply decrypt: {error}"),
            Self::ReplyLength { len } => {
                write!(
                    f,
                    "image reply plaintext length {len}, expected {IMAGE_REPLY_PLAINTEXT_LEN}"
                )
            }
            Self::Frame(error) => write!(f, "image request frame: {error}"),
        }
    }
}

impl std::error::Error for ImageServiceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decrypt(error) => Some(error),
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DecryptError> for ImageServiceError {
    fn from(value: DecryptError) -> Self {
        Self::Decrypt(value)
    }
}

/// A `0x0004` request: the transfer id, the secret key and the session key.
///
/// The container has no `Debug` or `Display` implementation, so neither the
/// `KEY` nor the session key can reach an incidental log through this type.
pub struct ImageRequest {
    fid: Vec<u16>,
    file_key: Vec<u16>,
    session_key: Key16,
}

impl ImageRequest {
    /// Builds one request from explicit UTF-16 fields.
    pub fn new(
        fid: &[u16],
        file_key: &[u16],
        session_key: &Key16,
    ) -> Result<Self, ImageServiceError> {
        check_units("FID", fid, true)?;
        check_units("KEY", file_key, true)?;
        Ok(Self {
            fid: fid.to_vec(),
            file_key: file_key.to_vec(),
            session_key: *session_key,
        })
    }

    fn plaintext(&self) -> Result<Vec<u8>, ImageServiceError> {
        let mut body = Vec::new();
        push_string(&mut body, &self.fid)?;
        push_string(&mut body, &self.file_key)?;
        body.extend_from_slice(&0_u32.to_be_bytes());
        Ok(body)
    }

    /// Builds the protected `0x0004` body.
    ///
    /// `prefix` is the 8-byte `enc2` prefix; a live caller must fill it from a
    /// CSPRNG. The captured plaintext/ciphertext lengths are
    /// [`CAPTURED_REQUEST_PLAINTEXT_LEN`] / [`CAPTURED_REQUEST_CIPHERTEXT_LEN`].
    pub fn body(&self, prefix: [u8; 8]) -> Result<Vec<u8>, ImageServiceError> {
        let plaintext = self.plaintext()?;
        Ok(symmetry::encrypt2(
            &plaintext,
            self.session_key.as_bytes(),
            prefix,
        ))
    }
}

fn check_units(
    field: &'static str,
    units: &[u16],
    required: bool,
) -> Result<(), ImageServiceError> {
    if units.is_empty() {
        if required {
            return Err(ImageServiceError::EmptyField { field });
        }
        return Ok(());
    }
    if units.len() > MAX_IMAGE_REQUEST_UNITS {
        return Err(ImageServiceError::FieldTooLong {
            field,
            units: units.len(),
        });
    }
    if units.contains(&0) {
        return Err(ImageServiceError::NulInField { field });
    }
    Ok(())
}

fn push_string(out: &mut Vec<u8>, units: &[u16]) -> Result<(), ImageServiceError> {
    let units_len = units
        .len()
        .checked_mul(2)
        .ok_or(ImageServiceError::LengthOverflow)?;
    let byte_len = units_len
        .checked_add(2)
        .ok_or(ImageServiceError::LengthOverflow)?;
    let prefix = u16::try_from(byte_len).map_err(|_| ImageServiceError::LengthOverflow)?;
    out.extend_from_slice(&prefix.to_be_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0_u16.to_le_bytes());
    Ok(())
}

/// The three dwords of a `0x0004` reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageReply {
    /// First dword, interpreted as a signed status.
    ///
    /// `FileCom!FUN_1000a410` requires it to be non-negative. A negative value
    /// is returned as data, not hidden as a parse failure.
    pub status: i32,
    /// Second dword; meaning unproven.
    pub block: u32,
    /// Third dword; meaning unproven.
    pub extra: u32,
}

impl ImageReply {
    /// Whether the status is non-negative, the only acceptance rule in code.
    pub fn is_non_negative(self) -> bool {
        self.status >= 0
    }
}

/// Opens the protected `0x0004` reply and reads its three dwords.
pub fn parse_image_reply(
    body: &[u8],
    session_key: &Key16,
) -> Result<ImageReply, ImageServiceError> {
    let plaintext = symmetry::decrypt2(body, session_key.as_bytes())?;
    if plaintext.len() != IMAGE_REPLY_PLAINTEXT_LEN {
        return Err(ImageServiceError::ReplyLength {
            len: plaintext.len(),
        });
    }
    let status = i32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
    let block = u32::from_be_bytes([plaintext[4], plaintext[5], plaintext[6], plaintext[7]]);
    let extra = u32::from_be_bytes([plaintext[8], plaintext[9], plaintext[10], plaintext[11]]);
    Ok(ImageReply {
        status,
        block,
        extra,
    })
}

/// Builds the 16-byte handshake challenge plaintext.
///
/// The challenge shape is `BE32(0) | BE32(x) | 8 zero bytes`; the
/// first dword is gated to 0 on the normal FileCom path, and `x` is
/// the session's prelogin `first_u32` (the UIN), which FileCom reads through
/// `IRTXCRoot::UIN()`. The caller supplies it so it always comes from the same
/// login session as `Token`/`TokenKcs`.
pub fn build_image_challenge(x: u32) -> [u8; 16] {
    let mut challenge = [0_u8; 16];
    challenge[4..8].copy_from_slice(&x.to_be_bytes());
    challenge
}

/// Builds and frames one ordinary 8003 request.
pub fn build_image_frame(
    command: u16,
    body: &[u8],
    sequence: u16,
) -> Result<Vec<u8>, ImageServiceError> {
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
    .map_err(ImageServiceError::Frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::decode;
    use crate::info_server::symmetry::decrypt2;

    const SESSION_KEY: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    const PREFIX: [u8; 8] = [0x5a, 0xa5, 0x0f, 0xf0, 0x3c, 0xc3, 0x69, 0x96];

    fn fid() -> Vec<u16> {
        "8475D2DF-BE81-4D84-9652-4A74DDF5ABB1"
            .encode_utf16()
            .collect()
    }

    fn key() -> Vec<u16> {
        "0123456789abcdef".encode_utf16().collect()
    }

    #[test]
    fn the_captured_request_round_trips() {
        let key16 = Key16::from_bytes(SESSION_KEY);
        let request = ImageRequest::new(&fid(), &key(), &key16).expect("request");
        let body = request.body(PREFIX).expect("body");
        assert_eq!(body.len(), CAPTURED_REQUEST_CIPHERTEXT_LEN);
        let plaintext = decrypt2(&body, &SESSION_KEY).expect("open");
        assert_eq!(plaintext.len(), CAPTURED_REQUEST_PLAINTEXT_LEN);
        assert_eq!(&plaintext[0..2], &[0x00, 0x4a]);
        assert_eq!(
            &plaintext[2..74],
            &fid()
                .iter()
                .flat_map(|u| u.to_le_bytes())
                .collect::<Vec<_>>()[..]
        );
        assert_eq!(&plaintext[76..78], &[0x00, 0x22]);
        assert_eq!(
            &plaintext[78..110],
            &key()
                .iter()
                .flat_map(|u| u.to_le_bytes())
                .collect::<Vec<_>>()[..]
        );
        assert_eq!(&plaintext[110..112], &[0, 0]);
        assert_eq!(&plaintext[112..], &[0, 0, 0, 0]);
    }

    #[test]
    fn empty_or_nul_fields_are_rejected() {
        let key16 = Key16::from_bytes(SESSION_KEY);
        assert_eq!(
            ImageRequest::new(&[], &key(), &key16).err(),
            Some(ImageServiceError::EmptyField { field: "FID" })
        );
        assert_eq!(
            ImageRequest::new(&fid(), &[0x41, 0], &key16).err(),
            Some(ImageServiceError::NulInField { field: "KEY" })
        );
    }

    #[test]
    fn the_reply_is_three_big_endian_dwords() {
        let plaintext = [0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 9];
        let key16 = Key16::from_bytes(SESSION_KEY);
        let body = crate::info_server::symmetry::encrypt2(&plaintext, &SESSION_KEY, PREFIX);
        let reply = parse_image_reply(&body, &key16).expect("reply");
        assert_eq!(
            reply,
            ImageReply {
                status: 0,
                block: 7,
                extra: 9,
            }
        );
        assert!(reply.is_non_negative());
    }

    #[test]
    fn a_short_reply_is_rejected() {
        let key16 = Key16::from_bytes(SESSION_KEY);
        let body = crate::info_server::symmetry::encrypt2(&[0_u8; 8], &SESSION_KEY, PREFIX);
        assert_eq!(
            parse_image_reply(&body, &key16).err(),
            Some(ImageServiceError::ReplyLength { len: 8 })
        );
    }

    #[test]
    fn the_request_frame_keeps_the_command() {
        let frame = build_image_frame(IMAGE_REQUEST_COMMAND, &[1, 2, 3], 5).expect("frame");
        let decoded = decode(&frame, 8192).expect("decode");
        assert_eq!(decoded.header.type_word, IMAGE_REQUEST_COMMAND);
        assert_eq!(decoded.header.sequence, 5);
        assert_eq!(decoded.body, &[1, 2, 3]);
    }

    #[test]
    fn the_challenge_is_the_observed_sixteen_bytes() {
        assert_eq!(
            build_image_challenge(0x0102_0304),
            [0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }
}
