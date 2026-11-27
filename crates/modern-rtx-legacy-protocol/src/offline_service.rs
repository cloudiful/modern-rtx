//! Port-8015 offline-message download codec.
//!
//! `OffMsgModule.dll` drives an embedded `CInfoSvrApiEngine` on port 8015
//! (`REPORT-8015.md` §1–§9):
//!
//! ```text
//! cmd 0  C→S  plaintext [BE16 len][Token][BE16 len][enc2(TokenKcs, challenge)]
//! cmd 0  S→C  enc2(TokenKcs, BE32 status | 16-byte session key)
//! cmd 3  C→S  enc2(session key, [BE16 len][UTF-16 category][BE16 len][UTF-16 identifier])
//! cmd 3  S→C  enc2(session key, BE32 status | BE32 fileSize | BE16 nameLen | UTF-16 name)
//! cmd 4  C→S  enc2(session key, BE32 blockIndex)
//! cmd 4  S→C  plaintext BE32 blockIndex | BE32 status | BE16 chunkLen | chunk
//! ```
//!
//! A `cmd 3` download is a whole file identified by `(category, identifier)`.
//! The categories used for private chat are `OffMsgIndex` (`<account>.xml`) and
//! `OffMsgFile` (`<account>.txt`); the index records carry `(Addr, Len)` byte
//! ranges into the file, and each range is an independent zlib stream.
//!
//! # Challenge dword
//!
//! `x` is the first `BE32` of the session's `0x0400` status-0 prelogin reply —
//! the client's UIN; [`build_offline_challenge`] takes it
//! as a caller-supplied value from the same login session. No live server has
//! been contacted by this crate.
//!
//! # Secrets
//!
//! No type here has `Debug`/`Display`: the handshake token, `TokenKcs`, the
//! session key and the downloaded content never reach an incidental log.

use core::fmt;

use crate::frame::{FrameError, FrameHeader, encode};
use crate::info_server::symmetry::{self, DecryptError};
use crate::tea::Key16;

/// Handshake command of the 8015 info service.
pub const OFFLINE_HANDSHAKE_COMMAND: u16 = 0x0000;

/// Start-download command.
pub const OFFLINE_DOWNLOAD_COMMAND: u16 = 0x0003;

/// Fetch-one-block command.
pub const OFFLINE_BLOCK_COMMAND: u16 = 0x0004;

/// Size of one `cmd 4` block (`FUN_1000CE13`).
pub const OFFLINE_BLOCK_SIZE: usize = 0xC00;

/// Private-chat index category.
pub const OFFLINE_CATEGORY_INDEX: &str = "OffMsgIndex";

/// Private-chat file category.
pub const OFFLINE_CATEGORY_FILE: &str = "OffMsgFile";

/// Index identifier suffix.
pub const OFFLINE_INDEX_SUFFIX: &str = ".xml";

/// File identifier suffix.
pub const OFFLINE_FILE_SUFFIX: &str = ".txt";

/// Largest accepted category or identifier, in UTF-16 code units.
pub const MAX_OFFLINE_REQUEST_UNITS: usize = 1024;

/// Largest accepted `cmd 3` name, in UTF-16 code units.
pub const MAX_OFFLINE_REPLY_NAME_UNITS: usize = 1024;

/// Failure while building an offline request or opening a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineServiceError {
    /// A request string is empty.
    EmptyField {
        /// Offending field.
        field: &'static str,
    },
    /// A request string exceeds [`MAX_OFFLINE_REQUEST_UNITS`].
    FieldTooLong {
        /// Offending field.
        field: &'static str,
        /// Supplied code units.
        units: usize,
    },
    /// A request string contains a NUL code unit.
    NulInField {
        /// Offending field.
        field: &'static str,
    },
    /// A length prefix cannot represent the string.
    LengthOverflow,
    /// A `cmd 3` or `cmd 4` reply ciphertext failed structural validation.
    Decrypt(DecryptError),
    /// A `cmd 3` plaintext ends at an impossible length.
    DownloadReplyLength {
        /// Derived plaintext length.
        len: usize,
    },
    /// A `cmd 3` name length is odd, too long, or disagrees with the body.
    NameLength {
        /// Declared name byte length.
        len: usize,
    },
    /// A `cmd 4` reply is too short for its fixed header.
    BlockTooShort {
        /// Supplied body length.
        len: usize,
    },
    /// A `cmd 4` chunk length is too long for the body.
    BlockLength {
        /// Declared chunk length.
        len: usize,
        /// Remaining bytes.
        remaining: usize,
    },
    /// A request frame could not be encoded.
    Frame(FrameError),
    /// The handshake body could not be built.
    Handshake(crate::info_server::HandshakeError),
}

impl fmt::Display for OfflineServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField { field } => write!(f, "offline request {field} is empty"),
            Self::FieldTooLong { field, units } => {
                write!(f, "offline request {field} has {units} code units")
            }
            Self::NulInField { field } => write!(f, "offline request {field} contains a NUL"),
            Self::LengthOverflow => f.write_str("offline request length overflow"),
            Self::Decrypt(error) => write!(f, "offline reply decrypt: {error}"),
            Self::DownloadReplyLength { len } => {
                write!(f, "offline cmd-3 plaintext length {len}")
            }
            Self::NameLength { len } => write!(f, "offline cmd-3 name length {len}"),
            Self::BlockTooShort { len } => write!(f, "offline cmd-4 body length {len}"),
            Self::BlockLength { len, remaining } => {
                write!(f, "offline cmd-4 chunk length {len} with {remaining} bytes")
            }
            Self::Frame(error) => write!(f, "offline frame: {error}"),
            Self::Handshake(error) => write!(f, "offline handshake: {error}"),
        }
    }
}

impl std::error::Error for OfflineServiceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decrypt(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Handshake(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DecryptError> for OfflineServiceError {
    fn from(value: DecryptError) -> Self {
        Self::Decrypt(value)
    }
}

impl From<FrameError> for OfflineServiceError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

impl From<crate::info_server::HandshakeError> for OfflineServiceError {
    fn from(value: crate::info_server::HandshakeError) -> Self {
        Self::Handshake(value)
    }
}

/// Builds the 16-byte challenge plaintext for the 8015 handshake.
///
/// The proven shape is `BE32(0) | BE32(x) | 8 zero bytes`; `x` is the session's
/// prelogin `first_u32` (the UIN), supplied by the caller so it
/// always matches the same login session as the token.
pub fn build_offline_challenge(x: u32) -> [u8; 16] {
    let mut challenge = [0_u8; 16];
    challenge[4..8].copy_from_slice(&x.to_be_bytes());
    challenge
}

/// Builds the protected `cmd 3` body.
pub fn build_download_body(
    category: &[u16],
    identifier: &[u16],
    session_key: &Key16,
    prefix: [u8; 8],
) -> Result<Vec<u8>, OfflineServiceError> {
    check_field("category", category)?;
    check_field("identifier", identifier)?;
    let mut plaintext = Vec::new();
    push_string(&mut plaintext, category)?;
    push_string(&mut plaintext, identifier)?;
    Ok(symmetry::encrypt2(
        &plaintext,
        session_key.as_bytes(),
        prefix,
    ))
}

/// Builds the protected `cmd 4` body for one block index.
pub fn build_block_body(block_index: u32, session_key: &Key16, prefix: [u8; 8]) -> Vec<u8> {
    symmetry::encrypt2(&block_index.to_be_bytes(), session_key.as_bytes(), prefix)
}

fn check_field(field: &'static str, units: &[u16]) -> Result<(), OfflineServiceError> {
    if units.is_empty() {
        return Err(OfflineServiceError::EmptyField { field });
    }
    if units.len() > MAX_OFFLINE_REQUEST_UNITS {
        return Err(OfflineServiceError::FieldTooLong {
            field,
            units: units.len(),
        });
    }
    if units.contains(&0) {
        return Err(OfflineServiceError::NulInField { field });
    }
    Ok(())
}

fn push_string(out: &mut Vec<u8>, units: &[u16]) -> Result<(), OfflineServiceError> {
    let byte_len = units
        .len()
        .checked_mul(2)
        .and_then(|len| len.checked_add(2))
        .ok_or(OfflineServiceError::LengthOverflow)?;
    let prefix = u16::try_from(byte_len).map_err(|_| OfflineServiceError::LengthOverflow)?;
    out.extend_from_slice(&prefix.to_be_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0_u16.to_le_bytes());
    Ok(())
}

/// Builds and frames one plaintext handshake request.
pub fn build_handshake_frame(
    token: &[u8],
    challenge_ciphertext: &[u8],
    sequence: u16,
) -> Result<Vec<u8>, OfflineServiceError> {
    let body = crate::info_server::build_handshake_body(token, challenge_ciphertext)?;
    Ok(encode(
        &FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: OFFLINE_HANDSHAKE_COMMAND,
            sequence,
            opaque: 0,
        },
        &body,
    )?)
}

/// Builds and frames one `cmd 3` download request.
pub fn build_download_frame(
    category: &[u16],
    identifier: &[u16],
    session_key: &Key16,
    prefix: [u8; 8],
    sequence: u16,
) -> Result<Vec<u8>, OfflineServiceError> {
    let body = build_download_body(category, identifier, session_key, prefix)?;
    Ok(encode(
        &FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: OFFLINE_DOWNLOAD_COMMAND,
            sequence,
            opaque: 0,
        },
        &body,
    )?)
}

/// Builds and frames one `cmd 4` block request.
pub fn build_block_frame(
    block_index: u32,
    session_key: &Key16,
    prefix: [u8; 8],
    sequence: u16,
) -> Result<Vec<u8>, OfflineServiceError> {
    let body = build_block_body(block_index, session_key, prefix);
    Ok(encode(
        &FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: OFFLINE_BLOCK_COMMAND,
            sequence,
            opaque: 0,
        },
        &body,
    )?)
}

/// One opened `cmd 3` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadReply {
    /// Status word; success is exactly `0`.
    pub status: i32,
    /// Declared file size in bytes.
    pub file_size: u32,
    /// Declared local file name.
    pub name: Vec<u16>,
}

impl DownloadReply {
    /// Whether the server reported success.
    pub fn is_ok(&self) -> bool {
        self.status == 0
    }
}

/// Opens the protected `cmd 3` reply.
pub fn parse_download_reply(
    body: &[u8],
    session_key: &Key16,
) -> Result<DownloadReply, OfflineServiceError> {
    let plaintext = symmetry::decrypt2(body, session_key.as_bytes())?;
    if plaintext.len() == 4 {
        let status = i32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
        return Ok(DownloadReply {
            status,
            file_size: 0,
            name: Vec::new(),
        });
    }
    if plaintext.len() < 10 {
        return Err(OfflineServiceError::DownloadReplyLength {
            len: plaintext.len(),
        });
    }
    let status = i32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
    let file_size = u32::from_be_bytes([plaintext[4], plaintext[5], plaintext[6], plaintext[7]]);
    let name_len = usize::from(u16::from_be_bytes([plaintext[8], plaintext[9]]));
    if !name_len.is_multiple_of(2)
        || name_len > MAX_OFFLINE_REPLY_NAME_UNITS * 2
        || 10 + name_len != plaintext.len()
    {
        return Err(OfflineServiceError::NameLength { len: name_len });
    }
    let mut name = Vec::with_capacity(name_len / 2);
    for pair in plaintext[10..].as_chunks::<2>().0 {
        name.push(u16::from_le_bytes(*pair));
    }
    while name.last() == Some(&0) {
        name.pop();
    }
    Ok(DownloadReply {
        status,
        file_size,
        name,
    })
}

/// One plaintext `cmd 4` reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockReply<'a> {
    /// Echoed block index.
    pub block_index: u32,
    /// Status word; success is exactly `0`.
    pub status: i32,
    /// Raw block bytes.
    pub chunk: &'a [u8],
}

impl BlockReply<'_> {
    /// Whether the server reported success.
    pub fn is_ok(&self) -> bool {
        self.status == 0
    }
}

/// Parses the plaintext `cmd 4` reply.
pub fn parse_block_reply(body: &[u8]) -> Result<BlockReply<'_>, OfflineServiceError> {
    if body.len() < 10 {
        return Err(OfflineServiceError::BlockTooShort { len: body.len() });
    }
    let block_index = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let status = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let len = usize::from(u16::from_be_bytes([body[8], body[9]]));
    let remaining = body.len() - 10;
    if len > remaining || len > OFFLINE_BLOCK_SIZE || len != remaining {
        return Err(OfflineServiceError::BlockLength { len, remaining });
    }
    Ok(BlockReply {
        block_index,
        status,
        chunk: &body[10..],
    })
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

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn the_download_body_is_two_nul_terminated_wide_strings() {
        let key = Key16::from_bytes(SESSION_KEY);
        let body = build_download_body(
            &units(OFFLINE_CATEGORY_INDEX),
            &units("acct.xml"),
            &key,
            PREFIX,
        )
        .expect("body");
        let plaintext = decrypt2(&body, &SESSION_KEY).expect("open");
        assert_eq!(&plaintext[0..2], &0x0018_u16.to_be_bytes());
        let first = units(OFFLINE_CATEGORY_INDEX);
        assert_eq!(
            plaintext.len(),
            8 + 2 * first.len() + 2 * "acct.xml".encode_utf16().count()
        );
        let first: Vec<u8> = first.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        assert_eq!(&plaintext[2..2 + first.len()], &first[..]);
        assert_eq!(&plaintext[2 + first.len()..4 + first.len()], &[0, 0]);
    }

    #[test]
    fn the_block_body_is_one_big_endian_index() {
        let key = Key16::from_bytes(SESSION_KEY);
        let body = build_block_body(2, &key, PREFIX);
        assert_eq!(
            decrypt2(&body, &SESSION_KEY).expect("open"),
            2_u32.to_be_bytes()
        );
    }

    #[test]
    fn a_successful_download_reply_carries_size_and_name() {
        let key = Key16::from_bytes(SESSION_KEY);
        let name = units("acct.xml");
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&0_i32.to_be_bytes());
        plaintext.extend_from_slice(&1474_u32.to_be_bytes());
        plaintext.extend_from_slice(&((name.len() * 2) as u16).to_be_bytes());
        for unit in &name {
            plaintext.extend_from_slice(&unit.to_le_bytes());
        }
        let body = symmetry::encrypt2(&plaintext, &SESSION_KEY, PREFIX);
        let reply = parse_download_reply(&body, &key).expect("reply");
        assert!(reply.is_ok());
        assert_eq!(reply.file_size, 1474);
        assert_eq!(reply.name, name);
    }

    #[test]
    fn an_error_reply_is_status_only() {
        let key = Key16::from_bytes(SESSION_KEY);
        let body = symmetry::encrypt2(&[0xff, 0xff, 0xff, 0xff], &SESSION_KEY, PREFIX);
        let reply = parse_download_reply(&body, &key).expect("reply");
        assert!(!reply.is_ok());
    }

    #[test]
    fn a_block_reply_is_plaintext_and_exact() {
        let mut body = Vec::new();
        body.extend_from_slice(&1_u32.to_be_bytes());
        body.extend_from_slice(&0_i32.to_be_bytes());
        body.extend_from_slice(&3_u16.to_be_bytes());
        body.extend_from_slice(&[0x78, 0x9c, 0x01]);
        let reply = parse_block_reply(&body).expect("block");
        assert!(reply.is_ok());
        assert_eq!(reply.block_index, 1);
        assert_eq!(reply.chunk, &[0x78, 0x9c, 0x01]);
    }

    #[test]
    fn a_block_reply_with_a_lying_length_is_rejected() {
        let mut body = Vec::new();
        body.extend_from_slice(&0_u32.to_be_bytes());
        body.extend_from_slice(&0_i32.to_be_bytes());
        body.extend_from_slice(&4_u16.to_be_bytes());
        body.extend_from_slice(&[0x78, 0x9c]);
        assert!(matches!(
            parse_block_reply(&body),
            Err(OfflineServiceError::BlockLength { .. })
        ));
    }

    #[test]
    fn frames_keep_the_command_and_body() {
        let key = Key16::from_bytes(SESSION_KEY);
        let frame = build_block_frame(3, &key, PREFIX, 7).expect("frame");
        let decoded = decode(&frame, 8192).expect("decode");
        assert_eq!(decoded.header.type_word, OFFLINE_BLOCK_COMMAND);
        assert_eq!(decoded.header.sequence, 7);
        assert_eq!(
            decrypt2(decoded.body, &SESSION_KEY).expect("open"),
            3_u32.to_be_bytes()
        );
    }

    #[test]
    fn the_challenge_is_an_explicit_parameter() {
        assert_eq!(
            build_offline_challenge(0x0102_0304),
            [0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }
}
