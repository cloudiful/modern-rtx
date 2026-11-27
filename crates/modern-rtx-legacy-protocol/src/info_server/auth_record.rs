//! The `Token` / `TokenKcs` record carried by core commands `0x0803` and `0x091E`.
//!
//! Both commands travel over the ordinary 8000 connection and are opened with
//! `oi_symmetry_decrypt2` under the 16-byte key the server put in the `0x0412`
//! login reply (the value [`crate::receive0412::Primary0412Material::key`]
//! already exposes). After decryption the body is a single positional record,
//! with no tag or type field:
//!
//! ```text
//! 0x0803: 00 | TokenKcs[16] | len[1] | Token[len]
//! 0x091E: XX | 00 | TokenKcs[16] | len[1] | Token[len]
//! ```
//!
//! `XX` is one leading byte the native `0x091E` handler skips without looking
//! at it. `len` is an 8-bit byte length; 48 was observed. Everything after the
//! record is rejected rather than silently ignored, so a body opened with the
//! wrong key is far more likely to fail than to yield a plausible record.
//!
//! The request side uses the same outbound key and a `0x0803` frame. The
//! observed client body is 16 bytes and opens to an **empty** plaintext (the
//! minimum envelope), so the login path sends no request word at all. A
//! four-byte big-endian word remains available as an explicit experiment
//! ([`build_auth_record_request_body`]); its meaning is **not** established, and
//! neither is the server's willingness to answer either shape. The capture
//! shows the client body and an 80-byte reply, not what the request meant.
//!
//! Nothing here authenticates the record or the peer: the wrapper has no MAC,
//! so a successful parse is structural only.

use core::fmt;

use crate::frame::{FrameError, FrameHeader, encode};
use crate::info_server::symmetry::{self, DecryptError};
use crate::protection::{ProtectError, ProtectionLevel, protect_level};
use crate::tea::Key16;

/// Command word that carries the record in the `00 | TokenKcs | len | Token` layout.
pub const AUTH_RECORD_COMMAND: u16 = 0x0803;

/// Command word that carries the same record after one skipped leading byte.
pub const AUTH_RECORD_COMMAND_091E: u16 = 0x091E;

/// Plaintext length of the observed outbound `0x0803` request body: empty.
///
/// The real client body is 16 bytes, the minimum envelope for a zero-length
/// plaintext. The login path therefore sends this empty plaintext rather than a
/// guessed four-byte word.
pub const AUTH_RECORD_REQUEST_PLAINTEXT_LEN: usize = 0;

/// Length of the `TokenKcs` field.
pub const TOKEN_KCS_LEN: usize = 16;

/// Smallest record with a non-empty token.
const MIN_0803_LEN: usize = 1 + TOKEN_KCS_LEN + 1 + 1;

/// Which leading layout a body uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRecordLayout {
    /// `00 | TokenKcs[16] | len[1] | Token[len]` (command `0x0803`).
    Command0803,
    /// `XX | 00 | TokenKcs[16] | len[1] | Token[len]` (command `0x091E`).
    Command091e,
}

/// A parsed `Token` / `TokenKcs` pair.
///
/// The bytes are untrusted wire data, not an authenticated credential. This
/// type intentionally has no `Debug` or `Display` implementation so an
/// incidental log cannot print them.
pub struct AuthRecord {
    /// The 16-byte key-check value (`TokenKcs`).
    pub token_kcs: [u8; TOKEN_KCS_LEN],
    /// The opaque token bytes (`Token`).
    pub token: Vec<u8>,
}

/// Failure while parsing, decrypting or building an auth record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRecordError {
    /// The body ends before the layout's fixed prefix.
    TooShort {
        /// Supplied body length.
        len: usize,
        /// Smallest body length this layout accepts.
        min: usize,
    },
    /// The byte that must be zero is not.
    MissingZero {
        /// Offset of the byte in the body.
        offset: usize,
        /// Observed byte.
        observed: u8,
    },
    /// The length byte is zero: the native parser stores nothing in that case.
    ZeroTokenLength,
    /// The token length does not fit the bytes that follow the length prefix.
    TokenTooLong {
        /// Declared token length.
        len: usize,
        /// Bytes remaining after the length byte.
        available: usize,
    },
    /// Bytes remain after the declared record.
    TrailingBytes {
        /// Body offset just past the declared record.
        used: usize,
        /// Supplied body length.
        len: usize,
    },
    /// The ciphertext failed structural validation.
    Decrypt(DecryptError),
    /// The request plaintext could not be protected.
    Protect(ProtectError),
    /// The request frame could not be encoded.
    Frame(FrameError),
}

impl fmt::Display for AuthRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len, min } => {
                write!(f, "auth record length {len} is below {min}")
            }
            Self::MissingZero { offset, observed } => {
                write!(
                    f,
                    "auth record byte {offset} is {observed:#04x}, expected zero"
                )
            }
            Self::ZeroTokenLength => f.write_str("auth record token length is zero"),
            Self::TokenTooLong { len, available } => {
                write!(
                    f,
                    "auth record token length {len} exceeds {available} available"
                )
            }
            Self::TrailingBytes { used, len } => {
                write!(
                    f,
                    "auth record ends at {used} but {len} bytes were supplied"
                )
            }
            Self::Decrypt(error) => write!(f, "auth record decrypt: {error}"),
            Self::Protect(error) => write!(f, "auth record protection: {error}"),
            Self::Frame(error) => write!(f, "auth record frame: {error}"),
        }
    }
}

impl std::error::Error for AuthRecordError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decrypt(error) => Some(error),
            Self::Protect(error) => Some(error),
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DecryptError> for AuthRecordError {
    fn from(value: DecryptError) -> Self {
        Self::Decrypt(value)
    }
}

/// Parses an already-decrypted body, detecting which of the two layouts it uses.
///
/// A body whose first byte is zero is the `0x0803` layout; any other first byte
/// selects the `0x091E` layout, which must have a zero as its second byte.
///
/// The token length is bounded by the bytes actually supplied, a zero length is
/// rejected, and bytes after the record are
/// [`AuthRecordError::TrailingBytes`]. The returned record is structural data
/// only; a wrong key that happens to produce a plausible body cannot be
/// excluded by this wrapper.
pub fn parse_auth_record(body: &[u8]) -> Result<AuthRecord, AuthRecordError> {
    match body.first() {
        Some(0) => parse_auth_record_layout(AuthRecordLayout::Command0803, body),
        Some(_) => parse_auth_record_layout(AuthRecordLayout::Command091e, body),
        None => Err(AuthRecordError::TooShort {
            len: 0,
            min: MIN_0803_LEN,
        }),
    }
}

/// Parses an already-decrypted body in an explicitly selected layout.
pub fn parse_auth_record_layout(
    layout: AuthRecordLayout,
    body: &[u8],
) -> Result<AuthRecord, AuthRecordError> {
    let zero_offset = match layout {
        AuthRecordLayout::Command0803 => 0,
        AuthRecordLayout::Command091e => 1,
    };
    let min = zero_offset + MIN_0803_LEN;
    match body.get(zero_offset) {
        Some(0) => {}
        Some(&observed) => {
            return Err(AuthRecordError::MissingZero {
                offset: zero_offset,
                observed,
            });
        }
        None => {
            return Err(AuthRecordError::TooShort {
                len: body.len(),
                min,
            });
        }
    }

    let kcs_start = zero_offset + 1;
    let len_offset = kcs_start + TOKEN_KCS_LEN;
    let token_start = len_offset + 1;
    if body.len() < token_start {
        return Err(AuthRecordError::TooShort {
            len: body.len(),
            min,
        });
    }

    let mut token_kcs = [0_u8; TOKEN_KCS_LEN];
    token_kcs.copy_from_slice(&body[kcs_start..len_offset]);

    let token_len = body[len_offset] as usize;
    if token_len == 0 {
        return Err(AuthRecordError::ZeroTokenLength);
    }
    let available = body.len() - token_start;
    if token_len > available {
        return Err(AuthRecordError::TokenTooLong {
            len: token_len,
            available,
        });
    }
    let used = token_start + token_len;
    if used != body.len() {
        return Err(AuthRecordError::TrailingBytes {
            used,
            len: body.len(),
        });
    }

    Ok(AuthRecord {
        token_kcs,
        token: body[token_start..used].to_vec(),
    })
}

/// Opens one received `0x0803` / `0x091E` body and parses the record.
///
/// `key` is the 16-byte key from the `0x0412` reply, used exactly like the
/// native receive path uses it for these commands: one whole-body
/// `oi_symmetry_decrypt2` call.
pub fn decrypt_auth_record(body: &[u8], key: &Key16) -> Result<AuthRecord, AuthRecordError> {
    let plaintext = symmetry::decrypt2(body, key.as_bytes())?;
    parse_auth_record(&plaintext)
}

/// Builds the protected `0x0803` request body from an explicit plaintext.
///
/// The observed client body carries an empty plaintext
/// ([`AUTH_RECORD_REQUEST_PLAINTEXT_LEN`]). `entropy` must be exactly
/// `padding + 3` bytes and should be fresh CSPRNG output at runtime; tests pass
/// fixed bytes.
pub fn build_auth_record_request_body_from_plaintext(
    plaintext: &[u8],
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, AuthRecordError> {
    protect_level(ProtectionLevel::Level2, plaintext, key, entropy)
        .map_err(AuthRecordError::Protect)
}

/// Builds the protected `0x0803` request body carrying one big-endian word.
///
/// This is an explicit experiment: the observed outbound capture carries no
/// word at all, and the word's meaning is unproven. `entropy` must be exactly
/// `padding + 3` bytes and should be fresh CSPRNG output at runtime.
pub fn build_auth_record_request_body(
    word: u32,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, AuthRecordError> {
    build_auth_record_request_body_from_plaintext(&word.to_be_bytes(), key, entropy)
}

/// Builds the complete `0x0803` request frame from an explicit plaintext.
///
/// `header` supplies the outbound shape, the sequence and the opaque dword; its
/// type word is replaced with [`AUTH_RECORD_COMMAND`] so the command cannot
/// disagree with the body.
pub fn build_auth_record_request_frame_from_plaintext(
    header: &FrameHeader,
    plaintext: &[u8],
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, AuthRecordError> {
    let body = build_auth_record_request_body_from_plaintext(plaintext, key, entropy)?;
    let mut header = *header;
    header.type_word = AUTH_RECORD_COMMAND;
    encode(&header, &body).map_err(AuthRecordError::Frame)
}

/// Builds the complete `0x0803` request frame carrying one big-endian word.
///
/// This is the word experiment described on
/// [`build_auth_record_request_body`]; the login path uses the empty-plaintext
/// builder instead.
pub fn build_auth_record_request_frame(
    header: &FrameHeader,
    word: u32,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, AuthRecordError> {
    build_auth_record_request_frame_from_plaintext(header, &word.to_be_bytes(), key, entropy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::decode;
    use crate::info_server::symmetry::encrypt2;
    use crate::protection::{ProtectionLevel, unprotect_level};

    const KEY: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    const PREFIX: [u8; 8] = [0x5a, 0xa5, 0x0f, 0xf0, 0x3c, 0xc3, 0x69, 0x96];

    fn record_body(token: &[u8]) -> Vec<u8> {
        let mut body = vec![0_u8];
        body.extend_from_slice(&[0xaa; 16]);
        body.push(token.len() as u8);
        body.extend_from_slice(token);
        body
    }

    #[test]
    fn the_0803_layout_round_trips() {
        let token = vec![0x42; 48];
        let body = record_body(&token);
        let record = parse_auth_record(&body).expect("record");
        assert_eq!(record.token_kcs, [0xaa; 16]);
        assert_eq!(record.token, token);
    }

    #[test]
    fn the_091e_layout_round_trips() {
        let token = vec![0x7e; 48];
        let mut body = vec![0x99];
        body.extend_from_slice(&record_body(&token));
        let record = parse_auth_record(&body).expect("record");
        assert_eq!(record.token_kcs, [0xaa; 16]);
        assert_eq!(record.token, token);
        assert!(parse_auth_record_layout(AuthRecordLayout::Command091e, &body).is_ok());
    }

    #[test]
    fn a_short_record_is_rejected() {
        let body = record_body(&[1, 2, 3]);
        for len in 0..body.len() - 3 {
            assert!(matches!(
                parse_auth_record(&body[..len]),
                Err(AuthRecordError::TooShort { .. })
            ));
        }
    }

    #[test]
    fn a_zero_token_length_is_rejected() {
        let mut body = record_body(&[1]);
        body.pop();
        body[17] = 0;
        assert_eq!(
            parse_auth_record(&body).err(),
            Some(AuthRecordError::ZeroTokenLength)
        );
    }

    #[test]
    fn an_over_long_token_length_is_rejected() {
        let mut body = record_body(&[1, 2, 3]);
        body[17] = 0xff;
        assert_eq!(
            parse_auth_record(&body).err(),
            Some(AuthRecordError::TokenTooLong {
                len: 0xff,
                available: 3,
            })
        );
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut body = record_body(&[1, 2, 3]);
        body.push(0);
        assert_eq!(
            parse_auth_record(&body).err(),
            Some(AuthRecordError::TrailingBytes {
                used: body.len() - 1,
                len: body.len(),
            })
        );
    }

    #[test]
    fn a_nonzero_prefix_byte_is_rejected() {
        let mut body = record_body(&[1, 2, 3]);
        body[0] = 0x01;
        body[1] = 0x02;
        assert_eq!(
            parse_auth_record_layout(AuthRecordLayout::Command0803, &body).err(),
            Some(AuthRecordError::MissingZero {
                offset: 0,
                observed: 0x01,
            })
        );
        assert_eq!(
            parse_auth_record_layout(AuthRecordLayout::Command091e, &body).err(),
            Some(AuthRecordError::MissingZero {
                offset: 1,
                observed: 0x02,
            })
        );
    }

    #[test]
    fn decrypt_then_parse_round_trips_with_a_fixed_key_and_prefix() {
        let token = vec![0x31; 48];
        let plaintext = record_body(&token);
        let cipher = encrypt2(&plaintext, &KEY, PREFIX);
        assert_eq!(cipher.len(), 80);
        let key = Key16::from_bytes(KEY);
        let record = decrypt_auth_record(&cipher, &key).expect("record");
        assert_eq!(record.token_kcs, [0xaa; 16]);
        assert_eq!(record.token, token);
    }

    #[test]
    fn the_request_frame_carries_the_word_as_a_protected_big_endian_dword() {
        let header = FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: 0xffff,
            sequence: 7,
            opaque: 0x0102_0304,
        };
        let key = Key16::from_bytes(KEY);
        let entropy = [0_u8; 5];
        let frame =
            build_auth_record_request_frame(&header, 0x1122_3344, &key, &entropy).expect("frame");
        let decoded = decode(&frame, 0x2000).expect("decode");
        assert_eq!(decoded.header.type_word, AUTH_RECORD_COMMAND);
        assert_eq!(decoded.header.sequence, 7);
        let plaintext =
            unprotect_level(ProtectionLevel::Level2, decoded.body, Some(&key), 64).expect("open");
        assert_eq!(plaintext, 0x1122_3344_u32.to_be_bytes());
        assert_eq!(plaintext.len(), 4);
    }

    #[test]
    fn the_observed_empty_request_opens_to_no_plaintext() {
        let header = FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: 0xffff,
            sequence: 9,
            opaque: 0x0506_0708,
        };
        let key = Key16::from_bytes(KEY);
        // Empty plaintext pads to 6 bytes, so the entropy is 9 bytes.
        let entropy = [0_u8; 9];
        let frame = build_auth_record_request_frame_from_plaintext(&header, &[], &key, &entropy)
            .expect("frame");
        let decoded = decode(&frame, 0x2000).expect("decode");
        assert_eq!(decoded.header.type_word, AUTH_RECORD_COMMAND);
        assert_eq!(
            decoded.body.len(),
            16,
            "empty plaintext is the minimum envelope"
        );
        let plaintext =
            unprotect_level(ProtectionLevel::Level2, decoded.body, Some(&key), 64).expect("open");
        assert!(plaintext.is_empty());
        assert_eq!(AUTH_RECORD_REQUEST_PLAINTEXT_LEN, 0);
    }

    #[test]
    fn a_corrupted_trailer_is_rejected_before_any_record_is_returned() {
        let plaintext = record_body(&[0x31; 48]);
        let mut cipher = encrypt2(&plaintext, &KEY, PREFIX);
        let last = cipher.len() - 1;
        cipher[last] ^= 0x01;
        let key = Key16::from_bytes(KEY);
        assert!(matches!(
            decrypt_auth_record(&cipher, &key),
            Err(AuthRecordError::Decrypt(
                DecryptError::TrailerNotZero { .. }
            ))
        ));
    }

    #[test]
    fn a_wrong_key_does_not_open_the_record() {
        let plaintext = record_body(&[0x42; 48]);
        let cipher = encrypt2(&plaintext, &KEY, PREFIX);
        let wrong = Key16::from_bytes([0x7f; 16]);
        assert!(decrypt_auth_record(&cipher, &wrong).is_err());
    }
}
