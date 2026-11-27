//! Strict zero-prefixed `0x0412` LOGIN response decryption.
//!
//! The caller supplies one complete P27 frame, one explicitly selected 16-byte
//! key and an output limit. The module strictly decodes the frame, requires
//! command `0x0412` before any decryption, checks the structural zero prefix,
//! and opens the remaining level-2 ciphertext with the borrowed key.
//!
//! The API models exactly one caller-selected key. It does not reproduce the
//! old automatic `A+0x24`, `A+0xee`, `A+0x44` fallback and keeps no key slots,
//! defaults, modes or retry state. A wrong key is a chosen negative result, not
//! proof of authenticity or universal wrong-key detection.
//!
//! Empty wire bodies and nonzero prefix bytes are processed-without-decrypt
//! outcomes, not empty plaintext, server status or authentication. A valid
//! ciphertext that decrypts to zero bytes is a distinct successful empty
//! plaintext. The result retains the prefix octet separately and never treats
//! `plaintext[0]` as a status alias.
//!
//! [`parse_primary_0412_material`] optionally extracts a BE `u32` and raw 16-byte
//! key from exactly 20 already-decrypted plaintext bytes. This is structural
//! parsing only; it does not authenticate or activate the material.
//!
//! No packet is rewritten, no `0x03` terminator is inserted into the body and
//! no packet length, key slot or callback state is mutated.

use core::fmt;

use crate::frame::{FrameError, FrameHeader, decode};
use crate::protection::{ProtectionLevel, UnprotectError, unprotect_level};
use crate::tea::Key16;

/// Maximum effective response body from the observed frame receive guard.
pub const MAX_0412_BODY: usize = 0xff2;

/// Maximum complete frame total derived from [`MAX_0412_BODY`].
pub const MAX_0412_TOTAL: u16 = 0x1000;

/// Maximum caller plaintext output limit, from the original decrypt workspace.
pub const MAX_0412_PLAINTEXT: usize = 0x1200;

/// Exact plaintext length for the bounded primary `0x0412` material layout.
pub const PRIMARY_0412_MATERIAL_LEN: usize = 20;

/// Explicit material parsed from a primary `0x0412` plaintext.
///
/// The bytes are untrusted structural data, not an authenticated session result.
/// This type intentionally has no `Debug` or `Display` implementation because it
/// contains key material.
pub struct Primary0412Material {
    client_dword_5ebc: u32,
    key: Key16,
}

impl Primary0412Material {
    /// Returns the first four plaintext bytes interpreted as a big-endian dword.
    pub const fn client_dword_5ebc(&self) -> u32 {
        self.client_dword_5ebc
    }

    /// Borrows the final 16 plaintext bytes as the caller-selected key material.
    pub const fn key(&self) -> &Key16 {
        &self.key
    }
}

/// Failure to parse exact-length primary `0x0412` material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Primary0412MaterialError {
    /// The supplied plaintext was not exactly [`PRIMARY_0412_MATERIAL_LEN`] bytes.
    WrongLength {
        /// Actual supplied plaintext length.
        len: usize,
    },
}

impl fmt::Display for Primary0412MaterialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength { len } => write!(
                f,
                "primary 0x0412 material must be exactly {PRIMARY_0412_MATERIAL_LEN} bytes, got {len}"
            ),
        }
    }
}

impl std::error::Error for Primary0412MaterialError {}

/// A structurally successful zero-prefixed `0x0412` decrypt result.
///
/// The container intentionally has no `Debug` implementation so an incidental
/// log cannot print the owned plaintext.
pub struct Decrypted0412 {
    /// Opaque header copied from the complete frame; the input is not modified.
    pub header: FrameHeader,
    /// Retained structural payload-prefix octet at offset `0`.
    ///
    /// This is always `0` after success. It is a packet-format byte, not a
    /// server status, success flag or authentication proof. Plaintext starts at
    /// payload offset `1`.
    pub retained_prefix_octet: u8,
    /// Newly owned plaintext bytes after the retained prefix.
    pub plaintext: Vec<u8>,
}

/// Failure while decoding or decrypting one zero-prefixed `0x0412` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decrypt0412Error {
    /// The complete frame was invalid.
    Frame(FrameError),
    /// The frame command word is not `0x0412`.
    UnsupportedCommand {
        /// Observed command word.
        command: u16,
    },
    /// The wire body is empty; the original early return was not decryption.
    EmptyNoPlaintext,
    /// The wire body starts with a nonzero octet; no decryption was attempted.
    NonzeroPrefixNoPlaintext {
        /// First wire-body byte observed.
        observed: u8,
    },
    /// The caller output limit exceeds the decrypt workspace bound.
    InvalidOutputLimit {
        /// Supplied limit.
        limit: usize,
        /// Maximum accepted limit.
        max: usize,
    },
    /// The protection layer rejected the ciphertext structurally.
    Unprotect(UnprotectError),
}

impl fmt::Display for Decrypt0412Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => write!(f, "frame: {error}"),
            Self::UnsupportedCommand { command } => {
                write!(f, "unsupported command {command:#06x}")
            }
            Self::EmptyNoPlaintext => f.write_str("empty wire body has no plaintext"),
            Self::NonzeroPrefixNoPlaintext { observed } => {
                write!(f, "nonzero prefix octet {observed:#04x} has no plaintext")
            }
            Self::InvalidOutputLimit { limit, max } => {
                write!(f, "output limit {limit} exceeds {max}")
            }
            Self::Unprotect(error) => write!(f, "unprotect: {error}"),
        }
    }
}

impl std::error::Error for Decrypt0412Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            Self::Unprotect(error) => Some(error),
            _ => None,
        }
    }
}

impl From<FrameError> for Decrypt0412Error {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

/// Decodes and decrypts one explicitly selected zero-prefixed `0x0412` frame.
///
/// The caller must choose this branch and exactly one key; this is not a
/// general LOGIN dispatcher. The complete frame is decoded with
/// `max_total = 0x1000`, so a body above `0xff2` is a frame error before any
/// protection work. The command must be `0x0412` before prefix or ciphertext
/// validation.
///
/// Wire-body layout is `00 || ciphertext`. An empty body is
/// [`Decrypt0412Error::EmptyNoPlaintext`] and a nonzero first octet is
/// [`Decrypt0412Error::NonzeroPrefixNoPlaintext`]; neither path decrypts. A
/// body containing only `00` reaches the P28 level-2 unprotect and fails its
/// minimum-length check. On success the owned plaintext may be empty, and the
/// retained prefix is reported separately as [`Decrypted0412::retained_prefix_octet`].
///
/// The output limit may be `0..=0x1200`. It is checked before frame decoding.
pub fn decrypt_0412_zero_prefixed(
    frame_bytes: &[u8],
    key: &Key16,
    max_plaintext_len: usize,
) -> Result<Decrypted0412, Decrypt0412Error> {
    if max_plaintext_len > MAX_0412_PLAINTEXT {
        return Err(Decrypt0412Error::InvalidOutputLimit {
            limit: max_plaintext_len,
            max: MAX_0412_PLAINTEXT,
        });
    }

    let frame = decode(frame_bytes, MAX_0412_TOTAL)?;
    if frame.header.type_word != 0x0412 {
        return Err(Decrypt0412Error::UnsupportedCommand {
            command: frame.header.type_word,
        });
    }
    if frame.body.is_empty() {
        return Err(Decrypt0412Error::EmptyNoPlaintext);
    }
    if frame.body[0] != 0 {
        return Err(Decrypt0412Error::NonzeroPrefixNoPlaintext {
            observed: frame.body[0],
        });
    }

    let plaintext = unprotect_level(
        ProtectionLevel::Level2,
        &frame.body[1..],
        Some(key),
        max_plaintext_len,
    )
    .map_err(Decrypt0412Error::Unprotect)?;

    Ok(Decrypted0412 {
        header: frame.header,
        retained_prefix_octet: 0,
        plaintext,
    })
}

/// Parses exact-length material from an already-decrypted primary `0x0412` plaintext.
///
/// The plaintext is `BE32(client_dword_5ebc) || raw_key16`; the retained frame
/// prefix is not part of this slice. This validates only length and byte layout.
/// It does not prove key authenticity, server acceptance or login success.
///
/// # Errors
///
/// Returns [`Primary0412MaterialError::WrongLength`] unless `plaintext` contains
/// exactly [`PRIMARY_0412_MATERIAL_LEN`] bytes.
pub fn parse_primary_0412_material(
    plaintext: &[u8],
) -> Result<Primary0412Material, Primary0412MaterialError> {
    if plaintext.len() != PRIMARY_0412_MATERIAL_LEN {
        return Err(Primary0412MaterialError::WrongLength {
            len: plaintext.len(),
        });
    }

    let client_dword_5ebc =
        u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
    let mut key_bytes = [0; 16];
    key_bytes.copy_from_slice(&plaintext[4..20]);

    Ok(Primary0412Material {
        client_dword_5ebc,
        key: Key16::from_bytes(key_bytes),
    })
}
