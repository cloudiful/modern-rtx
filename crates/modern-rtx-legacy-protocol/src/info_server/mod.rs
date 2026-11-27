//! Info-server (`8010` / `8015` / `8003`) handshake and request protection.
//!
//! This module implements the second protocol family the client speaks to the
//! same host, reconstructed from static analysis in `REPORT.md` (§0 TL;DR,
//! §1 `Crypt.dll` and `InfoSvrApi.dll`, §2 the 84 bytes, §3 key sources, §5 the
//! reproduction recipe). It is **not wired into any server or transport yet**;
//! it is an offline codec with no networking, no credential store and no
//! session state.
//!
//! # Protocol shape
//!
//! - [`tea`] is the 16-cycle big-endian TEA block primitive.
//! - [`symmetry`] is `oi_symmetry_encrypt2` / `_decrypt2`, the chained and
//!   padded wrapper: `F_n = P_n XOR C_(n-1)`, `C_n = TEA(F_n) XOR F_(n-1)`,
//!   with `C_-1 = F_-1 = 0`. The stream starts with a count byte, `P` padding
//!   bytes and two salt bytes and ends with seven zero bytes, so the ciphertext
//!   length is `L + 10 + P`, always a multiple of 8.
//! - [`packet`] is the `02 | BE16(14 + body) | 01 01 | BE16(cmd) | 6 * 00 |
//!   body | 03` frame, with an incremental decoder.
//! - This module builds the 84-byte plaintext handshake body and parses the
//!   32-byte handshake reply.
//!
//! # Handshake
//!
//! The handshake body is built **once per login**, sent in the clear and is
//! identical on every port (`REPORT.md` §2):
//!
//! ```text
//! BE16(token.len()) | token bytes | BE16(challenge.len()) | challenge bytes
//! ```
//!
//! The observed lengths are 48 and 32, giving 84 bytes; the second field is
//! `enc2(TokenKcs, 16-byte challenge)`, whose 32-byte ciphertext implies a
//! 16-byte plaintext (§2). `TokenKcs` protects the handshake request and the
//! reply; every later request and reply uses the session key returned by the
//! reply (§1 `OnAuthRet`, §3).
//!
//! The reply is normally a 32-byte ciphertext whose plaintext is
//! `BE32(status) | 16-byte session key`. A negative status is data, not a parse
//! failure, so [`parse_handshake_reply`] returns it; callers that want only a
//! usable session key call [`parse_handshake_session_key`], which rejects it.
//! The server may instead answer with a raw four-byte status (a length the
//! cipher cannot accept); that is the native plaintext-status fallback and is
//! returned as [`HandshakeReply::Status`] with no key.
//!
//! # Protected requests
//!
//! After the handshake every request and reply body is
//! [`symmetry::encrypt2`] of the plaintext under the 16-byte session key,
//! carried in a [`packet`] frame under the request's command (`REPORT.md` §0,
//! §2). For example command `0x0004` with a four-byte plaintext gives a
//! 16-byte body, and command `0x0003` with two length-prefixed UTF-16 strings
//! (56…62 bytes) gives 72 bytes. This module exposes the two layers separately
//! rather than a combined request builder.
//!
//! # Limits
//!
//! This is structural protection only. `decrypt2` verifies the seven zero
//! trailer bytes but has no MAC, so a wrong key is not detected reliably; the
//! handshake parser also checks the derived plaintext length. Nothing here
//! generates entropy: [`symmetry::encrypt2`] takes its 8-byte prefix from the
//! caller, and a runtime must fill it from a CSPRNG.

use core::fmt;

pub mod auth_record;
pub mod packet;
pub mod symmetry;
pub mod tea;

/// Command word of the handshake request on port 8010.
pub const HANDSHAKE_COMMAND_8010: u16 = 0x0000;

/// Command word of the handshake request on port 8015.
pub const HANDSHAKE_COMMAND_8015: u16 = 0x0000;

/// Command word of the handshake request on port 8003.
pub const HANDSHAKE_COMMAND_8003: u16 = 0x0001;

/// Token length observed in the handshake body (`REPORT.md` §2).
pub const OBSERVED_TOKEN_LEN: usize = 48;

/// Challenge/ciphertext length observed in the handshake body.
pub const OBSERVED_CHALLENGE_LEN: usize = 32;

/// Total observed handshake body length.
pub const OBSERVED_HANDSHAKE_BODY_LEN: usize = 84;

/// Plaintext length of the handshake reply: status word plus session key.
pub const HANDSHAKE_REPLY_PLAINTEXT_LEN: usize = 4 + SESSION_KEY_LEN;

/// Ciphertext length of the handshake reply.
pub const HANDSHAKE_REPLY_CIPHERTEXT_LEN: usize = 32;

/// Length of the session key returned by the handshake reply.
pub const SESSION_KEY_LEN: usize = 16;

/// Status value meaning the handshake was accepted.
pub const HANDSHAKE_STATUS_OK: u32 = 0;

/// Failure while building a handshake body or opening its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    /// A length-prefixed field does not fit its 16-bit prefix.
    FieldTooLong {
        /// Field name.
        field: &'static str,
        /// Supplied length.
        len: usize,
        /// Largest length representable on the wire.
        max: usize,
    },
    /// The reply ciphertext failed structural validation.
    Decrypt(symmetry::DecryptError),
    /// A plaintext-status reply is shorter than its four-byte status word, or
    /// an opened plaintext is shorter than the status word.
    PlaintextLength {
        /// Supplied or derived length.
        len: usize,
        /// Smallest readable status length.
        expected: usize,
    },
    /// The frame encoder rejected the assembled handshake frame.
    Frame(packet::FrameError),
    /// The server answered with a negative status.
    Rejected {
        /// Signed status returned by the server.
        status: i32,
    },
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FieldTooLong { field, len, max } => {
                write!(f, "{field} length {len} exceeds {max}")
            }
            Self::Decrypt(error) => write!(f, "handshake decrypt: {error}"),
            Self::PlaintextLength { len, expected } => {
                write!(f, "handshake plaintext length {len}, expected {expected}")
            }
            Self::Frame(error) => write!(f, "handshake frame: {error}"),
            Self::Rejected { status } => write!(f, "handshake rejected with status {status}"),
        }
    }
}

impl std::error::Error for HandshakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decrypt(error) => Some(error),
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

impl From<symmetry::DecryptError> for HandshakeError {
    fn from(value: symmetry::DecryptError) -> Self {
        Self::Decrypt(value)
    }
}

impl From<packet::FrameError> for HandshakeError {
    fn from(value: packet::FrameError) -> Self {
        Self::Frame(value)
    }
}

fn check_field(field: &'static str, len: usize) -> Result<u16, HandshakeError> {
    u16::try_from(len).map_err(|_| HandshakeError::FieldTooLong {
        field,
        len,
        max: u16::MAX as usize,
    })
}

/// Builds the plaintext handshake body for one login.
///
/// The result is `BE16(token.len()) | token | BE16(challenge.len()) | challenge`
/// and is not encrypted (`REPORT.md` §2; `0x100099AF` never calls the encrypt
/// routine). The observed inputs are a 48-byte token and a 32-byte
/// `enc2(TokenKcs, ...)` blob, producing exactly [`OBSERVED_HANDSHAKE_BODY_LEN`]
/// bytes; other lengths are accepted while they fit the 16-bit prefixes.
///
/// This is a keyed proof of possession, not a confidential blob: the challenge
/// is protected with `TokenKcs` by the caller before it reaches this function.
pub fn build_handshake_body(token: &[u8], challenge: &[u8]) -> Result<Vec<u8>, HandshakeError> {
    let token_len = check_field("token", token.len())?;
    let challenge_len = check_field("challenge", challenge.len())?;

    let mut body = Vec::with_capacity(4 + token.len() + challenge.len());
    body.extend_from_slice(&token_len.to_be_bytes());
    body.extend_from_slice(token);
    body.extend_from_slice(&challenge_len.to_be_bytes());
    body.extend_from_slice(challenge);
    Ok(body)
}

/// Builds and frames the plaintext handshake request.
///
/// `command` is [`HANDSHAKE_COMMAND_8010`] / [`HANDSHAKE_COMMAND_8015`] (both
/// zero) or [`HANDSHAKE_COMMAND_8003`]. The body is sent in the clear.
pub fn build_handshake_frame(
    command: u16,
    token: &[u8],
    challenge: &[u8],
) -> Result<Vec<u8>, HandshakeError> {
    let body = build_handshake_body(token, challenge)?;
    Ok(packet::encode(command, &body)?)
}

/// A parsed handshake reply.
///
/// The native handler (`FileCom!FUN_10009180`) accepts two
/// reply shapes:
///
/// * an `enc2` body that opens to `BE32(status) | 16-byte session key`, and
/// * a body the cipher cannot even accept (`len < 16` or `len % 8 != 0`), which
///   is read as a **plaintext** `BE32` signed status word and carries no key.
///
/// A plaintext status never produces a session key: using one would encrypt the
/// follow-up request under an uninitialised key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeReply {
    /// A signed status with no session key. `status < 0` is a rejection.
    Status {
        /// Signed status word.
        status: i32,
    },
    /// A non-negative status plus the negotiated session key.
    Accepted {
        /// Signed, non-negative status word.
        status: i32,
        /// 16-byte session key for the following requests.
        session_key: [u8; SESSION_KEY_LEN],
    },
}

impl HandshakeReply {
    /// The signed status word.
    pub fn status(self) -> i32 {
        match self {
            Self::Status { status } | Self::Accepted { status, .. } => status,
        }
    }

    /// The session key when the reply was a full success.
    pub fn session_key(self) -> Option<[u8; SESSION_KEY_LEN]> {
        match self {
            Self::Status { .. } => None,
            Self::Accepted { session_key, .. } => Some(session_key),
        }
    }
}

/// Opens a handshake reply, mirroring the native `cmd 1` handler.
///
/// A length the cipher cannot accept (`< 16` or not a multiple of 8) is the
/// native **plaintext-status fallback**: `BE32(body[0..4])` is read as a signed
/// status and no key is created. Any other length is opened with `TokenKcs`; an
/// opened plaintext of at least [`HANDSHAKE_REPLY_PLAINTEXT_LEN`] bytes yields
/// [`HandshakeReply::Accepted`], a shorter one yields
/// [`HandshakeReply::Status`], and a negative status is always a rejection.
///
/// Inputs that cannot carry a status at all (fewer than four body bytes, or an
/// opened plaintext shorter than four) are rejected: the native handler would
/// report `-1`, but guessing a status here is not useful.
pub fn parse_handshake_reply(
    body: &[u8],
    token_kcs: &[u8; 16],
) -> Result<HandshakeReply, HandshakeError> {
    if !is_cipher_length(body.len()) {
        if body.len() < 4 {
            return Err(HandshakeError::PlaintextLength {
                len: body.len(),
                expected: 4,
            });
        }
        let status = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        return Ok(HandshakeReply::Status { status });
    }

    let plaintext = symmetry::decrypt2(body, token_kcs)?;
    if plaintext.len() < 4 {
        return Err(HandshakeError::PlaintextLength {
            len: plaintext.len(),
            expected: 4,
        });
    }
    let status = i32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
    if status < 0 || plaintext.len() < HANDSHAKE_REPLY_PLAINTEXT_LEN {
        // The key slot stays unwritten: this is a status-only reply.
        return Ok(HandshakeReply::Status { status });
    }
    let mut session_key = [0_u8; SESSION_KEY_LEN];
    session_key.copy_from_slice(&plaintext[4..4 + SESSION_KEY_LEN]);
    Ok(HandshakeReply::Accepted {
        status,
        session_key,
    })
}

/// Whether `len` can be an `enc2` ciphertext at all.
///
/// `oi_symmetry_decrypt2` accepts only `len % 8 == 0 && len >= 16`,
/// so anything else is the native plaintext-status shape, not a malformed
/// cipher.
fn is_cipher_length(len: usize) -> bool {
    len >= 16 && len.is_multiple_of(8)
}

/// Opens the reply and returns the session key only for a non-negative status.
///
/// This is [`parse_handshake_reply`] plus an explicit
/// [`HandshakeError::Rejected`] for a negative status, matching the native
/// client's signed `status >= 0` check before it installs the key.
pub fn parse_handshake_session_key(
    body: &[u8],
    token_kcs: &[u8; 16],
) -> Result<[u8; SESSION_KEY_LEN], HandshakeError> {
    match parse_handshake_reply(body, token_kcs)? {
        HandshakeReply::Accepted { session_key, .. } => Ok(session_key),
        HandshakeReply::Status { status } => Err(HandshakeError::Rejected { status }),
    }
}
