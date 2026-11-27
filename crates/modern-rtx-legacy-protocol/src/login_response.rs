//! Offline builder for the `0x0412` LOGIN response body.
//!
//! The wire body is `00 || level2_envelope`, where the level-2 envelope
//! protects a 20-byte plaintext `BE32(opaque) || 16-byte message key`. With the
//! observed 20-byte plaintext the envelope is 32 bytes, so the body is exactly
//! 33 bytes.
//!
//! The native `oi_symmetry_encrypt2(in, len, key, out, out_len)` call has no
//! entropy argument; the wrapper fills its count/padding/salt prefix itself.
//! This builder therefore uses
//! [`protect_without_entropy`](crate::protection::protect_without_entropy), so
//! the padding bytes are fixed zeros rather than native random bytes. The
//! result decrypts identically but is not byte-identical to a native envelope.
//!
//! This is a structural builder only. Producing a valid-looking response does
//! not prove a real server would send or accept it, and no value here is an
//! authentication result.

use core::fmt;

use crate::protection::{ProtectError, protect_without_entropy};
use crate::tea::Key16;

/// Retained structural body prefix octet.
pub const LOGIN_0412_RESPONSE_PREFIX: u8 = 0x00;

/// Exact response-body plaintext length.
pub const LOGIN_0412_RESPONSE_PLAINTEXT_LEN: usize = 20;

/// Exact response-body length for the 20-byte plaintext.
pub const LOGIN_0412_RESPONSE_BODY_LEN: usize = 33;

/// Failure while building a `0x0412` response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginResponseError {
    /// The protection layer rejected the envelope.
    Protect(ProtectError),
}

impl fmt::Display for LoginResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protect(error) => write!(f, "protection: {error}"),
        }
    }
}

impl std::error::Error for LoginResponseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protect(error) => Some(error),
        }
    }
}

/// Builds the `0x0412` response body `00 || level2_envelope(BE32 || key)`.
///
/// The plaintext is exactly [`LOGIN_0412_RESPONSE_PLAINTEXT_LEN`] bytes and the
/// returned body is exactly [`LOGIN_0412_RESPONSE_BODY_LEN`] bytes. The envelope
/// key is caller-supplied; this function derives no key, keeps no state and
/// makes no claim about server acceptance.
pub fn build_0412_response_body(
    opaque_dword: u32,
    message_key: &[u8; 16],
    key: &Key16,
) -> Result<Vec<u8>, LoginResponseError> {
    let mut plaintext = [0_u8; LOGIN_0412_RESPONSE_PLAINTEXT_LEN];
    plaintext[..4].copy_from_slice(&opaque_dword.to_be_bytes());
    plaintext[4..].copy_from_slice(message_key);

    let envelope = protect_without_entropy(&plaintext, key).map_err(LoginResponseError::Protect)?;
    let mut body = Vec::with_capacity(1 + envelope.len());
    body.push(LOGIN_0412_RESPONSE_PREFIX);
    body.extend_from_slice(&envelope);
    Ok(body)
}
