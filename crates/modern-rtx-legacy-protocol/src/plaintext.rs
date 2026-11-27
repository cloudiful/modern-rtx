//! Strict status observation over an already-decrypted auth response body.
//!
//! This module never decrypts and never sees a wire frame body. Its input is
//! an explicit plaintext slice supplied by a caller that has already performed
//! authorized decryption and applied the legacy consumer's pointer rewrite.
//! On a wire frame the first body byte is not a status byte.
//!
//! The selector only reports the first plaintext byte for the observed auth
//! type words. It has no success/failure interpretation, does not parse later
//! fields and does not reproduce the legacy consumer's synthetic default of
//! `0` for an absent body.

use core::fmt;

/// Type words observed in the auth response dispatch.
pub const AUTH_STATUS_COMMANDS: [u16; 3] = [0x400, 0x401, 0x412];

/// Result of reading the first plaintext body byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusObservation {
    /// The plaintext body is empty; no status byte was sent.
    Absent,
    /// The first plaintext body byte, unmodified.
    Observed(u8),
}

/// The type word is not one of the observed auth response commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedCommand {
    /// The rejected type word.
    pub type_word: u16,
}

impl fmt::Display for UnsupportedCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported auth status command {:#06x}", self.type_word)
    }
}

impl std::error::Error for UnsupportedCommand {}

/// Observes the first plaintext byte of an auth response body.
///
/// Preconditions: `plaintext` is a body that an authorized component has
/// already decrypted; `type_word` comes from the frame header. Supported type
/// words are [`AUTH_STATUS_COMMANDS`].
///
/// Returns [`StatusObservation::Absent`] for an empty body and
/// [`StatusObservation::Observed`] for an explicit byte, including `0`.
/// Remaining bytes are not interpreted and `0` is not a success value.
pub fn observe_plaintext_status(
    type_word: u16,
    plaintext: &[u8],
) -> Result<StatusObservation, UnsupportedCommand> {
    if !AUTH_STATUS_COMMANDS.contains(&type_word) {
        return Err(UnsupportedCommand { type_word });
    }

    Ok(match plaintext.first() {
        Some(&byte) => StatusObservation::Observed(byte),
        None => StatusObservation::Absent,
    })
}
