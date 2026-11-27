//! 16-cycle TEA block primitive for the info-server protocol family.
//!
//! The RE port (`REPORT.md` §1, `Crypt.dll!TeaEncryptECB`) uses the same
//! 16-round TEA variant as the 8000 session layer: delta `0x9e37_79b9`, no key
//! expansion, and 32-bit block and key words read and written big-endian.
//!
//! This module is a thin, byte-array-shaped view of the crate's already
//! verified [`crate::tea`] primitive, so the info-server code can take a plain
//! `&[u8; 16]` key without depending on the `Key16` newtype used by the
//! protection wrapper.

/// TEA round delta, re-exported from [`crate::tea`].
pub use crate::tea::{DELTA, ROUNDS};

use crate::tea::Key16;

/// Encrypts one 8-byte block with a 16-byte big-endian key.
pub fn encrypt_block(block: &[u8; 8], key: &[u8; 16]) -> [u8; 8] {
    crate::tea::encrypt_block(*block, &Key16::from_bytes(*key))
}

/// Decrypts one 8-byte block with a 16-byte big-endian key.
pub fn decrypt_block(block: &[u8; 8], key: &[u8; 16]) -> [u8; 8] {
    crate::tea::decrypt_block(*block, &Key16::from_bytes(*key))
}
