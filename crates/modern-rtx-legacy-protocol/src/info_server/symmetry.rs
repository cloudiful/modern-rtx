//! `oi_symmetry_encrypt2` / `_decrypt2`: the chained, padded info-server wrapper.
//!
//! The native wrapper is a two-state feedback mode, not CBC and not ECB. Each
//! 8-byte block is XORed with the *previous ciphertext block* before TEA and
//! with the *previous intermediate block* after it; the state buffer holds the
//! intermediate block, never the emitted ciphertext:
//!
//! ```text
//! C_-1 = F_-1 = 0
//! F_n  = P_n XOR C_(n-1)
//! C_n  = TEA(F_n) XOR F_(n-1)
//! ```
//!
//! `P_n` is a block of the formatted stream, not the caller's payload: one
//! count byte (low three bits are the padding count, the rest are random), `P`
//! random padding bytes, two salt bytes, the payload, and seven zero trailer
//! bytes. The stream is `L + 10 + P` bytes, always a multiple of 8, and the
//! decryptor recovers `L = cipherlen - (stream[0] & 7) - 10` and reads the
//! payload at `pad + 3`.
//!
//! This is a structural envelope, not an authenticated one: the two salt bytes
//! and the padding are ignored by the decryptor, and the seven zero trailer
//! bytes are a structural check, not a MAC. A wrong key is visible only as a
//! failed trailer check or a structurally implausible length. Nothing here
//! derives key material; the caller supplies the 16-byte key and, on the
//! encrypt side, the random prefix. A runtime calling this module must fill the
//! prefix from a CSPRNG (for example `uuid::Uuid::new_v4()` bytes); tests pass
//! fixed bytes.

use core::fmt;

use crate::info_server::tea;

/// Length of one block and of the caller-supplied random prefix, in bytes.
pub const BLOCK_LEN: usize = 8;

/// Fixed overhead of the wrapper: the count byte, the two salt bytes and the
/// seven zero trailer bytes.
pub const OVERHEAD_LEN: usize = 10;

/// Length of the zero trailer that closes every formatted stream.
pub const TRAILER_LEN: usize = 7;

/// Smallest possible ciphertext: a payload of zero bytes.
pub const MIN_CIPHERTEXT_LEN: usize = 16;

/// Mask selecting the padding count from the stream's first byte.
const PAD_MASK: u8 = 0x07;

/// Failure while opening a wrapped ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptError {
    /// The ciphertext is shorter than one prefix block plus one data block.
    CiphertextTooShort {
        /// Supplied ciphertext length.
        len: usize,
        /// Minimum accepted length.
        min: usize,
    },
    /// The ciphertext length is not a multiple of the block size.
    CiphertextNotAligned {
        /// Supplied ciphertext length.
        len: usize,
    },
    /// The decrypted padding byte implies a negative plaintext length.
    InvalidPadding {
        /// Supplied ciphertext length.
        len: usize,
        /// Padding count recovered from the first plaintext byte.
        pad: u8,
    },
    /// A trailer byte is not zero.
    TrailerNotZero {
        /// Stream offset of the offending byte.
        index: usize,
        /// Observed value.
        value: u8,
    },
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CiphertextTooShort { len, min } => {
                write!(f, "ciphertext length {len} is below {min}")
            }
            Self::CiphertextNotAligned { len } => {
                write!(
                    f,
                    "ciphertext length {len} is not a multiple of {BLOCK_LEN}"
                )
            }
            Self::InvalidPadding { len, pad } => {
                write!(f, "ciphertext length {len} is too short for padding {pad}")
            }
            Self::TrailerNotZero { index, value } => {
                write!(f, "trailer byte {index} is {value:#04x}, not zero")
            }
        }
    }
}

impl std::error::Error for DecryptError {}

/// Padding count for a payload of `plaintext_len` bytes.
///
/// `(8 - (L + 10) % 8) % 8`, computed from `L % 8` so it cannot overflow.
fn padding(plaintext_len: usize) -> usize {
    let remainder = (plaintext_len % BLOCK_LEN + 2) % BLOCK_LEN;
    if remainder == 0 {
        0
    } else {
        BLOCK_LEN - remainder
    }
}

/// Length of the wrapped ciphertext for a payload of `plaintext_len` bytes.
///
/// Returns `None` only when the length arithmetic overflows `usize`. This is
/// the `L + 10 + P` rule: 0 and 4 bytes become 16, 7 becomes 24 and 62 becomes
/// 72.
pub fn ciphertext_len(plaintext_len: usize) -> Option<usize> {
    let padded = plaintext_len.checked_add(2)?.checked_add(BLOCK_LEN - 1)? & !(BLOCK_LEN - 1);
    padded.checked_add(BLOCK_LEN)
}

/// Expands the caller's 8-byte random prefix into the `P + 3` bytes the stream
/// needs: the count byte, `P` padding bytes and two salt bytes.
///
/// `P` is at most 7, so the required prefix is at most 10 bytes. The 8-byte
/// prefix is cycled to fill the extra positions; every byte still comes from
/// the caller's CSPRNG output.
fn prefix_bytes(prefix: [u8; BLOCK_LEN], pad: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(pad + 3);
    bytes.push(prefix[0]);
    for index in 0..pad + 2 {
        bytes.push(prefix[(index + 1) % BLOCK_LEN]);
    }
    bytes
}

fn encrypt_stream(stream: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(stream.len());
    let mut previous_cipher = [0_u8; BLOCK_LEN];
    let mut previous_intermediate = [0_u8; BLOCK_LEN];

    for block in stream.as_chunks::<BLOCK_LEN>().0 {
        let mut intermediate = [0_u8; BLOCK_LEN];
        for index in 0..BLOCK_LEN {
            intermediate[index] = block[index] ^ previous_cipher[index];
        }
        let encrypted = tea::encrypt_block(&intermediate, key);
        let mut cipher = [0_u8; BLOCK_LEN];
        for index in 0..BLOCK_LEN {
            cipher[index] = encrypted[index] ^ previous_intermediate[index];
        }
        out.extend_from_slice(&cipher);
        previous_intermediate = intermediate;
        previous_cipher = cipher;
    }

    out
}

fn decrypt_stream(ciphertext: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut previous_cipher = [0_u8; BLOCK_LEN];
    let mut previous_intermediate = [0_u8; BLOCK_LEN];

    for block in ciphertext.as_chunks::<BLOCK_LEN>().0 {
        let mut staged = [0_u8; BLOCK_LEN];
        for index in 0..BLOCK_LEN {
            staged[index] = block[index] ^ previous_intermediate[index];
        }
        let intermediate = tea::decrypt_block(&staged, key);
        let mut plain = [0_u8; BLOCK_LEN];
        for index in 0..BLOCK_LEN {
            plain[index] = intermediate[index] ^ previous_cipher[index];
        }
        out.extend_from_slice(&plain);
        previous_cipher.copy_from_slice(block);
        previous_intermediate = intermediate;
    }

    out
}

/// Wraps `plain` with the info-server two-state feedback mode and a
/// caller-supplied prefix.
///
/// `prefix` is the 8-byte random block; its first byte's upper five bits are
/// preserved and the low three bits are replaced with this payload's padding
/// count, exactly as `oi_symmetry_encrypt2` does. Callers must pass fresh
/// CSPRNG output at runtime; the parameter exists so the function itself stays
/// deterministic and dependency-free.
///
/// The returned length always equals [`ciphertext_len`].
pub fn encrypt2(plain: &[u8], key: &[u8; 16], prefix: [u8; BLOCK_LEN]) -> Vec<u8> {
    let pad = padding(plain.len());
    let entropy = prefix_bytes(prefix, pad);

    let mut stream = Vec::with_capacity(plain.len() + OVERHEAD_LEN + pad);
    stream.push((entropy[0] & !PAD_MASK) | pad as u8);
    stream.extend_from_slice(&entropy[1..1 + pad]);
    stream.extend_from_slice(&entropy[1 + pad..3 + pad]);
    stream.extend_from_slice(plain);
    stream.extend_from_slice(&[0_u8; TRAILER_LEN]);

    encrypt_stream(&stream, key)
}

/// Opens ciphertext produced by [`encrypt2`], or by the native `encrypt2` call.
///
/// The padding count comes from the first decrypted byte; the two-byte salt and
/// the padding bytes are discarded and the seven zero trailer bytes are
/// verified. A wrong key is therefore visible as a trailer violation or an
/// implausible length, though the wrapper still has no MAC.
pub fn decrypt2(cipher: &[u8], key: &[u8; 16]) -> Result<Vec<u8>, DecryptError> {
    if cipher.len() < MIN_CIPHERTEXT_LEN {
        return Err(DecryptError::CiphertextTooShort {
            len: cipher.len(),
            min: MIN_CIPHERTEXT_LEN,
        });
    }
    if !cipher.len().is_multiple_of(BLOCK_LEN) {
        return Err(DecryptError::CiphertextNotAligned { len: cipher.len() });
    }

    let stream = decrypt_stream(cipher, key);
    let pad = (stream[0] & PAD_MASK) as usize;
    let plaintext_len = cipher
        .len()
        .checked_sub(pad)
        .and_then(|len| len.checked_sub(OVERHEAD_LEN))
        .ok_or(DecryptError::InvalidPadding {
            len: cipher.len(),
            pad: pad as u8,
        })?;

    let trailer_start = stream.len() - TRAILER_LEN;
    for (offset, &value) in stream[trailer_start..].iter().enumerate() {
        if value != 0 {
            return Err(DecryptError::TrailerNotZero {
                index: trailer_start + offset,
                value,
            });
        }
    }

    let start = pad + 3;
    Ok(stream[start..start + plaintext_len].to_vec())
}
