//! Offline protection wrapper and level-1/level-2 protected-body builders.
//!
//! The wrapper mirrors the evidence-specific `oi_symmetry_encrypt2` /
//! `oi_symmetry_decrypt2` format: a padded random stream encrypted with the
//! 16-round TEA primitive and a two-state feedback recurrence. It is not
//! standard CBC, XTEA or 32-round TEA.
//!
//! Everything here is offline. The API takes an explicit caller key and an
//! explicit entropy slice, or the deterministic
//! [`protect_without_entropy`] placeholder for the native five-argument form;
//! it derives no key from a password, persists nothing and performs no
//! transport, credential or session work. Seven zero trailer bytes are a
//! structural check, not authentication or integrity.

use core::fmt;

use crate::tea::{Key16, decrypt_block, encrypt_block};

/// Local hard cap on one raw ciphertext, a resource policy of this crate.
///
/// This is not a universal wire or receiver limit.
pub const MAX_RAW_CIPHERTEXT_LEN: usize = 8192;

/// Common observed input cap for the level-1/level-2 protected body callers.
pub const MAX_PROTECTED_INPUT_LEN: usize = 0xff2;

/// Minimum raw ciphertext: two eight-byte TEA blocks.
pub const MIN_RAW_CIPHERTEXT_LEN: usize = 16;

const TRAILER_LEN: usize = 7;
const OVERHEAD_LEN: usize = 10;

/// Which protected body layout to build or interpret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionLevel {
    /// Key echo, one ciphertext-length byte and the ciphertext.
    Level1,
    /// Ciphertext only; the caller supplies the key.
    Level2,
}

impl fmt::Display for ProtectionLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Level1 => f.write_str("level 1"),
            Self::Level2 => f.write_str("level 2"),
        }
    }
}

/// Failure while building a raw envelope or a protected body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectError {
    /// The plaintext exceeds the level caller's common input cap.
    InputTooLong {
        /// Supplied plaintext length.
        len: usize,
        /// Accepted maximum.
        max: usize,
    },
    /// Checked length arithmetic overflowed `usize`.
    LengthOverflow,
    /// The entropy slice is not exactly `P + 3` bytes for this plaintext.
    EntropyLength {
        /// Required entropy length.
        expected: usize,
        /// Supplied entropy length.
        actual: usize,
    },
    /// The raw ciphertext would exceed the local raw cap.
    CiphertextTooLong {
        /// Required ciphertext length.
        len: usize,
        /// Local maximum.
        max: usize,
    },
    /// The chosen level's body limit rejects this ciphertext length.
    LevelLimit {
        /// The requested level.
        level: ProtectionLevel,
        /// Aligned ciphertext length.
        ciphertext_len: usize,
        /// Accepted maximum.
        max: usize,
    },
}

impl fmt::Display for ProtectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLong { len, max } => {
                write!(f, "plaintext length {len} exceeds input cap {max}")
            }
            Self::LengthOverflow => f.write_str("length arithmetic overflow"),
            Self::EntropyLength { expected, actual } => {
                write!(f, "entropy length {actual}, need exactly {expected}")
            }
            Self::CiphertextTooLong { len, max } => {
                write!(f, "ciphertext length {len} exceeds cap {max}")
            }
            Self::LevelLimit {
                level,
                ciphertext_len,
                max,
            } => write!(
                f,
                "{level} ciphertext length {ciphertext_len} exceeds limit {max}"
            ),
        }
    }
}

impl std::error::Error for ProtectError {}

/// Failure while opening a raw envelope or a protected body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnprotectError {
    /// The ciphertext is shorter than the two-block envelope minimum.
    CiphertextTooShort {
        /// Supplied ciphertext length.
        len: usize,
        /// Minimum accepted length.
        min: usize,
    },
    /// The ciphertext length is not a multiple of eight.
    CiphertextNotAligned {
        /// Supplied ciphertext length.
        len: usize,
    },
    /// The ciphertext exceeds the local raw cap.
    CiphertextTooLong {
        /// Supplied ciphertext length.
        len: usize,
        /// Local maximum.
        max: usize,
    },
    /// The decrypted count byte implies a negative plaintext length.
    InvalidEnvelopeLength {
        /// Supplied ciphertext length.
        len: usize,
        /// Padding value from the decrypted count byte.
        pad: u8,
    },
    /// The derived plaintext exceeds the caller's output limit.
    OutputTooSmall {
        /// Derived plaintext length.
        required: usize,
        /// Caller maximum.
        max: usize,
    },
    /// A trailer byte is not zero.
    TrailerNotZero {
        /// Index in the decrypted stream.
        index: usize,
        /// Observed byte.
        value: u8,
    },
    /// A level-1 body is shorter than its key echo plus length byte.
    BodyTooShort {
        /// Supplied body length.
        len: usize,
        /// Minimum body length.
        min: usize,
    },
    /// A level-2 body was supplied without its external key.
    MissingKey,
}

impl fmt::Display for UnprotectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CiphertextTooShort { len, min } => {
                write!(f, "ciphertext length {len} is below {min}")
            }
            Self::CiphertextNotAligned { len } => {
                write!(f, "ciphertext length {len} is not a multiple of 8")
            }
            Self::CiphertextTooLong { len, max } => {
                write!(f, "ciphertext length {len} exceeds cap {max}")
            }
            Self::InvalidEnvelopeLength { len, pad } => {
                write!(f, "ciphertext length {len} is too short for pad {pad}")
            }
            Self::OutputTooSmall { required, max } => {
                write!(f, "plaintext length {required} exceeds output limit {max}")
            }
            Self::TrailerNotZero { index, value } => {
                write!(f, "trailer byte {index} is {value:#04x}, not zero")
            }
            Self::BodyTooShort { len, min } => {
                write!(f, "level-1 body length {len} is below {min}")
            }
            Self::MissingKey => f.write_str("level 2 requires an external key"),
        }
    }
}

impl std::error::Error for UnprotectError {}

fn padding(plaintext_len: usize) -> Option<usize> {
    let total = plaintext_len.checked_add(OVERHEAD_LEN)?;
    let remainder = total % 8;
    Some(if remainder == 0 { 0 } else { 8 - remainder })
}

/// Returns the padded raw ciphertext length for a plaintext of this size.
///
/// This is checked `usize` arithmetic only. It applies no ciphertext cap and
/// asserts no `u16` or wire validity; callers compare against their own limit.
pub fn envelope_len(plaintext_len: usize) -> Option<usize> {
    plaintext_len
        .checked_add(OVERHEAD_LEN)?
        .checked_add(padding(plaintext_len)?)
}

fn encrypt_stream(stream: &[u8], key: &Key16) -> Vec<u8> {
    let mut out = Vec::with_capacity(stream.len());
    let mut previous_cipher = [0_u8; 8];
    let mut previous_intermediate = [0_u8; 8];

    for block in stream.as_chunks::<8>().0 {
        let mut intermediate = [0_u8; 8];
        for i in 0..8 {
            intermediate[i] = block[i] ^ previous_cipher[i];
        }
        let encrypted = encrypt_block(intermediate, key);
        let mut cipher = [0_u8; 8];
        for i in 0..8 {
            cipher[i] = encrypted[i] ^ previous_intermediate[i];
        }
        out.extend_from_slice(&cipher);
        previous_intermediate = intermediate;
        previous_cipher = cipher;
    }

    out
}

fn decrypt_stream(ciphertext: &[u8], key: &Key16) -> Vec<u8> {
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut previous_cipher = [0_u8; 8];
    let mut previous_intermediate = [0_u8; 8];

    for block in ciphertext.as_chunks::<8>().0 {
        let mut staged = [0_u8; 8];
        for i in 0..8 {
            staged[i] = block[i] ^ previous_intermediate[i];
        }
        let intermediate = decrypt_block(staged, key);
        let mut plain = [0_u8; 8];
        for i in 0..8 {
            plain[i] = intermediate[i] ^ previous_cipher[i];
        }
        out.extend_from_slice(&plain);
        previous_cipher.copy_from_slice(block);
        previous_intermediate = intermediate;
    }

    out
}

fn check_entropy(plaintext_len: usize, entropy: &[u8]) -> Result<usize, ProtectError> {
    let pad = padding(plaintext_len).ok_or(ProtectError::LengthOverflow)?;
    let expected = pad.checked_add(3).ok_or(ProtectError::LengthOverflow)?;
    if entropy.len() != expected {
        return Err(ProtectError::EntropyLength {
            expected,
            actual: entropy.len(),
        });
    }
    Ok(pad)
}

fn protect_raw(
    plaintext: &[u8],
    key: &Key16,
    entropy: &[u8],
    ciphertext_cap: usize,
) -> Result<Vec<u8>, ProtectError> {
    let total = envelope_len(plaintext.len()).ok_or(ProtectError::LengthOverflow)?;
    if total > ciphertext_cap {
        return Err(ProtectError::CiphertextTooLong {
            len: total,
            max: ciphertext_cap,
        });
    }
    let pad = check_entropy(plaintext.len(), entropy)?;

    let mut stream = Vec::with_capacity(total);
    stream.push((entropy[0] & 0xf8) | pad as u8);
    stream.extend_from_slice(&entropy[1..1 + pad]);
    stream.extend_from_slice(&entropy[1 + pad..1 + pad + 2]);
    stream.extend_from_slice(plaintext);
    stream.extend_from_slice(&[0_u8; TRAILER_LEN]);

    Ok(encrypt_stream(&stream, key))
}

/// Builds one raw encrypted envelope.
///
/// `key` is a caller-supplied 16-byte key. `entropy` must be exactly `P + 3`
/// bytes, where `P` is this plaintext's padding: one count byte, `P` padding
/// bytes and two salt bytes. For future live use the caller must supply fresh
/// CSPRNG output; deterministic entropy is for tests only.
///
/// The plaintext is `n` bytes, the stream is `n + 10 + P` bytes (minimum 16,
/// always a multiple of 8), and the seven trailer bytes are zero. A ciphertext
/// longer than [`MAX_RAW_CIPHERTEXT_LEN`] is rejected before allocation.
pub fn protect(plaintext: &[u8], key: &Key16, entropy: &[u8]) -> Result<Vec<u8>, ProtectError> {
    protect_raw(plaintext, key, entropy, MAX_RAW_CIPHERTEXT_LEN)
}

/// Builds one raw encrypted envelope for a caller whose native form has no
/// entropy argument.
///
/// `Crypt.dll!oi_symmetry_encrypt2(in, in_len, key16, out, out_len)` takes five
/// arguments, so the native selector-1 inner blobs and the `0x0412` response
/// envelope pass no entropy. The function itself fills the count byte's upper
/// five bits, the `P` padding bytes and the two salt bytes; the decryptor
/// ignores all of them for length arithmetic. This crate does not reproduce
/// that internal generator, so this placeholder prefix is all zero and only the
/// low three count bits (the padding value) are meaningful.
///
/// The output has the same length and structure as a native call and round-
/// trips through [`unprotect`], but it is not byte-identical to one. The seven
/// zero trailer bytes remain a structural check, not authentication.
pub fn protect_without_entropy(plaintext: &[u8], key: &Key16) -> Result<Vec<u8>, ProtectError> {
    let pad = padding(plaintext.len()).ok_or(ProtectError::LengthOverflow)?;
    let entropy = vec![0_u8; pad + 3];
    protect_raw(plaintext, key, &entropy, MAX_RAW_CIPHERTEXT_LEN)
}

/// Opens one raw encrypted envelope.
///
/// The ciphertext must be at least 16 bytes, a multiple of 8 and no longer
/// than [`MAX_RAW_CIPHERTEXT_LEN`]. The length comes from the decrypted count
/// byte's low three bits; its upper bits and the two salt bytes are discarded.
/// All seven trailer bytes must be zero. No plaintext is returned until that
/// check passes, and `max_plaintext_len` is enforced before the plaintext copy.
///
/// This is a structural check only; it provides no authenticity, integrity or
/// wrong-key detection guarantee.
pub fn unprotect(
    ciphertext: &[u8],
    key: &Key16,
    max_plaintext_len: usize,
) -> Result<Vec<u8>, UnprotectError> {
    if ciphertext.len() < MIN_RAW_CIPHERTEXT_LEN {
        return Err(UnprotectError::CiphertextTooShort {
            len: ciphertext.len(),
            min: MIN_RAW_CIPHERTEXT_LEN,
        });
    }
    if !ciphertext.len().is_multiple_of(8) {
        return Err(UnprotectError::CiphertextNotAligned {
            len: ciphertext.len(),
        });
    }
    if ciphertext.len() > MAX_RAW_CIPHERTEXT_LEN {
        return Err(UnprotectError::CiphertextTooLong {
            len: ciphertext.len(),
            max: MAX_RAW_CIPHERTEXT_LEN,
        });
    }

    let stream = decrypt_stream(ciphertext, key);
    let pad = (stream[0] & 0x07) as usize;
    let plaintext_len = ciphertext
        .len()
        .checked_sub(pad)
        .and_then(|len| len.checked_sub(OVERHEAD_LEN))
        .ok_or(UnprotectError::InvalidEnvelopeLength {
            len: ciphertext.len(),
            pad: pad as u8,
        })?;

    if plaintext_len > max_plaintext_len {
        return Err(UnprotectError::OutputTooSmall {
            required: plaintext_len,
            max: max_plaintext_len,
        });
    }

    let trailer_start = stream.len() - TRAILER_LEN;
    for (offset, &value) in stream[trailer_start..].iter().enumerate() {
        if value != 0 {
            return Err(UnprotectError::TrailerNotZero {
                index: trailer_start + offset,
                value,
            });
        }
    }

    let plaintext_start = pad + 3;
    Ok(stream[plaintext_start..plaintext_start + plaintext_len].to_vec())
}

/// Builds the protected body for one level.
///
/// The common input cap is [`MAX_PROTECTED_INPUT_LEN`]. Level 1 requires
/// `L + 17 <= 255` where `L` is the aligned ciphertext length and produces
/// `key || u8(L) || cipher`. Level 2 requires `L <= 0xff2` and produces the
/// cipher itself. Neither body includes a wire terminator: the existing frame
/// encoder appends the single `0x03`.
pub fn protect_level(
    level: ProtectionLevel,
    plaintext: &[u8],
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ProtectError> {
    if plaintext.len() > MAX_PROTECTED_INPUT_LEN {
        return Err(ProtectError::InputTooLong {
            len: plaintext.len(),
            max: MAX_PROTECTED_INPUT_LEN,
        });
    }

    let ciphertext_len = envelope_len(plaintext.len()).ok_or(ProtectError::LengthOverflow)?;
    match level {
        ProtectionLevel::Level1 => {
            let max = 255 - 17;
            if ciphertext_len > max {
                return Err(ProtectError::LevelLimit {
                    level,
                    ciphertext_len,
                    max,
                });
            }
        }
        ProtectionLevel::Level2 => {
            let max = MAX_PROTECTED_INPUT_LEN;
            if ciphertext_len > max {
                return Err(ProtectError::LevelLimit {
                    level,
                    ciphertext_len,
                    max,
                });
            }
        }
    }

    let ciphertext = protect_raw(plaintext, key, entropy, MAX_RAW_CIPHERTEXT_LEN)?;
    match level {
        ProtectionLevel::Level1 => {
            let mut body = Vec::with_capacity(17 + ciphertext.len());
            body.extend_from_slice(key.as_bytes());
            body.push(ciphertext.len() as u8);
            body.extend_from_slice(&ciphertext);
            Ok(body)
        }
        ProtectionLevel::Level2 => Ok(ciphertext),
    }
}

/// Opens one protected body for the given level.
///
/// Level 1 takes the key from the 16-byte in-frame echo, cuts the ciphertext
/// at the actual `body.len() - 17` bytes and ignores the declared length byte
/// for sizing. Level 2 requires `external_key`; a missing key is a typed error.
/// There is no fallback between levels or keys.
pub fn unprotect_level(
    level: ProtectionLevel,
    body: &[u8],
    external_key: Option<&Key16>,
    max_plaintext_len: usize,
) -> Result<Vec<u8>, UnprotectError> {
    match level {
        ProtectionLevel::Level1 => {
            if body.len() < 17 {
                return Err(UnprotectError::BodyTooShort {
                    len: body.len(),
                    min: 17,
                });
            }
            let mut key = [0_u8; 16];
            key.copy_from_slice(&body[..16]);
            let key = Key16::from_bytes(key);
            unprotect(&body[17..], &key, max_plaintext_len)
        }
        ProtectionLevel::Level2 => {
            let key = external_key.ok_or(UnprotectError::MissingKey)?;
            unprotect(body, key, max_plaintext_len)
        }
    }
}
