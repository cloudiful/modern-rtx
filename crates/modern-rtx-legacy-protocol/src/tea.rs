//! Verified 16-round TEA block primitive used by the legacy protection wrapper.
//!
//! This is the 16-round TEA variant found in the retained `Crypt.dll` reports,
//! not standard 32-iteration TEA and not XTEA: there is no key expansion and no
//! `sum >> 11` selection. All 32-bit arithmetic wraps and words cross the byte
//! boundary big-endian.

/// TEA round delta.
pub const DELTA: u32 = 0x9E37_79B9;

/// Number of full rounds (two half-updates per round).
pub const ROUNDS: u32 = 16;

const INITIAL_DECRYPT_SUM: u32 = 0xE377_9B90;

/// A caller-supplied 16-byte key.
///
/// The wrapper intentionally does not implement `Debug` or `Display`, so key
/// bytes cannot be logged accidentally. It derives no key material.
#[derive(Clone, Copy)]
pub struct Key16([u8; 16]);

impl Key16 {
    /// Wraps exactly 16 supplied bytes as a key.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrows the key bytes, for example to build the level-1 key echo.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    fn words(self) -> [u32; 4] {
        let b = self.0;
        [
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
            u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        ]
    }
}

fn mix(x: u32, add: u32, other: u32, sum: u32) -> u32 {
    ((x >> 5).wrapping_add(other)) ^ ((x << 4).wrapping_add(add)) ^ sum.wrapping_add(x)
}

fn encrypt_words(mut v0: u32, mut v1: u32, key: [u32; 4]) -> (u32, u32) {
    let mut sum = 0_u32;
    for _ in 0..ROUNDS {
        sum = sum.wrapping_add(DELTA);
        v0 = v0.wrapping_add(mix(v1, key[0], key[1], sum));
        v1 = v1.wrapping_add(mix(v0, key[2], key[3], sum));
    }
    (v0, v1)
}

fn decrypt_words(mut v0: u32, mut v1: u32, key: [u32; 4]) -> (u32, u32) {
    let mut sum = INITIAL_DECRYPT_SUM;
    for _ in 0..ROUNDS {
        v1 = v1.wrapping_sub(mix(v0, key[2], key[3], sum));
        v0 = v0.wrapping_sub(mix(v1, key[0], key[1], sum));
        sum = sum.wrapping_sub(DELTA);
    }
    (v0, v1)
}

/// Encrypts one 8-byte block with a 16-byte key.
pub fn encrypt_block(block: [u8; 8], key: &Key16) -> [u8; 8] {
    let v0 = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
    let v1 = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
    let (v0, v1) = encrypt_words(v0, v1, key.words());
    let mut out = [0_u8; 8];
    out[..4].copy_from_slice(&v0.to_be_bytes());
    out[4..].copy_from_slice(&v1.to_be_bytes());
    out
}

/// Decrypts one 8-byte block with a 16-byte key.
pub fn decrypt_block(block: [u8; 8], key: &Key16) -> [u8; 8] {
    let v0 = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
    let v1 = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
    let (v0, v1) = decrypt_words(v0, v1, key.words());
    let mut out = [0_u8; 8];
    out[..4].copy_from_slice(&v0.to_be_bytes());
    out[4..].copy_from_slice(&v1.to_be_bytes());
    out
}
