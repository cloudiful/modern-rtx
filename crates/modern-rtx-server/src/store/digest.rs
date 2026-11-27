//! One-way digest used as the session lookup key.
//!
//! The sessions table must never hold a bearer token, because a copied database
//! would then be a set of usable credentials. It holds the SHA-256 digest of the
//! token instead, so a database read cannot be replayed against the API.
//!
//! The digest is deliberately unkeyed and unsalted: the key must be recomputable
//! from the presented token alone, and the tokens themselves are 122-bit random
//! UUIDv4 strings, so the only property required here is preimage resistance. A
//! salt or a password hash would break lookup-by-key without adding anything.
//!
//! SHA-256 is implemented here rather than taken from a crate because this crate
//! may not grow a dependency in this phase (the workspace is offline and the new
//! crates are not vendored). The implementation is checked against the published
//! NIST test vectors in the unit tests below; it is a plain hash function, not a
//! protocol construct, so its only requirement is to agree with those vectors.

use core::fmt;

/// Standard SHA-256 round constants.
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Initial SHA-256 state (first 32 bits of the fractional parts of the square
/// roots of the first eight primes).
const INITIAL: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = [0_u32; 64];
    for (index, word) in schedule.iter_mut().take(16).enumerate() {
        let offset = index * 4;
        *word = u32::from_be_bytes([
            block[offset],
            block[offset + 1],
            block[offset + 2],
            block[offset + 3],
        ]);
    }
    for index in 16..64 {
        let first = schedule[index - 15];
        let second = schedule[index - 2];
        let s0 = first.rotate_right(7) ^ first.rotate_right(18) ^ (first >> 3);
        let s1 = second.rotate_right(17) ^ second.rotate_right(19) ^ (second >> 10);
        schedule[index] = schedule[index - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[index - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for index in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choice = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(choice)
            .wrapping_add(K[index])
            .wrapping_add(schedule[index]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(majority);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// FIPS 180-4 SHA-256 over `data`.
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = INITIAL;

    for chunk in data.as_chunks::<64>().0 {
        compress(&mut state, chunk);
    }

    let remainder = data.as_chunks::<64>().1;
    let mut tail = [0_u8; 128];
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x80;
    // One 64-byte block if the terminator fits before the length field, two
    // otherwise. The length is a count of bits, big-endian.
    let padded = if remainder.len() < 56 { 64 } else { 128 };
    let bit_len = (data.len() as u64).wrapping_mul(8).to_be_bytes();
    tail[padded - 8..padded].copy_from_slice(&bit_len);
    for chunk in tail[..padded].as_chunks::<64>().0 {
        compress(&mut state, chunk);
    }

    let mut digest = [0_u8; 32];
    for (index, word) in state.iter().enumerate() {
        digest[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// SHA-256 digest of a bearer token, hex encoded.
///
/// This is the sessions table's primary key. It is one-way, so it can be logged
/// or persisted without exposing the token, and it is recomputable from the
/// presented token, which is what a lookup needs. [`TokenDigest`] deliberately
/// has no constructor from a digest string: a caller that only had a digest
/// could not authenticate anyway.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TokenDigest([u8; 32]);

impl TokenDigest {
    /// Digests a presented bearer token.
    pub fn of(token: &str) -> Self {
        Self(sha256(token.as_bytes()))
    }

    /// Lowercase hex form stored in the `sessions.token_digest` column.
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
            out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
        }
        out
    }
}

impl fmt::Display for TokenDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl fmt::Debug for TokenDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "TokenDigest({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    // Published FIPS 180-4 / NIST example vectors.
    #[test]
    fn matches_nist_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn token_digest_is_stable_hex() {
        let digest = TokenDigest::of("11111111-1111-4111-8111-111111111111");
        assert_eq!(digest.to_hex().len(), 64);
        assert_eq!(digest.to_hex(), digest.to_string());
        assert_eq!(
            digest,
            TokenDigest::of("11111111-1111-4111-8111-111111111111")
        );
        assert_ne!(
            digest,
            TokenDigest::of("22222222-2222-4222-8222-222222222222")
        );
        // The digest must not leak the token it was built from.
        assert!(!digest.to_hex().contains("11111111"));
    }
}
