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
//! SHA-256 comes from the `sha2` crate. It is a plain hash function, not a
//! protocol construct, so its only requirement is to agree with the published
//! FIPS 180-4 vectors, which the unit tests below check.

use core::fmt;

use sha2::{Digest, Sha256};

/// FIPS 180-4 SHA-256 over `data`.
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&Sha256::digest(data));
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
