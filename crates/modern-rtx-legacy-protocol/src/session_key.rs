//! Offline model of the level-1 frame-key generator `FUN_1001b250`.
//!
//! The retained `RTXNetClient.dll` function seeds the CRT with
//! `srand(time(NULL))` (`0x1001b255` / `0x1001b25d`) and then stores eight
//! `(rand() & 0xffff)` words little-endian into `A+0x14 .. A+0x24`
//! (`0x1001b264` .. `0x1001b27e`). The result is the level-1 key echoed in
//! outbound protected bodies.
//!
//! This is not cryptographic randomness: the seed has one-second resolution,
//! same-second resets can repeat the same key, and other `rand()` users in the
//! process shift the sequence. The library never reads the clock and keeps no
//! global PRNG state; both entry points take explicit input so tests stay
//! deterministic.
//!
//! No key bytes are stored, logged or derived from a real client.

/// Number of 16-bit words in a generated frame key.
pub const FRAME_KEY_WORDS: usize = 8;

/// Assembles eight words into a 16-byte frame key, little-endian per word.
///
/// This is the byte layout of the native `A+0x14` writes, with no dependence
/// on how the words were produced.
pub fn frame_key_from_words(words: [u16; FRAME_KEY_WORDS]) -> [u8; 16] {
    let mut key = [0_u8; 16];
    for (index, word) in words.iter().enumerate() {
        key[index * 2..index * 2 + 2].copy_from_slice(&word.to_le_bytes());
    }
    key
}

fn msvc_rand(state: &mut u32) -> u16 {
    *state = state.wrapping_mul(214_013).wrapping_add(2_531_011);
    ((*state >> 16) & 0x7fff) as u16
}

/// Reproduces the observed `srand(seed)` followed by eight `rand()` words.
///
/// The native producer seeds with `time(NULL)` and calls the CRT `rand` eight
/// times, masking each result to its low 16 bits. This function takes the seed
/// explicitly instead of reading the clock and does not touch global CRT state.
/// The arithmetic follows the MSVC `rand` recurrence
/// `state = state * 214013 + 2531011`, output `(state >> 16) & 0x7fff`.
///
/// Do not treat the result as a secret or a cryptographic key.
pub fn frame_key_from_seed(seed: u32) -> [u8; 16] {
    let mut state = seed;
    let mut words = [0_u16; FRAME_KEY_WORDS];
    for word in &mut words {
        *word = msvc_rand(&mut state);
    }
    frame_key_from_words(words)
}
