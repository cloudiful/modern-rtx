# Legacy protection wrapper and protected bodies

Offline description of the 16-round TEA primitive, the padded two-feedback
envelope and the level-1/level-2 protected-body layouts implemented in
`crates/modern-rtx-legacy-protocol`. The crate is linked into the server and the
legacy transport, but not wired to the web client or a real identity provider.
The `0x0400` prelogin builder and the `0x0412` selector-1 LOGIN builder compose
this level-1 wrapper; see [legacy prelogin](./legacy-prelogin.md) and
[legacy login selector 1](./legacy-login-selector1.md). The strict encrypted
`0x0400` receive composition is in
[legacy prelogin receive](./legacy-prelogin-receive.md); the strict
zero-prefixed `0x0412` response decrypt is in
[legacy login receive](./legacy-login-receive.md).

## Evidence basis

The algebra follows the TEA and wrapper implementations:

- `Crypt.dll` TEA encrypt/decrypt and the `oi_symmetry_encrypt2` /
  `oi_symmetry_decrypt2` wrapper;
- `RTXNetClient.dll` `FUN_10018430` for the level-1/level-2 body and total
  length.

The level totals
are `L + 0x1f` (level 1) and `L + 0x0e` (level 2), where `L` is the aligned
ciphertext length. The decisive instructions are `0x10018498` (writes
`L + 0x11` to the header addend slot), `0x1001856b`/`0x10018573` (level 1) and
`0x10018657`/`0x1001865f` (level 2). The framing rule is unchanged:
`total = 14 + body`, terminator at `total - 1` (see
[legacy framing](./legacy-framing.md)).

Only the listed facts are implemented. This document is not a compatibility,
authentication or interoperability claim, and no captured frame or known-answer
vector exists.

## TEA primitive

This is the legacy 16-round TEA variant, not standard 32-iteration TEA and not
XTEA: no key expansion, no `sum >> 11` selection.

```text
delta = 0x9e3779b9
mix(x, a, b, sum) = ((x >> 5) + b) ^ ((x << 4) + a) ^ (sum + x)

encrypt(v0, v1, k):
  sum = 0
  repeat 16:
    sum += delta
    v0 += mix(v1, k0, k1, sum)
    v1 += mix(v0, k2, k3, sum)

decrypt(v0, v1, k):
  sum = 0xe3779b90
  repeat 16:
    v1 -= mix(v0, k2, k3, sum)
    v0 -= mix(v1, k0, k1, sum)
    sum -= delta
```

All 32-bit additions and shifts wrap; words are loaded and stored big-endian.
`k0..k3` are the four big-endian words of the 16-byte key. The public API is
`encrypt_block` / `decrypt_block` over an 8-byte block and a `Key16`.

## Envelope

For a plaintext of `n` bytes:

```text
P = (8 - ((n + 10) % 8)) % 8
stream = [ (entropy[0] & 0xf8) | P ]  ||  P entropy bytes  ||  2 salt bytes  ||  plaintext  ||  7 zero bytes
total = n + 10 + P
```

`total` is always a multiple of 8 and at least 16. The count byte's low three
bits carry `P`, its upper five bits are random and ignored on decryption; the
two salt bytes are ignored by length arithmetic. The seven zero trailer bytes
are the only structural check and do not provide integrity or authenticity.
The caller supplies exactly `P + 3` entropy bytes: one count byte, `P` padding
bytes and two salt bytes.

Ciphertext feedback uses two states:

```text
C[-1] = F[-1] = 0
F[i] = P[i] XOR C[i-1]
C[i] = TEA(F[i]) XOR F[i-1]
```

Decryption is the exact inverse:

```text
F[i] = TEA_dec(C[i] XOR F[i-1])
P[i] = F[i] XOR C[i-1]
```

This is not standard CBC.

## Guard order

Decryption rejects, in order:

1. ciphertext shorter than 16 bytes;
2. ciphertext length not a multiple of 8;
3. ciphertext longer than the crate's local `0x2000` raw cap;
4. a derived plaintext length below zero from the decrypted count byte;
5. a derived plaintext length above the caller's explicit output limit;
6. any non-zero trailer byte.

No plaintext is returned before the trailer check. A wrong key, a modified
ciphertext or a corrupted trailer is not guaranteed to be detected; the wrapper
is unauthenticated.

## Protected bodies

Both levels take plaintext up to the common observed input cap `0xff2` (4082
bytes) and build a body only; the existing frame encoder appends the single wire
`0x03`. The body never carries a protection-level terminator.

| | level 1 | level 2 |
|---|---|---|
| body | `key16 || u8(L) || cipher` | `cipher` |
| body length | `L + 17` | `L` |
| frame total | `L + 31` | `L + 14` |
| body limit | `L + 17 <= 255` (`L <= 238`) | `L <= 0xff2` |
| largest aligned `L` | 232 for 222 plaintext bytes | 4080 for 4070 plaintext bytes |
| key | in-frame echo, used on unprotect | caller-supplied, required |

`L` is the aligned raw ciphertext length, not the plaintext length. The level-1
length byte is informational on unprotect: the ciphertext is cut at the actual
`body.len() - 17`, so a changed declared byte does not change the cut. That
byte is not the frame total field. Level 1 uses the in-frame key; a
caller-supplied key is not consulted. Level 2 requires its external key and
never falls back to another level or key.

## Rust API

- `Key16` — 16 caller-supplied bytes; deliberately no `Debug` or `Display`, no
  key derivation and no secure-erasure or constant-time claim.
- `envelope_len(plaintext_len) -> Option<usize>` — checked `usize` arithmetic
  only; it applies no ciphertext cap and asserts no `u16` or wire validity.
- `protect(plaintext, key, entropy) -> Result<Vec<u8>, ProtectError>` — raw
  envelope; entropy must be exactly `P + 3`.
- `protect_without_entropy(plaintext, key) -> Result<Vec<u8>, ProtectError>` —
  the native five-argument shape with a deterministic zero prefix; same length
  and structure, not byte-identical to a native call.
- `unprotect(ciphertext, key, max_plaintext_len) -> Result<Vec<u8>, UnprotectError>`
  — raw envelope with the guard order above.
- `protect_level(level, plaintext, key, entropy) -> Result<Vec<u8>, ProtectError>`
  and `unprotect_level(level, body, external_key, max_plaintext_len)` — the
  level-1/level-2 body builders and openers.
- `MAX_RAW_CIPHERTEXT_LEN = 0x2000` — local resource policy, not a universal
  wire or receiver limit.
- `MAX_PROTECTED_INPUT_LEN = 0xff2` — common observed caller input cap.

Encryption checks the total length before allocating; decryption checks the
ciphertext cap and output limit before returning the plaintext copy. Malformed
or oversized inputs are typed errors, never panics or partial plaintext.

## Entropy and key handling

There is no default RNG, MSVC `_rand` reproduction, LCG or key derivation. The
caller passes entropy explicitly, which makes deterministic fixtures possible
and keeps host CRT state out of the protocol. For future live use the caller
must supply fresh CSPRNG output; deterministic entropy is for tests only. No
real secret fixtures or key logs are kept, and no old key literal is copied.

## Synthetic vectors

`tools/reference.py` is an independent Python transcription of this algebra. It
does not import or call the Rust crate, a library or an original binary.
Regenerate the synthetic vectors with:

```bash
uv run --no-project --python python3 crates/modern-rtx-legacy-protocol/tools/reference.py --generate
```

The vectors cover zero and non-zero blocks, wrapping/high-bit inputs, the first
TEA round, every padding residue, the required envelope lengths, multi-block
input, level boundaries and an intentionally non-zero trailer. All are
specification-derived synthetic vectors, not captures, KATs or interoperability
evidence.

## Out of scope

No transport or socket, no runtime key or credential handling, no real RTX
connector or session, no authentication-success judgement, no mode-3 automaton,
no non-`2` cipher aliases, no old client execution and no external runtime
dependency. The selector-1 LOGIN module adds only the minimal RustCrypto
`md-5` compatibility crate. Unverified authentication stays fail-closed in the
real provider.
