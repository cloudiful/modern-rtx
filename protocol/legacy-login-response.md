# Legacy status-0 and 0x0412 response builders

Offline builders for the two server→client bodies this crate can already parse
or decrypt. Both take explicit caller inputs, emit exactly the observed byte
shapes and are checked only by round-tripping into the existing strict
parser/decryptor.

**Boundary:** producing a structurally valid response proves nothing about a
real server's acceptance, ordering, status policy or authentication. These are
format primitives, not a test double for a real RTX server.

## Evidence basis

The shapes come from decrypted capture of the live exchange, cross-checked
against the receive paths described in
[legacy prelogin receive](./legacy-prelogin-receive.md) and
[legacy login receive](./legacy-login-receive.md). Only the plaintext layout is
asserted here; no
captured bytes, keys, digests or nonces are stored in the repository.

## `0x0400` status-0 response

23 bytes for a five-unit account:

```text
00                      status byte, always 0 for this builder
BE32 opaque_dword       first u32 at body offset 1
u8   n                  n = 2 * (units + 1)
n bytes                 account UTF-16LE, terminated by 00 00
BE32 nonce              u32 after the string field
u8   selector_byte      one trailing selector byte
```

`build_status0_body(&Status0ResponseParams { opaque_dword, account_units, nonce,
selector_byte })` enforces the parser's own account rules: at most
`MAX_STATUS0_ACCOUNT_UNITS = 126` content units and no zero unit, so `n <= 254`.

Selector semantics are the parser's, not re-derived:

| caller `selector_state` | parser consumes | effective selector |
|---|---|---|
| `3` | no trailing byte | `3` |
| any other state | one trailing byte | `selector_byte.wrapping_add(1)` |

Because this builder always writes one trailing byte, its output is accepted at
state `0`, `1`, `2`, `4` (and any state except `3`) and rejected at state `3` as
`TrailingBytes`. That rejection is the existing parser behaviour, not a defect
in the builder. Field roles stay unknown; the names are evidence-scoped aliases.

## `0x0412` LOGIN response

33 bytes on the wire:

```text
00 || level2_envelope(20-byte plaintext)
plaintext = BE32 opaque_dword || 16-byte message_key
```

`build_0412_response_body(opaque_dword, message_key, key)` protected the 20-byte
plaintext with P28 level 2. For 20 plaintext bytes the envelope is
`20 + 10 + 2 = 32` bytes (padding `P = (8 - (20 + 10) % 8) % 8 = 2`), so the body
is `1 + 32 = 33` bytes.

The native call is the five-argument
`Crypt.dll!oi_symmetry_encrypt2(in, len, key16, out, out_len)`, which supplies
its own count/padding/salt prefix. This crate does not model that generator, so
it uses `protection::protect_without_entropy`: same length and structure, zero
prefix bytes, padding value in the count byte's low three bits. The result is
**not byte-identical** to a native envelope but decrypts identically.

The builder's output feeds `receive0412::decrypt_0412_zero_prefixed` after
framing: decoding yields `plaintext.len() == 20`, `prefix || BE32 || key`.
No message-key semantics, status meaning or session effect is claimed.

## Rust API

- `prelogin_response::build_status0_body(&Status0ResponseParams) -> Result<Vec<u8>, Status0BuildError>`
- `prelogin_response::MAX_STATUS0_ACCOUNT_UNITS`
- `login_response::build_0412_response_body(u32, &[u8; 16], &Key16) -> Result<Vec<u8>, LoginResponseError>`
- `login_response::LOGIN_0412_RESPONSE_PREFIX` (`0x00`),
  `LOGIN_0412_RESPONSE_PLAINTEXT_LEN` (20), `LOGIN_0412_RESPONSE_BODY_LEN` (33)

Neither builder performs IO, keeps state, logs material or derives keys. The
envelope key is a `Key16`, which has no `Debug` or `Display`. The 16-byte message
key is a plain caller-supplied array with no logging wrapper of its own, so a
caller must never format, print or log it.

## Out of scope

No server implementation, no status/authentication semantics, no ordering or
state machine, no key derivation, no transport and no claim that a real client
would accept these bodies.
