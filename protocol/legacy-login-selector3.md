# Legacy 0x0412 LOGIN selector-3 decoded-input material

Offline description of the safe selector-3 subset of the legacy LOGIN builder
in `crates/modern-rtx-legacy-protocol`. The caller supplies already-decoded
bytes of length `0..=32`; the module copies them raw into a zero-padded 32-byte
body field, derives their MD5 compatibility digest and optionally composes the
level-1 outer frame. It is a protocol primitive, not a login attempt or
authentication claim.

## Evidence basis

The contract follows the retained builder
`FUN_1000d570` (`0x1000d570..0x1000de7b`). Selector `3` shares the `0x0412`
common body/outer-protection/submit tail with selectors 1 and 2. It does not
call inner TEA protection and does not write `A+0x44`. The
retained `A+0x14` slot's initial local producer is the
`time(NULL)`-seeded CRT `rand` sequence described in
[the selector-1 spec](legacy-login-selector1.md).

## Safe decoded input

No Base64, `CP_ACP` or other text conversion is implemented. The API accepts
only already-decoded bytes; the caller owns decoding correctness and must not
pass longer legacy inputs. The safe subset is:

- `decoded.len() <= 32`; 33 or more is a typed error before allocation or
  crypto;
- bytes are copied raw, including embedded `0x00`;
- the MD5 covers exactly the supplied bytes, not the zero-padded body field;
- empty input is valid and produces `MD5("")`.

The old Base64 decoder is not modeled: it has no destination-capacity argument,
can write beyond its 128-byte zeroed local buffer for long input, and its NULL
source path is unsafe. The old `Md5HashBuffer` length is the original decoded
length, so lengths above 32 use zero-extension and lengths above 128 are
memory-unsafe. This module intentionally exposes only the bounded decoded seam
and does not add a decoder dependency or claim arbitrary Base64 compatibility.

## Digest

```text
digest = MD5(decoded bytes)
```

Empty input gives `d41d8cd98f00b204e9800998ecf8427e`; `01 02 03` gives
`5289df737df57326fcdd22597afb1fac`. The digest is legacy compatibility material,
not a password, account, session key or authentication result. It is returned as
`Digest16` with no `Debug`/`Display`; the builder performs no automatic A-field
write.

The 32-byte body field is the decoded input followed by zero padding. The digest
never includes that padding unless the input itself contains those zero bytes.

## Common body

Let `W = 2 * (client_units + 1)` and optional `G = 0` or `16` for the raw GUID.
The exact body is:

```text
W (u8) || client UTF-16LE with 0000 || 03 || 20 || blob32
       || 00 || [16 raw GUID bytes, only when present] || flag
```

`blob32` is exactly 32 bytes: the decoded input copied raw and zero-padded. Both
the second-blob length `00` and the final flag are present. Body length is
`W + 37 + G`.

`client_field_utf16` is the content of `client+0x5ec0` without its terminator.
At most 126 units are accepted, no zero unit is allowed, and unpaired surrogates
are preserved as UTF-16LE. The canonical `0000` terminator is appended. The old
low-byte wrap of `W` is rejected rather than silently truncated.

Selector3 does not use `client+0x5f40` and adds no big-endian dword. There is no
inner TEA blob, inner key or inner entropy.

## Frame and outer protection

The explicit header uses command `0x0412`, fixed bytes `+3 = 1`, `+4 = 1`,
caller-supplied `byte0`, `sequence` and `client_dword_5ebc` as the opaque
`+9..+13` value. `byte0` has no hidden default; fixtures use `0x02` from
retained constructor evidence.

`build_selector3_unprotected_frame` is a plain intermediate for offline
inspection only. `build_selector3_protected_frame` protects the **whole**
unprotected body with P28 `protect_level(Level1, body, outer_key,
outer_entropy)` and then uses the P27 frame encoder. The outer `L` is derived
from the whole body; frame total is `L + 31`, and exactly one wire `0x03` is
appended. `outer_key: &Key16` and `outer_entropy` are explicit machine-caller
inputs; the outgoing level-1 bound applies, not the incoming receive cap.

The fixed `CD` client field and `01 02 03` decoded bytes give body 43, outer
`L = 56` and frame 87 without GUID; with GUID the body is 59, `L = 72` and the
frame is 103.

## Strict boundaries

- Decoded input: lengths 0 through 32 accepted; 33 or more rejected. Empty and
  all-zero inputs are valid; no input is mutated.
- Client field: 126 units accepted, 127 rejected; embedded zero rejected.
- Outer level 1: without GUID, 91 client units produce body 221 and succeed,
  while 92 produce body 223 and hit the level-1 limit (`L = 240`, max 238).
  With GUID, 83 succeed and 84 are rejected. A standalone body for 126 client
  units remains representable but can fail outer protection.
- Outer entropy must be exactly the P28 `P + 3` length for the body; short and
  long inputs are typed errors.

## State and safety

The old branch's MD5 write is mirrored to `A+0x24` only on local submit success;
`A+0xee` receives separate zeros and `A+0x44` is untouched. Those DLL field
writes are not modeled, not default keys and not a runtime mirror API. The
retained `A+0x14` slot is filled locally at construction/reset by the
`time(NULL)`-seeded CRT `rand` sequence (P42); actual values, scoped epoch
relationship and server acceptance remain unproven, and this builder still
requires an explicit caller key.

The 32 body bytes are protocol material, not a key-slot write. A successful
build is syntax/material only, never submit, server acceptance, authentication
or a session result. No transport, retry, timer, queue or selector-3 handshake
is implemented. No static key or node-template bytes are published.

## Reference model

`tools/reference.py` extends the independent stdlib-`hashlib` and protection
model with synthetic selector-3 digest, body and protected-frame vectors.
All vectors are synthetic; no capture, KAT, interoperability or authentication
claim exists.

## Unknowns

- Business roles of `client+0x5ec0`, the wide Base64 text, the decoded bytes and
  the `A+0x24` mirror.
- Actual `A+0x14` outer-key values, its scoped epoch relationship across
  reconnects/retries and server acceptance; its initial local producer is
  located, and `A+0x34`/`A+0x44` business lifecycle remains unresolved.
- Platform/Base64 conversion correctness, lengths above 32 and real server
  acceptance; the provider remains unavailable.
