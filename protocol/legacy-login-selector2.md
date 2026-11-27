# Legacy 0x0412 LOGIN selector-2 material and request composition

Offline description of the selector-2 branch of the legacy LOGIN builder in
`crates/modern-rtx-legacy-protocol`. It derives one MD5 compatibility key from
the explicit client UTF-16LE field, builds one variable inner blob, the common
body and optionally the level-1 outer frame. It is a protocol primitive, not a
login attempt or authentication claim.

## Evidence basis

The branch contract follows the retained builder
`FUN_1000d570` (`0x1000d570..0x1000de7b`) and its vtable/table layout.
Selector `3` is out of scope. The
outer protection and frame layers are the accepted framing/protection
contracts; the
common `0x0412` body tail and selector-1 composition remain unchanged. The
retained `A+0x14` slot's initial local producer is the
`time(NULL)`-seeded CRT `rand` sequence described in
[the selector-1 spec](legacy-login-selector1.md).

## Converted input

The crate never performs `CP_ACP` or any other platform conversion. The caller
supplies already-converted bytes excluding the C NUL and the original UTF-16
code-unit count through the neutral `ConvertedLoginInput { bytes, wide_count }`
seam. Selector-2 validation is separate from selector-1's 16-unit digest rule:

- `bytes.len() <= 112`; larger lengths are rejected before crypto;
- the bytes contain no embedded `0x00`;
- non-empty bytes are not supplied with `wide_count == 0`;
- `bytes.len() + 1 <= 2 * wide_count + 2` with checked arithmetic, the original
  conversion capacity including the terminal NUL.

There is no selector-1 `wide_count <= 16` limit, because the selector-2 digest
source is the client field rather than the converted buffer. Empty bytes with
`wide_count == 0` are a valid empty converted string; the old branch's NULL
`strlen` path is not reproduced. The count is not inferred from the byte length,
and no source string is read or allocated by `wide_count`. Locale, DBCS/default
replacement and UTF-8 assumptions remain the caller's responsibility.

## Client-field digest

`client_field_utf16` is the content of the `client+0x5ec0` field without its
terminator. It is preserved as raw UTF-16LE code units, including unpaired
surrogates. At most 126 content units are accepted, no zero unit is allowed,
and the same field is used both as the common-body wide content and as the MD5
source.

```text
digest = MD5(client UTF-16LE content bytes, terminator excluded)
```

Empty client content produces `MD5("")`
(`d41d8cd98f00b204e9800998ecf8427e`). The result is legacy compatibility
material, not a password, account, session key or authentication result. It is
returned as `Digest16` with no `Debug`/`Display`; the builder performs no
automatic A-field write.

## Inner blob

Let `n = converted.bytes.len()`. The inner plaintext is:

```text
[u8 n + 1] || converted bytes || 00 || be32(client_dword_5f40)
```

Its length is `n + 6`. P28 raw protection uses the client-field digest as the
16-byte key and an explicit inner entropy slice of exactly `P + 3` bytes, where
`P = (-(n + 16)) mod 8`. The output capacity observed in the old branch is 128
bytes, so `n <= 112`. A length of 113 would require 136 bytes and is rejected
with a typed error before any write or crypto; the old length-byte truncation
and unchecked encryption return are not reproduced.

| Converted `n` | Inner plaintext | Inner `C` | Inner entropy |
|---:|---:|---:|---:|
| 0 | 6 | 16 | 3 |
| 2 | 8 | 24 | 9 |
| 8 | 14 | 24 | 3 |
| 112 | 118 | 128 | 3 |

The second blob length is always zero and no second blob bytes are emitted.
The selector-2 branch does not populate the selector-1 two-blob slots.

## Common body

Let `W = 2 * (client_units + 1)`, `C` the inner ciphertext length and optional
`G = 0` or `16` for the raw GUID. The exact body is:

```text
W (u8) || client UTF-16LE with 0000 || 02 || C (u8) || blob(C)
       || 00 || [16 raw GUID bytes, only when present] || flag
```

The body length is `W + C + 5 + G`. The old low-byte wrap of `W` is rejected by
the `client_units <= 126` bound rather than silently truncated. The optional
GUID is copied verbatim with no endian rewrite and no length prefix; the flag is
one raw byte with all bits retained. `W` is at most 254.

The unprotected body is a valid standalone intermediate with `client_units <=
126`; the outer level-1 protection can still reject it earlier.

For the fixed `CD` client field and `AB` converted bytes (`n = 2`, `C = 24`),
the body is 35 bytes without GUID and 51 with GUID; the corresponding outer
`L` is 48/64 and the frame is 79/95 bytes.

## Frame and outer protection

The explicit header uses command `0x0412`, fixed bytes `+3 = 1`, `+4 = 1`,
caller-supplied `byte0`, `sequence` and `client_dword_5ebc` as the opaque
`+9..+13` value. `byte0` has no hidden default; fixtures use `0x02` from
retained constructor evidence. `client_dword_5f40` is used only inside the inner
blob and is not copied into the header.

`build_selector2_unprotected_frame` is a plain intermediate for offline
inspection only. `build_selector2_protected_frame` protects the **whole**
unprotected body with P28 `protect_level(Level1, body, outer_key,
outer_entropy)` and then uses the P27 frame encoder. The outer `L` is derived
from the whole body, not from the inner blob length; frame total is `L + 31`,
and exactly one wire `0x03` is appended. `outer_key: &Key16` and
`outer_entropy` are explicit machine-caller inputs; the outgoing level-1 bound
applies, not the incoming receive cap.

## Strict boundaries

- Converted bytes: `n = 112` accepted, `113` rejected; embedded NUL,
  over-capacity output, non-empty/zero-count contradiction and arithmetic
  overflow are typed errors.
- Client field: 126 units accepted, 127 rejected; embedded zero rejected.
- Inner: `C = 16`, `24` and `128` for `n = 0`, `2/8` and `112`; inner entropy
  must be exactly `P + 3`.
- Outer level 1: body 221 succeeds and body 223 is rejected by the level-1
  limit (`L = 240`, maximum 238). With the AB inner blob, 95 client units
  without GUID succeed and 96 are rejected; 87 with GUID succeed and 88 are
  rejected. With the maximal inner blob, 43 units without GUID or 35 with GUID
  succeed, while 44 or 36 are rejected.

## Relation to selector 1

Selector 1 keeps its two fixed 16-byte blobs, converted-input digest window and
existing public API; see
[legacy login selector 1](./legacy-login-selector1.md). Selector 2 has one
variable blob, a zero second-blob length, a client-field digest, no 16-unit
source-count limit and the tighter `n <= 112` converted bound. The selector `3`
safe decoded subset instead carries one raw 32-byte zero-padded field and no
inner crypto; see [legacy login selector 3](./legacy-login-selector3.md). The
common body header/protection mechanics and the shared outer-key slot are
reused; the selector-1/selector-2 code and vectors are not changed.

## State and safety

The old branch writes the client-field digest to `A+0x44` before submit. The
offline builder returns that digest for adapter inspection but performs no
A-field write. On local submit success the old branch would also copy separate
zero locals to `A+0x24`/`A+0xee`; that is not a selector-2 digest, a default key
or a mirror API. The retained `A+0x14` slot is filled locally at
construction/reset by the `time(NULL)`-seeded CRT `rand` sequence (P42); its
actual values, scoped epoch relationship and server acceptance remain
unproven, and this builder still requires an explicit caller key.

A successful build or parse is never server acceptance, authentication, a
session result or a password/account role. No transport, retry, timer, queue or
receive-selector-2 handshake is implemented. No static key or node-template
bytes are published.

## Reference model

`tools/reference.py` extends the independent model with synthetic selector-2
digest, body and protected-frame vectors using stdlib `hashlib` and the existing
protection model. All vectors are synthetic; no capture, KAT, interoperability
or authentication claim exists.

## Unknowns

- Business roles of `client+0x5ec0`, `client+0x5f40`, the converted bytes and
  the `A+0x44` digest.
- Actual `A+0x14` outer-key values, its scoped epoch relationship across
  reconnects/retries and server acceptance; its initial local producer is
  located, and `A+0x34` remains unresolved.
- Platform conversion correctness, selector-3 behaviour and real server
  acceptance; the provider remains unavailable.
