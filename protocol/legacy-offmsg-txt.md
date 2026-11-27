# Legacy `0x0c01` decrypt and offline TXT field split

An offline, strictly bounded receive helper in
`crates/modern-rtx-legacy-protocol`. [`decrypt_message_c01`] takes one complete
frame, an explicit caller key and explicit limits, strictly decodes the frame,
requires command `0x0c01`, and applies the existing level-2 unprotect.
[`parse_offmsg_txt`] then splits the retained `GET_OFFMSG_TXT_EX3` field
sequence `F1..F26` from an explicit plaintext body and returns exact borrowed
byte spans.

The module performs no authentication, network read, session work, callback
dispatch, charset conversion, `RTXMsg`/F17 XML parsing, attachment navigation or
delivery. A structural success does not prove data authenticity, correct key
selection or acceptance by a real legacy server.

## Evidence basis and limits

The field widths, declared-byte-length prefixes and sequence come from the
`0x1004a620` decode path. In that body the packet
descriptor is read at `+8`, the length at `+0x6` as a big-endian `u16`, the
buffer at `+0x28` and the cursor at `+0x30`; every field is guarded by
`cursor + width <= length` and a failed guard keeps an initialized default. Two
differences from the native path matter for this module:

1. The native path builds CString copies that are **not bounded by the declared
   prefix**. The declared prefix only advances the cursor; the copy stops at the
   first NUL. This module does not reproduce that: it returns the exact declared
   byte span, including any terminator and any embedded zero, and never scans
   for NUL.
2. The native path **falls back to defaults** when a bounds guard fails. This
   module instead returns a typed error and never synthesizes a default or a
   partial envelope.

The module gate compares `F7` with `_wcsicmp` against the literal
`Tencent.RTX.OffMsgModule`, and the TXT branch is the third command comparison,
`GET_OFFMSG_TXT_EX3`. `_wcsicmp` takes wide `wchar_t*` arguments, so both sides
are compared as little-endian UTF-16 code units, and the comparison is
case-insensitive. This module compares the same payloads as little-endian UTF-16
code units with an explicit ASCII-only case profile; see below. `F4` and `F16`
are discarded natively; this module retains them as opaque numbers without
assigning business meaning. `F19` nonzero diverts the native path away from the
TXT fields; the profile only accepts zero.

The retained evidence does not prove whether a selector prefix includes its
terminator, nor the live codepage of `F25`, nor key authenticity or activation.
This profile therefore returns raw bytes and claims nothing about either.

## Public API

```rust
pub const MESSAGE_C01_COMMAND: u16 = 0x0c01;
pub const MAX_C01_FRAME_TOTAL: u16 = 8192;
pub const MAX_C01_PLAINTEXT_BYTES: usize = 8192;
pub const MAX_OFFMSG_FIELD_BYTES: usize = 8192;

pub struct C01DecryptLimits {
    pub max_frame_total: u16,
    pub max_plaintext_len: usize,
}

pub struct DecryptedMessageC01 {
    pub header: FrameHeader,
    pub plaintext: Vec<u8>,
}

pub enum C01DecryptError {
    InvalidLimits,
    InvalidFrame,
    UnexpectedCommand,
    Unprotect,
}

pub fn decrypt_message_c01(
    frame: &[u8],
    key: &Key16,
    limits: &C01DecryptLimits,
) -> Result<DecryptedMessageC01, C01DecryptError>;

pub struct OffMsgLimits {
    pub max_body_bytes: usize,
    pub max_field_bytes: usize,
}

pub struct OffMsgTxtEnvelope<'a> {
    pub f1: u16,
    pub f2: u32,
    pub f3: u16,
    pub f4: u32,
    pub f5: u32,
    pub module: &'a [u8],
    pub f9: &'a [u8],
    pub f11: &'a [u8],
    pub f13: &'a [u8],
    pub f15: &'a [u8],
    pub f16: u16,
    pub command: &'a [u8],
    pub control: u8,
    pub msg_type: &'a [u8],
    pub receiver: &'a [u8],
    pub msg_txt: &'a [u8],
    pub f26: u32,
}

pub fn parse_offmsg_txt<'a>(
    body: &'a [u8],
    limits: &OffMsgLimits,
) -> Result<OffMsgTxtEnvelope<'a>, OffMsgError>;
```

There is no default limit, key or envelope. Both limits structs are explicit and
have no `Default`; the decrypt result and the parsed envelope expose public
fields but no `Debug`, `Display`, `Clone` or `Default`. The three maxima are
local profile bounds, not universal RTX limits.

## Decrypt contract

Validation order is limits legality (`max_frame_total` in `14..=8192`,
`max_plaintext_len` in `0..=8192`), strict frame decode with the caller total
cap, exact `0x0c01` command check, then the existing level-2 unprotect with the
caller plaintext cap. The key is never derived, selected from the header, or
taken from a previous exchange; there is no zero-prefix handling and no key
fallback.

`C01DecryptError` is unit-only. It does not carry or format the frame's observed
terminator byte, a decrypted trailer byte, the command word, key bytes or raw
frame bytes, and it exposes no `source` chain. The underlying layers still
expose their own detailed variants to their own callers; this composition
deliberately drops that detail. The returned header is the raw decoded header
and is never correlated with another response. The caller frame, key and limits
are borrowed read-only and are not modified.

A wrong key is not universally detectable: the wrapper is a structural check
only, so a wrong key surfaces as `Unprotect` when the structure fails and is not
a reliable authenticity signal.

## Field layout and order

The body is read strictly in this order; each multi-byte number is big-endian.

| Field | Encoding | Meaning in this profile |
|---|---|---|
| F1 | BE16 | opaque number |
| F2 | BE32 | opaque number |
| F3 | BE16 | opaque number |
| F4 | BE32 | opaque number (native discards) |
| F5 | BE32 | opaque number |
| F6 | u8 | module declared length |
| F7 | F6 bytes | module selector payload |
| F8 | BE16 | F9 declared length |
| F9 | F8 bytes | opaque raw span |
| F10 | u8 | F11 declared length |
| F11 | F10 bytes | opaque raw span |
| F12 | BE16 | F13 declared length |
| F13 | F12 bytes | opaque raw span |
| F14 | u8 | F15 declared length |
| F15 | F14 bytes | opaque raw binary span |
| F16 | BE16 | opaque number (native discards) |
| F17 | u8 | command declared length |
| F18 | F17 bytes | command selector payload |
| F19 | u8 | control byte; only zero continues |
| F20 | u8 | F21 declared length |
| F21 | F20 bytes | message-type raw span |
| F22 | BE16 | F23 declared length |
| F23 | F22 bytes | receiver raw span |
| F24 | BE16 | F25 declared length |
| F25 | F24 bytes | message-text raw span |
| F26 | BE32 | opaque trailing number |

Every prefix also participates in truncation reporting by its own field number.
`OffMsgField` names `F1..F26` and is a safe debug enum.

Each slice is an exact declared span of the caller body, including a possible
zero terminator and any embedded zero. `slice.len()` already gives the payload
length, so F6/F8/F10/F12/F14/F17/F20/F22/F24 are not stored twice. The receiver
field keeps the modern spelling; the native property literal is `Reciever`. The
profile neither validates nor interprets the charset of `F25`.

## Selector comparison

The module and command selectors are compared as little-endian UTF-16 code
units against `Tencent.RTX.OffMsgModule` and `GET_OFFMSG_TXT_EX3`. The payload
must have an even byte count, and every unit must be ASCII (`< 0x80`, high byte
zero) and equal to the corresponding literal unit under ASCII-only case folding
of `A-Z`/`a-z`. Any combination of upper- and lower-case letters is accepted at
every position; the exact literal, or the literal followed by exactly one
`U+0000` unit, is accepted. Any odd byte count, embedded `U+0000` unit,
non-ASCII unit, extra unit, second terminator unit or single-byte ASCII form is
rejected. There is no trimming, NUL scan, locale comparison, Turkish-I rule,
Unicode case folding or normalization.

This is an explicit ASCII case profile, not a claim about the native locale/wide
comparison. Only the 26 ASCII letters are folded; non-ASCII code units are never
case-matched.

## Errors and validation order

`OffMsgError` carries only a field number, body offset, length or count:

```rust
pub enum OffMsgError {
    InvalidLimits,
    BodyTooLarge { len: usize, max: usize },
    Truncated { field: OffMsgField, offset: usize, needed: usize, remaining: usize },
    FieldTooLong { field: OffMsgField, len: usize, max: usize },
    UnsupportedModule,
    UnsupportedCommand,
    UnsupportedControl,
    TrailingBytes { len: usize },
    LengthOverflow,
}
```

Order is fixed: limits legality (`max_body_bytes` and `max_field_bytes` each in
`0..=8192`, otherwise `InvalidLimits`), body length cap, then the strict field
sequence. Each declared payload length is checked against the caller field cap
**before** the remaining body length, so an over-cap declaration is
`FieldTooLong` even when the payload is also short. Offsets, `needed` and
`remaining` are body byte indices. A nonzero `F19` stops the parse before the
TXT fields. The body must end exactly after `F26`; otherwise `TrailingBytes`.
No value, selector content or raw byte is stored in an error.

The caller body, limits and key are unchanged.

## Example

All values below are synthetic caller inputs:

```rust
let body = parse_offmsg_txt(&plaintext, &OffMsgLimits {
    max_body_bytes: 8192,
    max_field_bytes: 8192,
})?;
let decrypted = decrypt_message_c01(
    &frame,
    &key,
    &C01DecryptLimits {
        max_frame_total: 8192,
        max_plaintext_len: 8192,
    },
)?;
```

`decrypted.header.sequence` and `decrypted.header.opaque` are preserved raw
values; this API does not compare them with a request. `body.msg_txt` is a raw
span: whether it is UTF-16LE, terminated, displayable or trustworthy is left to
the caller. Successful decrypt plus successful split is not authenticated
delivery.
