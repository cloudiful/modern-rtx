# Legacy `0x0c00` metadata-envelope builder

An offline body and protected-frame codec for the statically observed `0x0c00`
request in `crates/modern-rtx-legacy-protocol`. It takes every header value,
field, key, entropy byte and recipient-segment byte from the caller. It does not
serialize XML, send requests, use runtime client state, or determine whether a
server accepts the result. The envelope is not established as a chat-text
format.

## Evidence basis and limits

The selected native builder and its level-2 protection call are:
`FUN_1000b4d0` (`0x1000b4d0..0x1000bc07`, `ret $0x20`) is
`__thiscall` with the client in ECX and eight stack arguments; its 14 ordered
appends are the protected plaintext. The builder's cursor `0x03` marker is
outside that plaintext. `FUN_10018430`
(`0x10018430..0x10018674`, `ret $0x8`) encrypts it at level 2, and the existing
frame encoder appends the wire terminator. The native builder copies an
uninitialized allocation for the recipient segment without producing its byte
values, so this API requires explicit caller bytes and assigns them no bitmap
semantics.

The static call path identifies the final wide-string argument as the property
XML source; it uses the canonical `get_XML` and DOM String serialization paths.
This codec accepts raw UTF-16 code units for that field. It does not implement
that serializer, validate XML, establish the runtime Data interface, or resolve
whether a dynamic `0xc00` caller carries user text. The fixed observed
Session/MDS sites are metadata envelopes; dynamic class sites remain unresolved.

`client+0x5e94` is the observed level-2 key address used by the native builder.
A bounded conditional copy of 16 response bytes into that key slot is
possible, but this API does not activate or trust such material: the
caller supplies a [`Key16`](../crates/modern-rtx-legacy-protocol/src/tea.rs)
explicitly. It also accepts caller-supplied entropy and sequence; neither is
generated. No captured frame, allocator bytes, known-answer capture or
server-interoperability result is represented by its synthetic vectors.

## Public API

```rust
pub const MESSAGE_C00_COMMAND: u16 = 0x0c00;
pub const MAX_C00_U8_CODE_UNITS: usize = 126;
pub const MAX_C00_U16_CODE_UNITS: usize = 32_766;
pub const MAX_C00_RECIPIENTS: usize = 2040;

pub struct MessageC00Header {
    pub byte0: u8,
    pub byte3: u8,
    pub byte4: u8,
    pub sequence: u16,
    pub client_dword_5ebc: u32,
}

pub struct MessageC00Body<'a> {
    pub class: &'a [u16],
    pub message_type: &'a [u16],
    pub sender: &'a [u16],
    pub receivers: &'a [u16],
    pub property_xml: &'a [u16],
    pub value_a6: u32,
    pub value_a7: u32,
    pub opaque_recipient_bytes: &'a [u8],
}

pub fn build_message_c00_body(
    body: &MessageC00Body<'_>,
) -> Result<Vec<u8>, MessageC00Error>;

pub fn build_message_c00_frame(
    header: &MessageC00Header,
    body: &MessageC00Body<'_>,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, MessageC00Error>;
```

Every header value is explicit; there is no default constructor. The frame
builder fixes the command at `0x0c00`, maps `client_dword_5ebc` to the raw
big-endian header dword, uses the existing level-2 protection API, and passes
its ciphertext to the shared frame encoder. There is no unprotected-frame or
arbitrary-command API.

## Plaintext layout

The body contains only these 14 append values. Multi-byte numeric/count fields
are big-endian; wide strings are UTF-16LE code units with a counted `0x0000`
terminator. The native cursor marker is not included, and no frame `0x03` is
appended to the plaintext.

| Order | Encoding | Input |
|---:|---|---|
| 1 | BE32 | `value_a7` |
| 2 | BE32 | `value_a6` |
| 3 | U8 byte count, then UTF-16LE units and `0000` | `class` |
| 4 | BE16 byte count, then UTF-16LE units and `0000` | `message_type` |
| 5 | U8 byte count, then UTF-16LE units and `0000` | `sender` |
| 6 | BE16 byte count, then original UTF-16LE units and `0000` | `receivers` |
| 7 | U8 `L` | computed from counted receiver tokens |
| 8 | exactly `L` bytes, copied verbatim | required `opaque_recipient_bytes` |
| 9 | BE16 byte count, then original UTF-16LE units and `0000` | `property_xml` |

Each string count is `2 * (code_units + 1)`, including its UTF-16 NUL. Empty
strings are permitted and encode the two-byte NUL. Embedded NULs are rejected;
all other `u16` code units, including unpaired surrogates, are preserved. The
one-byte-counted fields allow at most 126 code units; the two-byte-counted fields
allow at most 32,766. These strict bounds prevent legacy low-width count
wrapping. Strings and the recipient list are never trimmed, normalized,
retokenized for serialization, or converted to UTF-8/ACP. `property_xml` is not
parsed, escaped, or checked as XML.

Receiver count `n` is computed by splitting the supplied receiver code units on
`;`, ignoring empty tokens and a token equal to the single backtick code unit
`0x0060`. No whitespace trimming or case conversion occurs. The original
receiver units are encoded unchanged. `n` must be in `1..=2040`, and
`L = ceil(n / 8)`. The caller must provide exactly `L` opaque bytes. Their
values are untrusted input with unknown business meaning: zero, all-ones and
arbitrary patterns are preserved only when explicitly supplied. The codec never
fills, derives, defaults, or interprets them.

The plaintext body is capped at `0x0ff2` bytes before allocation. The existing
level-2 wrapper separately limits the aligned ciphertext to `0x0ff2` bytes, so
some plaintexts below the body cap still fail with its typed `LevelLimit` error.
For example, the 4,070-byte minimal-profile body protects to 4,080 bytes and
frames to 4,094 bytes; a 4,072-byte body exceeds the level-2 ciphertext limit.
The protection wrapper enforces its exact `P + 3` entropy length for the body
padding `P`. The frame total is `14 + ciphertext.len()` and has one final wire
`0x03` terminator.

## Errors and input handling

`MessageC00Error` identifies the offending field, code-unit index, supplied and
expected segment lengths, count or calculated size, and wraps existing
`ProtectError`/`FrameError` values. It never stores or formats string contents,
opaque recipient bytes, key bytes or entropy bytes. Validation order is:

1. `class`, `message_type`, `sender`, `receivers`, then `property_xml`; for each,
   embedded NUL before that field's width limit.
2. Count receiver tokens; reject zero and then counts above 2,040.
3. Require exactly `ceil(n/8)` opaque recipient bytes.
4. Calculate checked body length and enforce the `0x0ff2` plaintext cap.
5. Compose through the existing level-2 protector, then the existing frame
   encoder, preserving their typed entropy, protection and frame errors.

The caller's header, field slices, recipient bytes, key and entropy are borrowed
read-only and are not modified.
