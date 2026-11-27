# Legacy `0x0701` request builder

An offline body and protected-frame codec for the statically observed NetClient
`0x0701` path in `crates/modern-rtx-legacy-protocol`. It requires explicit
caller-supplied header values, four UTF-16 code-unit slices, a nonzero raw A4
`u32`, key and entropy. It does not send a request, serialize XML, use runtime
client state, or establish server acceptance, text delivery or interoperability.

## Evidence basis and boundaries

The bounded builder and wrapper findings are derived from retained static
analysis; its
selected NetClient builder is `FUN_100110c0` (`0x100110c0..0x10011653`,
`ret $0x20`). The wrapper's first stack argument `W1` is the interface pointer at
`client+0x670`; it subtracts `0x670` to recover the complete `CNetClient` pointer
and passes that pointer as the builder's ECX. Its eight payload arguments are
forwarded unchanged. `FUN_10018680`
(`0x10018680..0x1001879f`, `ret $0x4`) appends the numeric A4 argument as a
big-endian `u32`. The builder assigns packet command `0x0701`, sets header bytes
`+3` and `+4` to one, and calls the existing level-2 protection path.

A4 is a numeric value checked for zero, not a pointer or opaque byte slice. The
retained P58 argument mapping places `DisGroupId` in this argument position;
that is positional CAPI context, not a business label added by this codec. The
raw builder accepts any nonzero `u32`, including `u32::MAX`; this does not claim
that a separate SDK/CAPI signed-positive guard accepts every such value. A6 and
A7 are also passed as raw numeric `u32` values without inferred labels.

Retained P58 evidence identifies the A5 source as a getter-output string passed
through the CAPI path. The codec takes raw UTF-16 code units as `property_xml`;
it does not implement `get_XML`, XML generation, escaping, parsing or
normalization. The selected IM Site2 path uses the `QueryBlockInfo` data
attribute, but that one caller context does not establish that every `0x0701`
request has that purpose or carries user text. The relationship between these
fields, XML content and application-visible text remains unproven.

`client+0x5e94` is the observed level-2 key address for this builder. A bounded
conditional copy of response bytes into that slot exists, but
the codec neither reads nor activates that material: the caller supplies a
[`Key16`](../crates/modern-rtx-legacy-protocol/src/tea.rs) explicitly. Sequence
and entropy are also caller inputs; the codec generates neither.

## Public API

```rust
pub const MESSAGE_0701_COMMAND: u16 = 0x0701;
pub const MESSAGE_0701_BYTE3: u8 = 1;
pub const MESSAGE_0701_BYTE4: u8 = 1;
pub const MAX_0701_U8_CODE_UNITS: usize = 126;
pub const MAX_0701_U16_CODE_UNITS: usize = 32_766;

pub struct Message0701Header {
    pub byte0: u8,
    pub sequence: u16,
    pub client_dword_5ebc: u32,
}

pub struct Message0701Body<'a> {
    pub class: &'a [u16],
    pub message_type: &'a [u16],
    pub sender: &'a [u16],
    pub value_a4: u32,
    pub property_xml: &'a [u16],
    pub value_a6: u32,
    pub value_a7: u32,
}

pub fn build_message_0701_body(
    body: &Message0701Body<'_>,
) -> Result<Vec<u8>, Message0701Error>;

pub fn build_message_0701_frame(
    header: &Message0701Header,
    body: &Message0701Body<'_>,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, Message0701Error>;
```

There is no default header/body, caller override for the fixed header bytes, or
arbitrary-command/unprotected-frame function.

## Plaintext layout

The body is exactly these eleven append values. Numeric values and count prefixes
are big-endian; strings are UTF-16LE code units with the counted `0x0000`
terminator. There is no receiver-token list, bitmap, opaque recipient segment,
native cursor marker or plaintext frame terminator.

| Order | Encoding | Input |
|---:|---|---|
| 1 | BE32 | `value_a7` |
| 2 | BE32 | `value_a6` |
| 3 | U8 byte count | `class` byte length |
| 4 | counted UTF-16LE and `0000` | `class` |
| 5 | BE16 byte count | `message_type` byte length |
| 6 | counted UTF-16LE and `0000` | `message_type` |
| 7 | U8 byte count | `sender` byte length |
| 8 | counted UTF-16LE and `0000` | `sender` |
| 9 | BE32 | nonzero raw `value_a4` |
| 10 | BE16 byte count | `property_xml` byte length |
| 11 | counted UTF-16LE and `0000` | `property_xml` |

Each string count is `2 * (code_units + 1)`, including its UTF-16 NUL. Empty
strings are allowed and encode a two-byte NUL. Embedded NULs are rejected. All
other code units—including unpaired surrogates and `0x0003`—are retained as raw
UTF-16LE data. The codec neither converts strings to UTF-8/ACP nor parses,
escapes, trims or normalizes them.

The one-byte-counted `class` and `sender` fields allow at most 126 code units;
the two-byte-counted `message_type` and `property_xml` fields allow at most
32,766. These bounds prevent the native low-width truncation behavior. `value_a4`
must be nonzero; any other `u32` bit pattern is accepted by this raw builder.

The body length is `26 + 2 * sum(string_code_unit_lengths)`. It is capped at
`0x0ff2` bytes before allocation. The existing level-2 protector separately
limits aligned ciphertext to `0x0ff2` bytes: a 4,070-byte body protects to 4,080
bytes and frames to 4,094 bytes; 4,072- and 4,082-byte bodies exceed the
ciphertext limit, while 4,084 bytes exceeds the plaintext cap. The protector
checks its exact `P + 3` entropy length for padding `P`. The frame uses the fixed
header bytes `+3 = +4 = 1`, command `0x0701`, and one final wire `0x03` after the
ciphertext.

## Errors and input handling

`Message0701Error` reports a field, code-unit index, supplied size, limit, or
zero-A4 condition and wraps existing protection/frame errors. It never stores or
formats string contents or key/entropy bytes. Validation order is:

1. `class`, `message_type`, `sender`, then `property_xml`; for each, embedded
   NUL before the field width limit.
2. Reject zero `value_a4`.
3. Calculate checked total length and enforce the `0x0ff2` body cap.
4. Compose with the existing level-2 protector, then the existing frame encoder,
   preserving their typed entropy, protection and frame errors.

The borrowed header, string slices, key and entropy are read-only and are not
modified.
