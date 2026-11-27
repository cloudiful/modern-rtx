# Legacy `RTXCData` String-item XML serializer

An offline strictly bounded outer String-item serializer for the statically
observed property-XML source in `crates/modern-rtx-legacy-protocol`. It takes an
explicit caller-ordered UTF-16 key/value list and explicit limits, and returns
owned UTF-16 code units without a terminator. It does not parse inbound XML,
generate nested `RTXMsg`, load XML, handle DTD/entities, infer business-map
semantics or sorting, synthesize recipients, derive keys, transport bytes, or
determine whether a legacy peer accepts the result.

## Evidence basis and limits

The static call path identifies the final wide-string argument of the `0x0c00`
builder as the property-XML source; the canonical `get_XML` and DOM String
serialization paths use the same source.
The implementation records the canonical source-backed shape as root
`RTXCData` with `Item`/`Key`/`Type="String"`/text structure. This module is a
strict deterministic output profile for that outer shape only: `<RTXCData>`
followed by one `<Item Key="KEY" Type="String">VALUE</Item>` element per input
item in caller order, followed by `</RTXCData>`.

The profile does not reproduce native details that remain unverified. The
selected pre-DOM value path is known to truncate at an embedded NUL: the
retained `0x10013e80` NUL-terminated wide copy truncates the text handed to
`put_text`, while the later getter BSTR-length copy adds no further NUL scan.
This profile deliberately rejects NUL instead of reproducing that truncation. What
exact DOM escaping applies, what order a native map iterates, what duplicate
policy it enforces, and whether MSXML would emit byte-identical output remain
unknown. The existing evidence does not verify DOM byte parity, and this
profile claims structure and character fidelity only, not legacy peer
acceptance. There is no inbound parser, no `RTXMsg` business construction, and
no `0x0701` schema claim. This truncation statement is limited to the selected
pre-DOM value path and makes no all-native-path claim.

## Public API

```rust
pub const MAX_PROPERTY_XML_ITEMS: usize = 256;
pub const MAX_PROPERTY_XML_UNITS: usize = 32766;

pub struct StringProperty<'a> {
    pub key: &'a [u16],
    pub value: &'a [u16],
}

pub struct PropertyXmlLimits {
    pub max_items: usize,
    pub max_output_units: usize,
}

pub fn build_property_xml(
    items: &[StringProperty<'_>],
    limits: &PropertyXmlLimits,
) -> Result<Vec<u16>, PropertyXmlError>;
```

Every input is borrowed and the output is an independent owned vector. There
is no default limit, no default empty attribute, and no default XML interface.
Output length excludes the terminator; a later `0x0c00` codec adds its own
counted string NUL and this serializer never pre-adds one. The two maxima are
local profile bounds, not universal RTX limits.

Explicit limits example:

```rust
let limits = PropertyXmlLimits {
    max_items: 256,
    max_output_units: 32766,
};
let key: &[u16] = &[0x0043, 0x006F, 0x006E, 0x0074, 0x0065, 0x006E, 0x0074];
let value: &[u16] = &[0x0068, 0x0065, 0x006C, 0x006C, 0x006F];
let xml = build_property_xml(&[StringProperty { key, value }], &limits)?;
```

## Output profile and escaping

Even an empty list or an empty value uses explicit open/close elements. There
is no self-closing tag, declaration, byte-order mark, formatting whitespace,
sorting, normalization, or terminal NUL.

Literal quotes are double quotes. Escaping is fixed:

| Input unit | In keys | In values |
|---|---|---|
| `&` (`0x26`) | `&amp;` | `&amp;` |
| `<` (`0x3C`) | `&lt;` | `&lt;` |
| `>` (`0x3E`) | `&gt;` | `&gt;` |
| `"` (`0x22`) | `&quot;` | preserved |
| `'` (`0x27`) | preserved | preserved |
| TAB (`0x09`) | `&#9;` | preserved |
| LF (`0x0A`) | `&#10;` | preserved |
| CR (`0x0D`) | `&#13;` | `&#13;` |

All other legal code units are preserved verbatim, including valid surrogate
pairs as their original two units. No ACP/UTF-8/BSTR conversion occurs. Nested
XML, CDATA, DTD, and entity literals are treated as ordinary strings and
receive only the same escaping; only the predefined entities and the three
decimal character references above are ever generated. The `>` in `]]>` is
therefore escaped, and a literal `&amp;` input encodes as `&amp;amp;` because
no preparsing occurs.

## Unicode and duplicate policy

Keys and values reject NUL instead of reproducing the selected native
pre-DOM truncation. UTF-16 is strictly
well-formed: a high surrogate must be followed by a low surrogate, and a lone
high or lone low is rejected at its raw `u16` index. XML 1.0 fifth-edition
`Char` applies: `#x9`/`#xA`/`#xD`, `#x20..#xD7FF`, `#xE000..#xFFFD`,
`#x10000..#x10FFFF`. The remaining C0 controls and `FFFE`/`FFFF` are rejected;
a valid supplementary pair is always accepted, including supplementary code
points ending in `FFFE`/`FFFF`, with no broader noncharacter ban invented.
`FEFF` is preserved as an ordinary value/attribute character and the output
starts with the root element only. Keys may be empty, values may be empty, and
duplicate keys are rejected by exact code-unit equality without case folding
or normalization. List order is the explicit caller policy; native map
iteration order is unknown and is not reproduced.

## Errors and validation order

`PropertyXmlError` carries only field, item/index, count, or limit data and
never formats unit values, code points, text, keys, or values:

```rust
pub enum PropertyXmlField { Key, Value }
pub enum PropertyXmlError {
    InvalidLimits,
    TooManyItems { count: usize, max: usize },
    EmbeddedNul { item: usize, field: PropertyXmlField, index: usize },
    InvalidUtf16 { item: usize, field: PropertyXmlField, index: usize },
    InvalidXmlChar { item: usize, field: PropertyXmlField, index: usize },
    DuplicateKey { first: usize, second: usize },
    TooLong { units: usize, max: usize },
    LengthOverflow,
}
```

Validation order is fixed: limits legality (`0..=256` items,
`0..=32766` output units, otherwise `InvalidLimits`), item count, per-item
key-then-value scan from left to right (NUL before malformed UTF-16 before
rejected XML character), duplicate keys by ascending second index with minimal
first, then the fully escaped output length with checked arithmetic against
the caller cap. No partial output is returned and no intermediate over-limit
escaped string is exposed; wrapper, attribute, entity, and character-reference
expansions are all counted. A serializer success does not guarantee that the
existing `0x0c00` body/cipher caps will accept the bytes; that codec still
applies its strict limits.

The caller slices and limits are borrowed read-only and are never modified.

## `0x0c00` composition

The serializer output is explicit input to the existing `0x0c00`
metadata-envelope builder, which still adds its counted NUL and still enforces
its body/cipher caps. The opaque recipient segment remains explicit caller
input with unknown semantics and is never auto-generated:

```rust
let body = MessageC00Body {
    class: &[],
    message_type: &[],
    sender: &[],
    receivers: &[0x0061],
    property_xml: &xml,
    value_a7: 0x1122_3344,
    value_a6: 0x5566_7788,
    opaque_recipient_bytes: &[0x01],
};
let plaintext = build_message_c00_body(&body)?;
```

The values above are synthetic caller inputs for the combination oracle, not
business defaults. A large serializer success may still fail here with the
original `InputTooLong` or protection error, which proves the two cap levels
are independent.
