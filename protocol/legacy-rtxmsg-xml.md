# Legacy inner `RTXMsg` text serializer

An offline strictly bounded inner-document serializer for the retained
AVInvite/reply `RTXMsg` skeleton in `crates/modern-rtx-legacy-protocol`. It
takes an explicit caller version and text with an explicit output cap, and
returns owned UTF-16 code units without a terminator. It does not parse inbound
XML, handle attachments, derive a `0x0701` schema, convert charsets, or
determine whether a legacy peer accepts the result.

## Evidence basis and limits

The retained `im.dll` bodies establish the construction skeleton in
`FUN_1004b450`: empty document, `RTXMsg` element, `Ver="1.0"` attribute on that
root, `Content` child, `Txt` grandchild carrying the caller text, then document
serialization. Four retained parse bodies navigate the same
`RTXMsg`/`Content`/`Txt` shape, with an attachment branch for
`Obj`/`File`/`Audio`/`Video` and `TransType`/`FSeq` rewrites. The two proven
construction call sites take a localized AVInvite template and reply content
(`GetCurReplyContent`); no ordinary user-chat text construction site is proven,
and this profile does not claim one. The retained evidence does not establish
whether any reply source is live user input; the profile character constraints
below are new safety choices, not native escaping bytes.

`Key`, `Title`, `Initiator` and `AutoReply` are independent outer property
setters on the argument object, i.e. separate outer map entries, not nodes of
this inner document. They are never compiled into this serializer.
`AutoReply` may be typed non-`String` elsewhere, so this page does not claim
that every outer field is `String`. The inner string, when it is the `Content`
map value, is placed into the outer document as element text and escaped again
there, matching the native `put_text` path.

Markup-library internals (`MFC42u.DLL` text escaping, `GetDoc` declaration,
self-closing, whitespace, attribute order, entity choice, parse tolerance) were
never executed in this project and remain unproven. This module claims
structure only; byte parity with that library is never asserted.

## Public API

```rust
pub const MAX_RTXMSG_XML_UNITS: usize = 32766;

pub struct RtxMsgText<'a> {
    pub version: &'a [u16],
    pub text: &'a [u16],
}

pub struct RtxMsgXmlLimits {
    pub max_output_units: usize,
}

pub enum RtxMsgXmlField { Version, Text }

pub enum RtxMsgXmlError {
    InvalidLimits,
    EmbeddedNul { field: RtxMsgXmlField, index: usize },
    InvalidUtf16 { field: RtxMsgXmlField, index: usize },
    InvalidXmlChar { field: RtxMsgXmlField, index: usize },
    UnsupportedVersion { units: usize },
    TooLong { units: usize, max: usize },
    LengthOverflow,
}

pub fn build_rtxmsg_xml(
    input: &RtxMsgText<'_>,
    limits: &RtxMsgXmlLimits,
) -> Result<Vec<u16>, RtxMsgXmlError>;
```

Every input is borrowed and the output is an independent owned vector. There
is no default version, text, limit, or XML interface. The version must be
exactly `1.0`; arbitrary versions are unsupported. Output length excludes any
terminator. The maximum is a local profile bound, not a universal RTX limit.

## Fixed syntax and escaping

The output is `<RTXMsg Ver="1.0"><Content><Txt>TEXT</Txt></Content></RTXMsg>`.
Empty text uses explicit `Txt` open/close tags. There is no declaration,
byte-order mark, pretty whitespace, sorting, normalization, or terminal NUL.
`Content` and `Txt` names are fixed; no additional nodes or attributes are
emitted and the input is never parsed.

Text uses the same text context as the outer serializer: `&`/`<`/`>` become
`&amp;`/`&lt;`/`&gt;`, carriage return becomes `&#13;`, while line feed, tab
and both quotes are preserved. All other legal code units are preserved
verbatim, including valid surrogate pairs as their original two units. Nested
markup, CDATA, DTD and entity literals are treated as ordinary text; only the
predefined entities and the single decimal character reference above are ever
generated. `FEFF` is preserved as an ordinary `Txt` character, not a byte-order
mark. Passing this output to the outer serializer escapes it again as text; it
must never be skipped or pre-unescaped.

## Unicode and validation order

Strict UTF-16 plus XML 1.0 fifth-edition `Char` applies to both fields: NUL is
rejected, a high surrogate must be followed by a low surrogate, lone
surrogates are rejected at their raw `u16` index, and controls outside
`#x9`/`#xA`/`#xD`/`#x20..#xD7FF`/`#xE000..#xFFFD`/`#x10000..#x10FFFF` are
rejected, including the remaining C0 controls and `FFFE`/`FFFF`. A valid
supplementary pair is always accepted, including supplementary code points
ending in `FFFE`/`FFFF`. No normalization or charset conversion occurs.

Validation order is fixed: limits legality (`0..=32766`, otherwise
`InvalidLimits`), version character scan, exact `1.0` check
(`UnsupportedVersion` retains the version length without echoing the value),
text scan, then the fully escaped output length with checked arithmetic against
the caller cap. A zero cap is `TooLong`, not `InvalidLimits`. No partial output
is returned and no intermediate over-limit escaped string is exposed. Errors
carry only field, index, count, or length metadata and never format input,
version, or text payloads. The caller slices and limits are borrowed read-only
and are never modified.

## Inner to outer to `0x0c00` composition

The inner output is explicit input to the existing outer serializer as the
`Content` value, which still adds its own escaping and still enforces its item
and output caps. That outer output is then explicit input to the existing
`0x0c00` builder, which still adds its counted NUL and still enforces its
body/cipher caps. The opaque recipient segment remains explicit caller input
with unknown semantics and is never auto-generated:

```rust
let inner = build_rtxmsg_xml(
    &RtxMsgText {
        version: &[0x0031, 0x002E, 0x0030],
        text: &text,
    },
    &RtxMsgXmlLimits {
        max_output_units: 32766,
    },
)?;
let outer = build_property_xml(
    &[StringProperty {
        key: &[0x0043, 0x006F, 0x006E, 0x0074, 0x0065, 0x006E, 0x0074],
        value: &inner,
    }],
    &PropertyXmlLimits {
        max_items: 256,
        max_output_units: 32766,
    },
)?;
let body = MessageC00Body {
    class: &[],
    message_type: &[],
    sender: &[],
    receivers: &[0x0061],
    property_xml: &outer,
    value_a7: 0x1122_3344,
    value_a6: 0x5566_7788,
    opaque_recipient_bytes: &[0x01],
};
let plaintext = build_message_c00_body(&body)?;
```

The values above are synthetic caller inputs for the combination oracle, not
business defaults. An inner success may still fail at the outer cap, and an
outer success may still fail at the existing `InputTooLong` or protection cap,
which proves the cap levels are independent. The outer `P75` module remains an
opaque value handler with no inner parser, and no `0x0701` schema is derived
here.
