# `0x0c00` chat frame and inbound `0x0c01`

This page describes the chat body shape implemented by
`modern-rtx-legacy-protocol`, including the outbound `0x0c00` builder and the
inbound `0x0c01` parser. It is a self-contained wire/behaviour document: it does
not depend on private analysis material and does not claim that frames built
here have been accepted by a real RTX server. All examples use synthetic
accounts, GUIDs and timestamps.

## 1. Body layout

```text
a7        = 0                        # u32 big-endian; 0 for chat, 1 for module queries
a6        = 1700000000               # u32 big-endian; send time as Unix seconds
class     = "Tencent.RTX.IM"         # u8 byte count, includes trailing NUL
type      = "Tencent.RTX.IM"         # u16 byte count, includes trailing NUL; same as class
sender    = "alice"                  # u8 byte count, includes trailing NUL
receivers = "bob"                    # u16 byte count; semicolon-separated token list
opaque    = 1 byte                   # u8 byte count; length = ceil(token count / 8)
property  = <RTXCData>…</RTXCData>   # u16 byte count, includes trailing NUL
```

Details:

- Every counted string is UTF-16LE and its count includes the terminating
  `U+0000`.
- `receivers` is written as given; this crate does not rewrite tokens. A single
  chat frame carries one peer token, so the field is the peer account name.
- The `opaque` segment length is `ceil(token count / 8)` for `1..=2040` tokens.

The `<RTXCData>` property document has exactly six `<Item>` elements in a fixed
order and with fixed types:

| # | Key | Type | Value |
|---:|---|---|---|
| 1 | `Mode` | `Long` | `0` |
| 2 | `Content` | `String` | inner `<RTXMsg>` document, text-escaped once |
| 3 | `Initiator` | `String` | own account name |
| 4 | `Key` | `String` | braced session GUID, e.g. `{11111111-2222-3333-4444-555555555555}` |
| 5 | `Title` | `String` | message text |
| 6 | `im_message_id` | `Buffer` | base64(4-byte little-endian length prefix `16` + 16-byte value) |

Inner document (`Content`, escaped):

```text
<RTXMsg Ver="1.0">  <Content>  <Txt>TEXT</Txt>  <Font Name="NAME" CharSet="0" PAF="49" Size="24" YOffset="0" Effects="5" Color="15711743"/>  </Content>  </RTXMsg>
```

Elements are separated by two spaces. The `Font` attribute names and values
shown here are observed values, not a requirement this crate enforces for
caller-supplied fonts.

`Title` is XML element text, so `&`, `<` and `>` must be written as `&amp;`,
`&lt;` and `&gt;`. The builder escapes them; the wire text differs from the
input text only in that escaping. `Key` accepts only a braced, canonical
8-4-4-4-12 hexadecimal GUID.

## 2. Field semantics

- `a6` is the send time as Unix seconds in a big-endian `u32`.
- `a7` is `0` for chat frames and `1` for module queries/session frames. This
  crate does not interpret the remaining business meaning of the flag.
- The `opaque` recipient segment is a caller-supplied input. This crate only
  validates its length; it never derives, infers or hard-codes a value, and the
  bit order and numbering source are not established. A single-peer shape is
  not proof of any unicast semantics.
- Font names: the native client has been observed writing an 8-bit ANSI name
  into a UTF-16 document. This crate does not copy that defect; the caller
  supplies a strict UTF-16 name that is validated and escaped as an XML
  attribute value. ASCII names are used in tests.

## 3. Prelude frames

The builder set also includes two prelude frames that appear in the same
outbound flow. Their necessity and ordering relative to the chat frame are not
proven, so they are separate builders that the caller may use explicitly.

- **Session update**: `a7 = 1`, class `Tencent.RTX.Session`, type
  `RTX__MSG_TYPE_SESSION`, receivers `peer;`, with items `SessionInitTime`
  (`Long`, Unix seconds), `Command` (`Update_Session_Part`), `SessionAppName`
  (empty), `SessionCreateDate`, `SessionID`, `SessionInitiator`,
  `SessionParticipant` (`peer;own;`), `SessionTopic` (empty) and `SessionType`
  (`Tencent.RTX.IM`).
- **Login-mode query**: `a7 = 1`, class and type `Tencent.RTX.IM`, receivers
  `peer`, with items `Cmd` (`QueryLoginMode`), `Identifier`
  (`Tencent.RTX.IM`), `Initiator`, `Key`, `Receiver` (`peer;own;`), `Sender`
  and `Title` (empty).

The key-name differences (`Command` vs `Cmd`, the `Receiver` item vs the body
`receivers` field) are reproduced as observed. `SessionCreateDate` is a
caller-supplied pre-formatted string; this crate does not format dates because
the native locale and time zone are unverified.

## 4. Reply status

An inbound `0x0c00` reply body, after level-2 decryption:

| Body | Meaning |
|---|---|
| empty | no status byte |
| single byte `0x01` | server accepted |
| single byte `0x02` | server refused |
| anything else | unrecognised status, reported with length and first byte |

"Accepted" does **not** mean delivered, read, stored or delivered to the
intended peer, and this crate makes no claim about key correctness,
authenticity or integrity.

## 5. Inbound `0x0c01` chat frames

Server-pushed chat arrives as `0x0c01`. The body is an **8-byte prefix followed
by the same field layout as outbound `0x0c00`**.

### 5.1 The 8-byte prefix

| Position | Observation | Conclusion |
|---|---|---|
| `0..4` | differs per frame; high 16 bits vary, low 16 bits are 0 | unexplained |
| `4..8` | zero in all observed frames | unexplained |

The code calls it `prefix`, keeps the raw 8 bytes and does not constrain the
second half: fields with unproven meaning are preserved, not guessed.

### 5.2 Shared layout

After the prefix: `a7` (big-endian `u32`), `a6` (big-endian `u32`), counted
class, message type, sender, receivers, recipient bytes and the property
document, with the same counting rules as outbound (bytes including the NUL).

Observed inbound values:

- `a7` is `0` for chat and `1` for module queries;
- `a6` is Unix seconds;
- chat class and message type are both `Tencent.RTX.IM`;
- sender is the peer, receivers are us;
- the recipient segment is a single `0x01` byte in the observed frames; its
  meaning and multi-recipient behaviour are unproven, so the parser returns it
  verbatim and does not recompute `ceil(token count / 8)`;
- the property document keeps the same six items in the same order and types.
  `im_message_id` decodes to 20 bytes: a 4-byte little-endian length prefix
  (`16`) followed by the 16-byte id.

### 5.3 Text messages

`Content` holds a `<RTXMsg Ver="1.0">` document: `<Content>`, `<Txt>TEXT</Txt>`,
one `<Font .../>`, an optional `<Obj>`, then the closing elements. Observed font
attributes vary between samples, and observed inbound font names are valid
UTF-16. The parser does not assume a decodable font name: the `Font` element is
kept as opaque data, its attribute values are not entity-decoded or UTF-16
validated, so non-UTF-16 bytes do not fail parsing.

### 5.4 Image messages

The outer shape is identical, with an `<Obj>` after `Font` containing an
`<Img/>` (image) or `<File .../>` (ordinary file) element:

| Attribute | Meaning / handling |
|---|---|
| `Index`, `Pos`, `FileSize`, `TransType`, `FSeq`, `FSIP`, `FSP` | decimal `u32` |
| `Hash`, `FileName`, `FID`, `KEY`, `FSDomain` | text (entity-decoded) |

`FSIP` is the server IPv4 as a little-endian `u32`, recovered with
`Ipv4Addr::from(value.to_le_bytes())`. For example, `192.0.2.10` encodes as
`u32::from_le_bytes([192, 0, 2, 10])` and decodes back to `[192, 0, 2, 10]`.

An image `Txt` is `0x18 图片: {GUID}.png 0x19 here is pic`: an opening marker,
a placeholder, a closing marker and then the body text. The markers are
`U+0018` and `U+0019`. `Title` is `<图片: {GUID}.png>here is pic` with the angle
brackets escaped on the wire. `Pos` is the character offset of the opening
marker in `Txt`; the parser returns `Index` and `Pos` without inferring their
consumers. Ordinary file messages use `<File .../>` with 11 attributes (no
`Hash`) and the prefix `附件: ` instead of `图片: `.

**Image and file bytes are not in the chat frame.** They travel on a separate
TCP connection to port `8003`. The upload and download drivers and their wire
shapes are described in
[`live-messaging.md`](live-messaging.md#7-outbound-attachments).

### 5.5 Accepted XML subset

The parser accepts only: `<RTXMsg Ver="1.0">` (`Ver` exactly `1.0`, no other
root attributes) → `<Content>` without attributes → `<Txt>` text without
attributes → self-closing `<Font .../>` → optional `<Obj><Img .../></Obj>` →
`</Content>` → `</RTXMsg>`. Whitespace between elements is allowed.

`Txt` and `Img` attribute values support `&lt; &gt; &amp; &quot; &apos;` and the
numeric entities `&#DDDD;` / `&#xHHHH;`; other `&` forms are errors. Comments,
CDATA, processing instructions, non-`Img` elements inside `<Obj>`, unknown,
missing or duplicate `Img` attributes, inputs over the depth/attribute
count/attribute length limits, and trailing content after the root element all
return typed errors with offsets instead of being skipped silently.

## 6. Verified and unverified

**Supported by the implemented codecs and observed wire shapes**

- The chat body uses the layout above; class and type are `Tencent.RTX.IM`.
- Chat frames use `a7 = 0`; `a6` is Unix seconds.
- sender is the logged-in account; receivers is a semicolon-separated token
  list.
- The `opaque` segment is `ceil(token count / 8)` bytes; a single peer yields
  one byte.
- The six property names, order and types; `im_message_id` is
  base64(length prefix + 16 bytes).
- The inner document element order and the two-space separation.
- Inbound chat uses `0x0c01` with an 8-byte prefix followed by the same layout.
- Inbound chat/query `a7` convention, `a6` as Unix seconds, chat class/type,
  sender as peer and receivers as us.
- Inbound text and image/file inner shapes and the little-endian `FSIP`
  interpretation; attachment bytes use the separate `8003` port.

**Unverified**

- The producer, bit order and semantics of the `opaque` recipient bits.
- Whether a single peer implies unicast semantics.
- How a server interprets an illegal UTF-16 font name, and whether a clean
  UTF-16 name is accepted.
- Whether `Title` and `Content` text always match; this crate requires both from
  the caller.
- The meaning of `a7`, clock sources other than `a6`, and the `im_message_id`
  generation rule.
- Whether the `im_message_id` base64 uses `=` padding or line breaks natively;
  this crate uses the standard alphabet with padding and no line breaks.
- Whether `Title` escaping matches native serialization byte for byte.
- Whether the two preludes are required for chat, and their ordering
  requirements.
- The meaning of the inbound 8-byte prefix and of the single-byte recipient.
- Who generates the image display prefix; the business meaning of `FID`, `KEY`
  and `Hash`.
- **Most importantly**: whether frames built by this repository are accepted by
  a real RTX server. Observed traffic only shows that same-shaped frames from a
  real client were accepted, not that these builders produce accepted frames,
  and nothing about end-to-end delivery.

## 7. Code

- Builders: `chat_message` module (`build_chat_message_body`,
  `build_chat_message_frame`, `build_session_update_*`,
  `build_login_mode_query_*`).
- Reply parsing: `c00_reply::parse_c00_reply_status` with explicit `Key16` and a
  plaintext limit.
- Inbound parsing: `receive_chat::parse_inbound_chat_frame`,
  `parse_inbound_chat_body` and `parse_chat_items` / `parse_inner_message`.

None of these builders send, derive keys, format dates or interpret delivery
semantics of real replies.
