# RTX info server (8010)

The info server is a separate service from the port-8000 session protocol on
the same RTX host. Offline-message indexes, offline bodies, user photos and the
address book all come from 8010. This page records the structured behaviour
implemented in this repository and the shapes it relies on. Examples use
synthetic accounts (`alice`, `bob`); no account data, keys or capture bytes are
included.

The address-book metadata exchange on 8000 (`VISITINFO`) and the following
`UserList` download are implemented here (see §7); offline index/body reading is
described but not implemented as a pull loop.

## 1. Envelope and framing

- 8010 shares the info-server family envelope used by 8015: a 13-byte header,
  the body and a trailing `0x03`, so the body overhead is 14 bytes; multi-byte
  fields are big-endian.
- The native client writes header bytes `7..12` as zero (sequence zero), so the
  address-book download writes `0` for every fragment; the 8015 offline download
  increments from `3` per frame.
- Server→client bodies are plaintext; client→server bodies are encapsulated
  with the session key. The 8010 client reuses the existing info-server
  encapsulation, and the port is not hard-coded in the protocol layer.

The older "8 zero bytes + `u16 type`" description is **not** the framing; use
the header/body/trailer envelope above.

## 2. Commands

- **`cmd 0`**: request is an 84-byte plaintext containing a token and an
  encrypted challenge; the reply is an encapsulated status plus a 16-byte key.
- **`cmd 3`**: request is an encapsulated UTF-16 text (2-byte count including
  the trailing NUL); the reply is
  `BE32 status | BE32 whole-container length | BE16 name length | name`.
- **`cmd 4`**: request is an encapsulated `BE32 index`; each body fragment is
  plaintext `BE32 index | BE32 status | BE16 length | data`. The fragment count
  is `ceil(whole-container length / 3072)`; fragments are appended in order and
  together form the complete container (including the `BQQZIP` header).

## 3. File fragments and the `BQQZIP` container

- A fragment carries at most 3072 bytes of file data; all fragments of a file
  are concatenated by `index`.
- The complete file is a `BQQZIP` container: magic `BQQZIP`, then repeated
  `[u32 LE compressed length | zlib block]`. The declared length is that block's
  **compressed** size. The native client splits input into 1 MiB blocks and
  decompresses block by block; this is not one continuous zlib stream.
- The decompressed data is plaintext: user photos are JPEG, the user list is
  XML. There are no ZIP directory entries, central directory or CRC table;
  names like `UserList_0.zip` are just names and do not imply a PKZIP archive.
- Because it is a custom zlib container, parsing needs bounded block count,
  block length and total output, not a ZIP implementation.

## 4. Offline-message index

Two response payload types carry a plaintext XML offline index with a fixed
shape:

```xml
<?xml version="1.0" encoding="GB2312"?>
<OffMsgIndexData DataSum="N">
  <OffMsgRec CreateTime="<unix seconds>" Addr="<offset>" Len="<bytes>"
             Type="Tencent.RTX.IM" SrcIdentifier="Tencent.RTX.IM"
             Sender="<account>" Recievers="<account>;<account>;"
             Title="<text or <图片: name.ext> or <文件: name.ext>>"
             MsgID="{GUID}" SessionDesc=""/>
</OffMsgIndexData>
```

- `Recievers` holds semicolon-separated account tokens (the spelling is as
  observed).
- `Title` is plain text or a placeholder such as `<图片: …>` / `<文件: …>`.

## 5. Offline body

- A body is fetched precisely by the index's `Addr` / `Len` with the
  associated payload type.
- The payload is a zlib stream; decompressed, it uses the same `RTXCData`
  property document as live chat (`Mode`, `Content`, `Initiator`, `Key`,
  `Title`, `im_message_id`; group messages add `DisGroupId` and
  `DisGroupRecv`).
- Offline messages do **not** travel over the 8000 session protocol: on 8000 the
  client only calls `GET_OFFMSG_SERVERCONFIG`; index and body both come from
  8010.

## 6. Address-book source

- The address book comes from 8010, not from live queries. On 8000 the
  `Tencent.RTX.OrgStruct` module answers
  `GET_ORGFILE_INFOSVR_VISITINFO` with the info-server address,
  `Orgstruct_0.zip`, `UserList_0.zip` and the user-list version.
- After download the client uses the same `BQQZIP` decompression (§3), so
  `UserList_0.zip` is XML, not a ZIP archive.
- Organization-structure RPCs (`GET_ORGSTRUCT_*`) answer `Count=0` on the
  observed server.
- No search or typeahead command was observed on either channel, so client-side
  candidate lists are a **local filter** over the downloaded user list, not a
  server query.
- The `VISITINFO` request and reply are 8000 module frames, not 8010 traffic:
  the request carries `Command` and `UserName`; the reply body contains
  `Tencent.RTX.OrgStruct` (twice), a compile-time GUID, the account, then a
  UTF-16LE document. The document root `RTXCData` has no attributes and its 12
  `Item` children are flat siblings (`Result` is not nested); `Type` is a name
  string (`String`/`Long`). `Result` and `InfoSvrPort` are numeric, the rest are
  strings. `ProtoVersion` may be absent; the three version numbers are kept as
  opaque text.
- The reply's `InfoSvrIP` may be unusable for a real download (for example a
  loopback value). The implementation uses the server's runtime-configured RTX
  host and accepts only `InfoSvrPort = 8010`, so remote metadata cannot redirect
  the download to another address or port.

## 7. `UserList` document

- Root `UserList` carries `ProVer` / `DeptVer`; each `Dept` carries `id` /
  `Ver`; member elements are unconstrained and carry `UIN`, `NICK`, `NAME`,
  `GENDER`.
- `NICK` is the addressable account, `NAME` is the display name; one stable
  `UIN` may appear in several `Dept` elements.
- The document has no department names or parent/child relations, and there is
  no evidence for a `Groups` member source, so only a flat account + name list
  results; department ids and versions are kept as membership metadata.
- Encoding is declared by the XML declaration. The native MSXML stack can read
  `GB2312`; this implementation accepts UTF-8 and BOM-prefixed UTF-16 and
  explicitly rejects other declarations instead of guessing an encoding. (If
  GBK support is needed, `encoding_rs` 0.8.33 is the candidate; it is not
  currently a dependency.)

## 8. Module frames on 8000 `0x0c01`

The server sends both chat and module RPC replies on `0x0c01`; module frames are
decrypted with the session key and share the chat body envelope (8-byte prefix +
`a7`/`a6` + counted strings + counted document).

Inbound module body layout:

```text
0..8     8-byte prefix; first u16 is a varying id, remaining bytes are 0
8..12    a7 (BE u32); 1 for module queries
12..16   a6 (BE u32); same "send time" value as 0x0c00 chat frames
16       u8 byte count of class (includes trailing U+0000)
17..     class (UTF-16LE) + trailing NUL
then     type: BE u16 byte count (includes NUL) + UTF-16LE, repeats the class name
         e.g. class/type both "Tencent.RTX.OrgStruct", count 44 = 21 chars + NUL
then     GUID: u8 byte count (includes NUL) + UTF-16LE compile-time `{...}` GUID
then     account: BE u16 byte count (includes NUL) + UTF-16LE
then     recipient: u8 byte count + raw bytes; `01` for module replies
then     RTXCData document: BE u16 byte count (includes NUL) + UTF-16LE
```

Key points: class uses a `u8` count while type and account use `u16`; all counts
include the terminating NUL. Treating all four fields as `u8` counts or as
NUL-free corrupts real replies. The chat parser rejects module frames only
because the class is not `Tencent.RTX.IM`, not because the body structure
differs. Any class beginning with `Tencent.RTX.` other than `Tencent.RTX.IM` is
a module response; the server does not deliver chat in that frame.

## 9. Implementation

- Download uses the same envelope, handshake, `BQQZIP` and bounded-fragment
  logic as 8015; the caller supplies host and port, the protocol layer does not
  hard-code them, and the 8010 path accepts only the server's
  runtime-configured RTX host with `InfoSvrPort = 8010`.
- The `VISITINFO` reply is claimed by a dedicated waiter before the chat parser,
  using only self-verifiable fields: the module name appears twice, the
  compile-time GUID, the `Command` echo, `Result = 0`, the reply account equals
  this session's account, and `a6` (server clock, Unix seconds) is not earlier
  than "request start − 300 s".
- Known correlation limitation: the leading `u16` meaning is unverified, `a7`
  takes only `0`/`1`, and no field echoes the request, so an earlier attempt by
  the same account within the 300 s window cannot be distinguished. Mitigation:
  only one sync per account at a time, with a cooldown.
- The document is parsed as XML, not searched as substrings: the root must be
  attribute-free `RTXCData`, children must be flat `Item`s with `Key`/`Type`
  attributes, and DTDs, nesting, duplicate fields, unknown attributes and type
  mismatches are rejected (`Result`/`InfoSvrPort` are `Long`, the rest
  `String`), with limits on item count and value length.
- A counted document must end with exactly one `U+0000` and contain no other
  `U+0000`.
- When the wait window ends, one INFO summary reports raw frame count, non-
  `0x0c01` frames, decode/decrypt failures, parse failures by restricted
  category, account or `a6` mismatches, hits, duration and byte count, plus a
  bounded clock skew in seconds when a reply was parseable. The summary contains
  no account, class, GUID, document or payload content.

## 10. Unverified / missing

- **Request-side payload types**: which type requests the offline index and
  which requests a body by `Addr` is unknown; only response types are known.
- The meaning of the inbound prefix beyond the first `u32`.
- The encoding of a real server's `UserList`: a `GB2312` declaration is
  currently rejected, and GBK decoding has not been validated against a real
  sample.

## 11. Boundaries

- Only structured conclusions are kept: no real accounts, GUIDs, keys, digest
  material or addresses outside `8000`/`8010`; examples are fixed as `alice` /
  `bob`.
- "Server→client plaintext" is an observation, not a protocol guarantee; the
  client→server encapsulation shape comes from static evidence, not from
  capture verification in this repository.
- Index XML field order and casing are recorded as observed (including the
  `Recievers` spelling); tolerance for other orders or missing fields is
  unproven.
