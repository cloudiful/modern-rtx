# Legacy frame framing

Offline description of the 13-byte legacy packet header and its strict Rust
codec in `crates/modern-rtx-legacy-protocol`. The frame module itself has no
external dependencies. This crate is linked into the server and the legacy
transport, but not into the web client. Protected-body construction, the
`0x0400` prelogin composition and the `0x0412` selector-1 LOGIN composition are
separate boundaries described in [legacy protection](./legacy-protection.md),
[legacy prelogin](./legacy-prelogin.md) and
[legacy login selector 1](./legacy-login-selector1.md). The offline status-0
response parser and independent selector-1 input boundary are described in
[legacy prelogin response](./legacy-prelogin-response.md); the encrypted
frame-to-plaintext composition is in
[legacy prelogin receive](./legacy-prelogin-receive.md), and the strict
zero-prefixed `0x0412` response decrypt is in
[legacy login receive](./legacy-login-receive.md). This document defines
only the neutral frame and its single terminator.

## Evidence basis

The layout is derived from retained static-analysis reports, not from a capture:

- serializer `FUN_10003660` at `0x10003660`, which writes the header fields, the
  body and the final terminator in fixed order;
- `RTXLogin` parser `FUN_1001f9e0`, whose read order is byte, big-endian `u16`,
  byte, byte, big-endian `u16`, big-endian `u16`, big-endian `u32`, then the
  terminator;
- the auth-response consumer `FUN_10046d20`, which reads payload offset `0` as
  a local status input; on the same packet that byte is the retained zero prefix
  and plaintext begins at payload offset `1`. Whether a later callback descriptor
  normalizes that base remains unproven.

The instruction anchors are those of the framing codec described below. Only
the framing facts below are implemented here;
protected-payload length layouts, decryption and session behaviour are outside
this document and this crate.

## Wire layout

Offsets are absolute from frame byte `0`.

| Offset | Width | Encoding | Field |
|---|---|---|---|
| `+0` | 1 | raw | `byte0` (unproven role) |
| `+1..+3` | 2 | big-endian | total wire length |
| `+3` | 1 | raw | `byte3` (unproven role) |
| `+4` | 1 | raw | `byte4` (unproven role) |
| `+5..+7` | 2 | big-endian | type/command word |
| `+7..+9` | 2 | big-endian | sequence (proven for `0xc00` correlation only) |
| `+9..+13` | 4 | big-endian | opaque dword (unproven role) |
| `+13..total-1` | `total - 14` | raw | opaque body |
| `+total-1` | 1 | raw | terminator `0x03` |

Observed type words include `0x400`, `0x401`, `0x412`, `0x702`, `0x919` and
`0xc00`; they are values, not a complete command name table. `byte0`, `byte3`,
`byte4` and `opaque` keep their bytes verbatim and assert no meaning.

## Length and terminator

- `total = 14 + body.len()`: 13 header bytes, the body and one terminator.
- An empty body is the minimum frame, `total = 0x000e`, ending in a single
  `0x03`.
- The encoder derives the total field from the body, writes all multi-byte
  fields big-endian, copies the body verbatim and appends exactly one `0x03`.
  There is no caller-supplied total that could disagree with the bytes written.
- The decoder requires `total >= 14`, `bytes.len() == total` and
  `bytes[total - 1] == 0x03`, and returns `bytes[13..total - 1]` as a borrowed
  body. Extra bytes, truncated input, a bad terminator and totals below the
  minimum are rejected. There is no resynchronization, stream buffering or
  partial-frame mode.

## Stream assembly

`FrameStream::new(max_total: u16) -> Result<FrameStream, StreamError>` is the
bounded bridge from arbitrary byte chunks to the strict complete-frame decoder.
It is offline assembly only, not a transport, stream parser ownership model or
authentication layer.

```rust
FrameStream::new(max_total) -> Result<Self, StreamError>
push(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, StreamError>
finish(&mut self) -> Result<(), StreamError>
buffered_len(&self) -> usize
```

`max_total` is explicit and must be at least 14; values up to `u16::MAX` are
accepted, so the encoder's `0x2000` cap is not a hidden stream limit. `push`
copies only the bytes needed for the current frame, never the whole coalesced
chunk. After the first three bytes it reads the big-endian total immediately and
rejects totals below 14 or above `max_total`. A complete frame is passed to the
existing `frame::decode` on its exact slice and returned as owned exact wire
bytes in order; a trailing partial frame remains buffered. `byte0`, `byte3`,
`byte4`, the opaque body and any `0x03` inside the body are opaque, and the
stream never scans for a terminator.

The incomplete buffer is at most one frame and therefore at most `max_total`
bytes. Pending-vector capacity is grown by exact reservation to the next needed
header or payload length, never by implicit geometric growth or a chunk-sized
reserve; allocation requests are bounded by the next frame total and
`max_total`. This is a bound on requested capacity, not a claim about physical
allocator rounding. Returned frames necessarily scale with the caller's frame
count and ownership transfers to the caller; this is not a constant-memory
claim.

### Terminal and EOF behavior

- An incomplete header waits for bytes. `finish` on an empty buffer marks the
  stream cleanly finished and is idempotent.
- A declared total below 14 or above `max_total` is a terminal
  `Frame(FrameError::InvalidTotal)` or `Frame(FrameError::OverLimit)` as soon as
  the first three header bytes are present.
- A complete frame that fails the existing decoder (for example a bad
  terminator) is terminal with `Frame(FrameError)`.
- `finish` with a non-empty buffer returns `UnexpectedEof { buffered, declared }`
  and poisons the stream. `declared` is present once at least three header bytes
  were received; otherwise it is `None`.
- A terminal error clears the pending bytes and poisons the stream. Later
  `push` or `finish` returns `Poisoned`; there is no resynchronization.
- If one `push` call assembles valid frames and then encounters a terminal error,
  the whole call returns `Err` and publishes none of those frames. Frames
  returned by earlier successful calls remain valid owned wire bytes.
- After a clean `finish`, any later `push` (even an empty chunk) returns
  `Finished` and does not reopen or poison the stream.

`StreamError` exposes only structural metadata: `Frame`, `UnexpectedEof`,
`Poisoned` and `Finished`. There is no `BufferLimit` branch because the
one-frame construction invariant makes it unreachable. No auth, credential,
session, retry, correlation, socket or transport behavior is added.

## Native TCP receive evidence and strict-codec boundary

Static evidence for the selected QQNW native-TCP code path is that NetClient
stream Send forwards the serialized `buf/len` unchanged to MFC `Send`; the
native receive chain calls MFC `Receive`, passes bytes and length through the
QQNW stream connection point to the NetClient engine assembler, and copies
13-byte headers plus body fragments. The assembler reads the total from BE16
wire bytes `[1..3)`; byte 3 is a separate header field. It allocates payload
capacity `total-12`, but copies `min(total-buffered, remaining)` bytes at
`buffered-13`, so the complete copied body is `total-13` bytes. These values are
not interchangeable.

The legacy native assembler has a terminal exception: when byte 0 is `2`, it
bypasses the `0x03` terminal check; otherwise it checks the last copied wire
byte at `total-14` for `0x03`. This strict crate deliberately does **not**
reproduce that exception: `frame::decode` and `FrameStream` require `0x03` for
all byte0 values. The decoder contract and tests remain unchanged. Static
backend evidence does not show which endpoint a deployment selects, nor prove
server acceptance or authentication.

## Observed limits

| Limit | Value | Meaning |
|---|---|---|
| encoder | total `<= 0x2000` | serializer guard `total < 0x2001` |
| `RTXLogin` receive profile | total `<= 0x1000` | one named observed receiver, not a universal receive cap |
| protected input | body `<= 0xff2` | a separate protected-input boundary, not a frame limit and not used by this codec |

A decoder caller supplies its own `max_total` in `14..=u16::MAX`. The crate
exposes `RTXLOGIN_PROFILE_MAX_TOTAL` for the named profile and
`MAX_ENCODE_TOTAL` for the encoder; it never silently applies either receive
limit to another receiver.

## Rust API

`crates/modern-rtx-legacy-protocol` uses the maintained RustCrypto `md-5`
crate only for the selector-1 LOGIN compatibility path. The frame module has no
external dependencies:

- `FrameHeader` — raw `byte0`, `byte3`, `byte4`, `type_word`, `sequence`,
  `opaque`; the total length is absent because the encoder derives it.
- `Frame` — decoded header, `total_length` (always `14 + body.len()`) and the
  borrowed body.
- `encode(&FrameHeader, &[u8]) -> Result<Vec<u8>, FrameError>` — bounded to
  `MAX_ENCODE_TOTAL` before allocation.
- `decode(&[u8], max_total: u16) -> Result<Frame<'_>, FrameError>` — strict
  complete-frame decode with an explicit caller limit.
- `encoded_len(body_len) -> Option<usize>` — checked arithmetic only; the
  encoder cap is applied by `encode`.
- `FrameError` — short header, invalid limit, invalid total, over limit,
  truncated, trailing bytes and missing terminator.

## Plaintext status selector

`plaintext::observe_plaintext_status(type_word, plaintext)` reads only the first
byte of an already-decrypted auth body. Its preconditions are explicit: the
caller must supply plaintext after authorized decryption and the legacy
consumer's pointer rewrite, and the type word must be one of `0x400`, `0x401`
or `0x412`.

- an empty plaintext body returns `Absent`, never a synthesized status `0`;
- an explicit `0x00` returns `Observed(0)` and is not success or failure;
- any other byte returns `Observed(byte)` with no signed or business mapping;
- remaining bytes are not parsed;
- unsupported type words return `UnsupportedCommand`;
- there is no authentication-success API and no automatic per-frame status
  method over an opaque or encrypted wire body.

The strict zero-prefixed `0x0412` response branch does not feed
`plaintext[0]` into this selector: its separately retained prefix octet is at
payload offset `0` and plaintext starts at offset `1`. See
[legacy login receive](./legacy-login-receive.md).

## Synthetic fixtures

A fixed synthetic frame illustrates that layout independently of the table
above:

```text
7e 00 11 11 22 04 12 12 34 89 ab cd ef 00 a5 ff 03
```

It carries `byte0 = 0x7e`, `byte3 = 0x11`, `byte4 = 0x22`, type word `0x0412`,
sequence `0x1234`, opaque `0x89abcdef`, body `00 a5 ff` and total `0x0011`.

These bytes and the other fixtures are synthetic. They prove internal
consistency only and are not captures, known-answer vectors or interoperability
evidence.

## Out of scope

No transport (TCP, UDP, socket or engine), no encryption, decryption, keys,
credentials or secrets, no session or authentication-success state, no database
or persistence, no runtime wiring and no real RTX connector. Fixtures contain no
real account data.
