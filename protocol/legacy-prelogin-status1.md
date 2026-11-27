# Legacy 0x0400 status-1 endpoint fields

`parse_prelogin_status1_exact(body)` parses explicit caller-known plaintext for
command `0x0400`. It does not decrypt, select a route, convert an address to
`IpAddr`, connect, mutate session state or judge authentication.

## Layout and API

The body must be exactly nine bytes:

| Offset | Field | Encoding |
|---|---|---|
| 0 | status | `01` |
| 1..5 | `host: u32` | big-endian raw host |
| 5..7 | `tcp_port: u16` | big-endian TCP-path port |
| 7..9 | `udp_port: u16` | big-endian UDP-path port |

`PreloginStatus1` returns all three fields. Present zero and maximum values are
preserved, not validated as usable endpoints. No TCP default or pointer-based
selector exists; the caller chooses a port explicitly. For example,
`01 c0 00 02 01 1f 90 1f 91` yields raw host `0xc0000201` and ports 8080/8081.
These are synthetic documentation values, not a deployment address.

`PreloginStatus1Error::Truncated { stage, need, have }` identifies missing status,
host, TCP port or UDP port using required total lengths 1, 5, 7 and 9.
`UnsupportedStatus(raw)` rejects any present status other than 1, even in a
short body. `TrailingBytes { consumed: 9, len }` rejects extra bytes. No partial
result or synthesized zero is returned. Errors log structural metadata, not
host/port fields.

## Evidence and deliberate strictness

The retained CAPI `FUN_100465f0` reads host via `ntohl` and ports via `ntohs`.
Unlike this API, the old status-1 consumer initializes host and
both ports to zero, skips incomplete reads and still calls NetClient; it does
not reject all short status-1 bodies. This API requires every field and rejects
trailing bytes instead of reproducing absent-field defaults.

The observed route reads a complete-object selector at `+0x2b4`: nonzero uses
the TCP-path port, zero the UDP-path port. Its covered constructor writes 1;
this is not a universal runtime TCP guarantee. The status-8 method has an
adjusted `this=obj+8` and writes a separate refcounted string wrapper at complete
`+0x2bc`, not the selector.

For encrypted frames, use `FrameStream` and existing `decrypt_0400` with an
explicit caller mode, key and output cap, then pass its plaintext to this
parser. The existing [status-0 receive composition](./legacy-prelogin-receive.md)
remains status-0 only and rejects status 1. No new automatic status router or
production response handler is provided.

## Limits

`tools/reference.py --generate` independently generates the status-1 vectors:
fixed plaintext, ciphertext body and complete mode-2 `0x0400` frames with
explicit synthetic key/entropy/header for ordinary, zero and all-maximum fields.
Rust tests cover literal endian fields, every truncated prefix, every unsupported
status, trailing bytes, all 65536 port values and raw host boundaries.

These are not captures, known-answer interoperability tests, endpoint
reachability or server acceptance. Initial bootstrap address, precise send/recv,
proxy deployment values and remote authentication remain unresolved. No real
network, credentials, DLL execution or Windows runtime is required.
