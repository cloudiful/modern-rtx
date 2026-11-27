# Headless Linux loopback fixture peer

`cargo run -p modern-rtx-legacy-protocol --example loopback_transport` exercises
the existing stream decoder and the fixed synthetic conversation over an actual
Linux TCP test conduit. It is not an RTX transport, session, provider,
authentication or interoperability implementation.

## Command and expected output

Run from the workspace root:

```bash
cargo run -p modern-rtx-legacy-protocol --example loopback_transport
```

The command exits zero and prints a deterministic report:

```text
MODE synthetic-loopback-fixture-peer
bind=loopback-ephemeral
transport=tcp-test-conduit
server=fixture-peer-not-old-rtx
frames=4
fragmented=verified
coalesced=verified
timeouts=verified
negative-cases=6
auth=not-evaluated
RESULT PASS
```

It prints exactly one `RESULT PASS` line and no port, address or payload. A
failure prints `RESULT FAIL <stage>` with a nonzero exit and no pass line.
Unexpected arguments are rejected with usage and exit 2 before any listener is
opened. The command needs no Windows, GUI, root privilege, external server,
credential or DLL.

## Transport and flow

For each case the example binds one task-owned listener to
`127.0.0.1:0`, reads the actual ephemeral address and connects a client only to
that address with `connect_timeout`. It does not use DNS, `0.0.0.0`, IPv6, a
LAN address, a fixed port, discovery or any old RTX endpoint. The listener and
both sockets are shut down and the scoped thread is joined on every path.

The shared helper first runs the unchanged offline verifier, then obtains the
four owned fixture wire frames. Every connection uses the same existing
`FrameStream` with a 4096-byte frame limit, and a per-direction receiver enforces
at most four frames and 16384 accepted bytes. Reads use one fixed 4096-byte
buffer; there is no `read_to_end` and no allocation driven by a peer-declared
length.

- Fragmented case: the client writes the prelogin request in explicit pieces,
  the peer reassembles and compares it, the peer writes the `0x0400` reply in
  fragments, the client reassembles and compares it, the client writes the
  selector-1 request, and the peer compares it before sending the `0x0412`
  reply for the client to compare.
- Coalesced case: the client writes all four frames with one `write_all` and the
  peer reassembles the exact ordered sequence. TCP may coalesce or split writes;
  no read is assumed to match a write boundary.

The fragment pattern is application-level and is not a claim about OS `recv`
segmentation. The 4096-byte value is the existing frame decoder limit, not the
OS socket receive buffer; the P39 stream tests remain the separate boundary
evidence.

The fixed negative cases use fresh connections and count only after the exact
typed cause and cleanup:

1. partial frame then EOF, with exact `UnexpectedEof` metadata;
2. a declared total of 4097 over 4096, rejected on the third header byte;
3. one complete frame plus a partial next frame then EOF, yielding one known
   frame and `UnexpectedEof`;
4. a bad terminal yielding `MissingTerminator`, with the local stream verified
   poisoned and not recovered;
5. an idle peer yielding a bounded read timeout;
6. a fifth complete frame yielding `FrameCountLimit` 4 rather than an EOF hang.

The receiver frame and accepted-byte caps are also checked independently with
small synthetic inputs. Wrong-key and authentication negatives stay in the
offline verifier and are not presented as I/O evidence.

## Deadlines and lifecycle

Each connection has a fixed monotonic deadline of about two seconds, the idle
case uses a roughly 200 ms read deadline, and the whole run has a 20-second
absolute budget. Connect, accept, read and write operations derive their timeout
from the remaining deadline; reads do not reset it, so a slow trickle cannot
extend a case indefinitely. Nonblocking accept retries with a short sleep and
the accept deadline bounds joins even when no client connects. Linux
`WouldBlock`/`TimedOut` are reported as bounded timeouts. Thread panics, early
client failure and every success path still shut down sockets and join the peer
before returning.

## Limits

This is a Linux headless test conduit for exact fixture frames, not execution of
the legacy DLL. Static analysis now establishes a QQNW native-TCP stream
connection, callback registration, unchanged Send buffer handoff and a Receive
to frame-assembler path. The loopback example does not exercise or validate that legacy implementation,
prove a deployment's endpoint/proxy selection, establish an initial server,
key provenance, credential/provider handling, `CP_ACP`/Base64 conversion,
authentication acceptance or interoperability. The synthetic fixture remains
offline specification material, not a capture or known-answer test. Native
receive byte0=2 terminal bypass is also not reproduced by the strict decoder
used in this test conduit.

A later compatibility-evidence phase may use a controlled intranet Windows
environment, but that is optional for the Linux run described here and is not
part of this milestone.
