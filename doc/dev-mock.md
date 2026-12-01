# Development-only mock environment

`modern-rtx-dev-mock` is a separate, feature-gated binary for interactive
development without a real RTX server. It is **not** the production server and
it is **not** an RTX wire emulator. It is loopback-only, it accepts only fixed
synthetic accounts and the documented sentinel password, and it never contacts a
real server.

The places it speaks an RTX-shaped wire are loopback and codec-real: sign-in
runs the legacy `0x0400`/`0x0412` LOGIN against an in-process peer, text sent to
a directory-only peer crosses the real `FramedTcp` transport and the real
frame/build/parse codecs, and an attachment to such a peer runs the real
port-8003 upload/download drivers against an in-process file service. That proves
the modern encoders and parsers are self-consistent; it is still **not** evidence
that a real RTX client or server interoperates, because both halves are this
process.

## What the mock provides

- Fixed synthetic accounts: `dev-alice`, `dev-bob`, `dev-carol`.
- Dev-only sign-in: the fixed sentinel password `dev-mock-sentinel`. A real RTX
  account name, a real password or any other credential shape is refused with
  `401`. The mock never derives a legacy credential, never writes a legacy
  binding and never opens a connection to an RTX server.
- Two-way text between the synthetic accounts over the ordinary HTTP API and
  store. Messages sent to an account that is not currently signed in are stored
  as its history, so "offline" history is present when it signs in.
- Text to a directory-only synthetic peer (`acct-####`) over a real loopback
  port-8000 session. This is described in
  [The loopback text session](#the-loopback-text-session-port-8000).
- Outbound images and ordinary files between synthetic accounts. The accounts
  are enrolled, so the message takes the ordinary native route: the validated
  bytes are stored once and served to both participants through the
  authenticated image/file route. Nothing leaves the process.
- Images and ordinary files to a directory-only synthetic peer over a real
  loopback port-8003 file service, including the inbound download and
  attach-later announcement. This is described in
  [The loopback file transfer](#the-loopback-file-transfer-port-8003).
- A synthetic RTX directory. Sign-in starts the ordinary directory coordinator,
  which downloads from an in-process, ephemeral `127.0.0.1:0` info peer and
  commits the parsed snapshot through the normal store seam. The same code runs
  again on `POST /v1/directory/refresh`.

### The synthetic directory

The fixture is generated in this process from the requested member and
department counts. The first members are the fixed sign-in accounts; the rest
are directory-only synthetic peers (`acct-0004` …) that are intentionally not
signed-in accounts, so opening a chat with one still exercises the legacy route.
UINs and names are deterministic and derived from the member index, members are
distributed round-robin across departments, and no real person, account or
department is represented.

The generated `UserList` XML is wrapped in the evidenced `BQQZIP` container and
served by the synthetic peer over the bounded handshake / `cmd 3` / `cmd 4`
exchange. The client side is the **real** production transfer path:

- `modern_rtx_server::offline_fetch::fetch_info_file_bytes` performs the framed,
  protected exchange.
- `modern_rtx_legacy_protocol::parse_user_list_payload` performs the BQQZIP
  container decode and the strict `UserList` parse.

The peer generates fresh CSPRNG token, `TokenKcs`, session key and encryption
prefixes per transfer and keeps them in memory only. Nothing is logged,
serialized or written to disk. The default fixture is large enough to span more
than one `cmd 4` transport block.

### Directory scenarios

`POST /v1/dev/directory` (bearer token) selects the fixture and the peer
behaviour, then starts a sync through the same coordinator:

| Scenario | Effect |
| --- | --- |
| `seeded` | Complete synthetic roster (default). |
| `empty` | A valid but empty `UserList`; the snapshot is replaced with zero members. |
| `refused` | The peer answers the handshake with a negative status; the attempt records a protocol failure. |
| `truncated` | The peer closes when the user list is requested; the attempt records a transport failure. |
| `delayed` | The peer waits before answering, so the `syncing` state is observable before it succeeds. |

The body also accepts optional `members` and `departments` counts. A sync
started inside the coordinator's normal cooldown is coalesced, exactly like a
production refresh, so the newest scenario may take effect only on the next
allowed attempt. A failed attempt keeps the last stored snapshot; it does not
erase it.

### The loopback text session (port 8000)

Interactive sign-in for a synthetic account completes the legacy LOGIN before it
is reported as connected:

1. An ephemeral `127.0.0.1:0` listener accepts the connection and drives
   `modern_rtx_legacy_server::session::Session` by hand (not the bounded
   `serve_connection` loop), while the client half is `client::Client` driven by
   the server's actual reply frames.
2. The connection runs `0x0400` (prelogin) and `0x0412` (credential) in both
   directions. The digests and opaque dword are fresh CSPRNG bytes generated in
   memory for this process; they are not a real credential and are never
   persisted or logged.
3. After LOGIN the client sends one `0x0803` request and parses the returned
   `Token`/`TokenKcs` record with the negotiated key. The record is held in
   memory only; it is what a later phase would read, not a hardcoded value.

Text sent to a directory-only peer uses the same codecs the live gateway uses:

- The client writes the observed three-frame burst (session update, login-mode
  query, chat) via the real builders, protected with the session key.
- The peer validates the frame direction, command, `a7`, class, sender/owner,
  a single receiver token and that the receiver is a current directory peer, then
  answers `0x0c00` with a correlated accepted or refused status. A wrong-account
  frame, an unknown recipient or a malformed body is refused, never echoed.
- On acceptance the peer composes a real `0x0c01` chat frame; the client parses
  it with the production inbound parser and hands it to the ordinary
  `InboundSink`, so the local history row and the WebSocket event come from a
  real parsed frame, not a direct store write.
- A `0x0805` heartbeat exchange runs on the same session; replies are counted and
  dropped, exactly like a real session's heartbeat.

The peer is loopback-only and echoes a clearly labelled `DEV MOCK echo: …`, so an
`accepted` receipt or a `Received` row proves this process's own loopback
exchange ran, never that a real RTX peer was reached.

One-shot, per-account faults simulate the legacy failure modes for the next
directory-peer send. A fault is consumed only by a send that actually reaches the
loopback peer, so a native dev-to-dev delivery can never spend it:

| Fault | Effect |
| --- | --- |
| `refused_receipt` | The peer answers the chat frame with the `0x02` refused status. |
| `reply_timeout` | The peer accepts the preludes and drops the chat frame without an answer. |
| `forced_close` | The peer closes the connection when the chat frame arrives. |

### The loopback file transfer (port 8003)

An image or ordinary file sent to a directory-only peer first runs the real
attachment upload driver against an ephemeral `127.0.0.1:0` file service owned by
the same account session:

1. The client half is `attachment_send::send_attachment` with the shipped
   `image_service`/`image_upload` codecs. It reuses the session's `0x0803`
   `Token`/`TokenKcs` and the prelogin `first_u32` as the challenge; nothing is
   hardcoded.
2. The service validates the token and challenge, state order, size and chunk
   counts, UTF-16 fields, owner/receiver, FID+KEY, and every chunk index and
   length before it grants the transfer. A refused, dropped or timed-out upload
   returns `image_upload_failed`/`file_upload_failed`; no chat frame is sent.
3. On success the ordinary chat builder writes the `<Img>`/`<File>` descriptor
   with the granted FID/KEY, the byte size and the descriptor `FSIP`/`FSP` of the
   actual loopback listener. The peer accepts a descriptor only when it matches a
   completed upload grant for that account.
4. On acceptance the peer echoes a real inbound `0x0c01` with the same
   descriptor. The client downloads it with
   `attachment_fetch::{fetch_attachment, fetch_image}`, stores the bytes through
   the ordinary store seam, and re-announces the stored row, so a client sees the
   message first and the attachment later.
5. Session keys, transfer keys and prefixes are CSPRNG bytes held in memory only
   and never logged or persisted. Uploaded bytes are synthetic content persisted
   by the ordinary product code.

The service bounds concurrent connections, stored transfers and total bytes,
holds one grant per completed transfer, and is dropped with the account's
runtime, so a logout or a new generation cannot complete a late transfer. The
echoed text is the ordinary `<图片: …>`/`<附件: …>` placeholder followed by the
sender's caption (empty when the sender wrote none).

One-shot, per-account file faults are consumed only by an upload or download that
actually reaches the loopback file service. A native dev-to-dev attachment never
spends one, and upload and download faults do not consume each other:

| Fault | Effect |
| --- | --- |
| `upload_refused` | The service refuses the next upload; the send reports `image_upload_failed`/`file_upload_failed`. |
| `upload_drop` | The service closes the next upload connection mid-transfer. |
| `download_refused` | The next inbound descriptor download is refused; the row keeps no bytes. |
| `download_truncate` | The next download stops before its last fragment. |
| `download_size_mismatch` | The last fragment carries one extra byte, so the size check fails. |
| `download_delay` | The next download waits before sending, so a logout can supersede it. |

### Dev-only routes

All except detection are authenticated with the caller's own session token and
only control the fixed synthetic accounts:

- `GET /v1/dev/info` (unauthenticated detection) lists the synthetic accounts and
  the sentinel password.
- `POST /v1/dev/incoming` injects a simulated incoming text from another
  synthetic account, optionally with a fixed synthetic PNG (`with_image`) or a
  fixed synthetic ordinary file (`with_file`). One message carries at most one
  attachment.
- `POST /v1/dev/connection` opens or closes the caller's loopback text session.
  `false` drops every socket the session owns and stops sends; `true`
  re-establishes a fresh session and reports the real `is_connected` result. A
  socket or handshake failure is reported honestly rather than assumed.
- `POST /v1/dev/fault` queues one simulated legacy send failure (`refused_receipt`,
  `reply_timeout`, `forced_close`) for the caller's next directory-peer send, or
  clears it with `none`.
- `POST /v1/dev/attachment-fault` queues one simulated port-8003 file fault (the
  table above) for the caller's next relevant upload or download, or clears it
  with `none`.
- `POST /v1/dev/directory` selects the synthetic directory fixture/scenario
  described above.

The existing desktop frontend detects the dev routes and shows a clearly marked
`DEV MOCK` surface with the account picker, the message/attachment fixtures, the
connection toggle, the directory scenario controls and the text/file fault
selectors. A production server answers `404` for `/v1/dev/info`, so the frontend
keeps its normal sign-in experience and shows no indicator.

## PostgreSQL and schema ownership

The mock stores its synthetic state in PostgreSQL, exactly like the real server:
`DATABASE_URL` is required, and there is no in-memory and no file-based mode.
`--attachments-dir PATH` places accepted attachment bytes on disk (it defaults
to `MODERN_RTX_ATTACHMENTS_DIR`, or `data/attachments`). A restart then restores
synthetic history, sessions and on-disk attachments without any real-network
activation.

The mock owns the schema named by the connection URL's search path, and it
checks that ownership **before** it migrates, seeds or touches the attachment
directory:

- a fresh schema (no pre-existing objects at all) is claimed in one transaction,
  which writes the `dev_mock_meta` ownership marker;
- a schema that already carries exactly that marker is accepted, so a restart
  works;
- every other schema is refused on a read-only inspection and left untouched, so
  the application's own schema is never treated as synthetic state.

The ordinary runtime refuses a schema that carries the marker, so the two never
share one schema. The mock never persists a legacy binding, credential digest,
session key or nonce.

## Build and start

```sh
# Rust: build and run the mock on an isolated loopback port.
# DATABASE_URL must name the schema this mock owns.
DATABASE_URL=postgres://user:password@localhost:5432/modern_rtx_dev \
cargo run --locked --offline -p modern-rtx-server --features dev-mock \
  --bin modern-rtx-dev-mock -- --bind 127.0.0.1:8791

# Optional synthetic directory sizes (defaults: 300 members, 40 departments).
#   --directory-members 300 --directory-departments 40

# Optional attachment root for accepted image and file bytes.
#   --attachments-dir /tmp/modern-rtx-dev-mock-attachments

# Optional: allow a different UI origin (repeatable).
#   --allow-origin http://127.0.0.1:1421
```

The dev feature and binary are **off by default**. A normal
`cargo build -p modern-rtx-server` has no dev route, no dev configuration field
and no `modern-rtx-dev-mock` binary.

To point the desktop UI at the mock, run Vite with its loopback proxy target
pointing at the mock's port:

```sh
cd apps/desktop
VITE_DEMO_API_TARGET=http://127.0.0.1:8791 bun run dev -- --port 1421
```

The UI origin must also be allowed by the mock (`--allow-origin
http://127.0.0.1:1421` for the example above; the default `1420` origin is
already allowed). The server and UI are handed off only through the existing
HTTP/WebSocket API and the Vite proxy.

## Not faked

The mock deliberately does not emulate these; anything shown for them is
synthetic data, not an RTX observation:

- A real RTX server on the other end of the port-8000 session. The LOGIN,
  `0x0803`/`0x0805` and `0x0c00`/`0x0c01` exchanges are real codecs between two
  halves of this process; they are not interoperability evidence.
- A real RTX file server on the other end of the port-8003 transfer. The upload,
  grant, chunk, finish and fragment exchanges are the real codecs between this
  process's client driver and its own loopback file service. A successful
  download proves self-consistency, not RTX interoperability.
- The port-8000 `VISITINFO` module RPC and the port-8015 offline pull.
  `POST /v1/dev/directory` synthesizes the VISITINFO metadata rather than
  performing the module RPC.
- The production file-server address policy. The mock always dials its own
  ephemeral loopback listener; it does not reproduce how a real deployment
  chooses or validates a file-server address, and it never accepts a
  caller-supplied dial target.
- A real port-8010 or port-8015 download from an RTX server. The only info
  transfer is the loopback synthetic peer; there is no offline pull.
- RTX protocol or server compatibility of any kind.
- Real credentials, real accounts, a real roster, TLS, multi-user isolation or
  production hardening.

## Tests

```sh
cargo test --locked --offline -p modern-rtx-server --features dev-mock --lib
```

The tests cover fixture generation and bounds, the loopback peer's successful
and failing scenarios, the real parser path, coordinator-driven sign-in/refresh,
cooldown coalescing, failed-refresh snapshot retention, logout suppression of a
late commit, zero persisted legacy binding and the PostgreSQL schema
ownership/restart behaviour. They also cover the loopback port-8000 session: the LOGIN handshake,
the exchanged `0x0803` record, correlated accepted/refused/timeout/close
outcomes, the parsed inbound `0x0c01`, wrong-recipient refusal, fresh re-login
after logout, and that a native delivery never consumes a queued legacy fault.
The port-8003 coverage includes the handshake/challenge, apply/chunk/finish and
fragment codecs, grant identity and size, bounded storage, direction-scoped
one-shot faults, descriptor grant validation, caption and empty-caption delivery
for both kinds, and announce-once bookkeeping. The frontend Vitest suite covers
detection and the dev controls, including the file-fault selector and the
receipt-scope note.
