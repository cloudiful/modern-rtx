# Live messaging over the legacy socket

This page describes how a web message reaches the legacy RTX socket and how
server-pushed frames come back to the web client. It covers the live gateway,
the session lifecycle, the outbound frame sequence, the inbound `0x0c01` path,
heartbeat and attachments.

The behaviour is exercised with synthetic loopback peers, fabricated account
names, passwords, bodies and prefixes. Frames built here have the same shape as
observed client traffic, but "same shape" does not mean a real RTX server
accepts them; see the limits at the end.

## 1. Boundaries

- The strongest outbound result is `accepted`: the server replied to the chat
  frame with status byte `0x01`. It does **not** mean the peer received,
  displayed or read the message.
- The inbound result is `received`: the frame arrived on our own session. It
  does **not** mean the peer wrote, displayed or read it.
- Only `0x0c01` is treated as server-pushed inbound traffic. Attachment bytes
  are not in the chat frame; they travel on a separate TCP connection to port
  `8003` (see §7).
- Passwords, digests, frame keys, nonces and message keys never enter logs,
  responses or database text columns.
- A binding password must be plain ASCII and at most 16 characters. This
  implementation has no code-page converter, so non-ASCII passwords cannot be
  narrowed the way the native client does it, and a wrong narrowing would look
  exactly like a wrong password. Both restrictions are rejected with
  `400 invalid_request` before any digest is derived.

## 2. Sign-in and session lifecycle

The entry point is `POST /v1/sessions` with
`{"user_id": "<RTX account>", "server_host": "...", "server_port": 8000,
"password": "..."}`. All four fields are required.

Order (`AppState::create_rtx_session`):

1. Validate input: non-empty host that is not a URL, port `1..=65535`,
   non-empty bounded account without NUL or `;`, and a non-empty ASCII
   password of at most 16 characters. Any failure is `400` with no digest, row
   or connection.
2. Derive the two digests inside this call only.
3. Write `legacy_config` and `legacy_binding` through the existing binding
   mechanism, preserving one RTX account per web account and atomic
   replacement. The stored digest pair is a credential equivalent: anyone with
   the database can sign in to that RTX account.
4. Under the per-account connection lock, attempt LOGIN and keep the live
   session on success.
5. Create the web session and activate the account **only after** LOGIN
   succeeds; a failed login leaves no usable web session.
6. On failure, restore the binding that this attempt replaced, or unbind if
   there was none.

Failure classes: rejected password (`401`, observed as the server closing
after prelogin without a login response), unreachable server (`503`), RTX
account already bound by another web account (`409`), invalid input (`400`).
Nothing beyond what the legacy protocol itself reveals is exposed about remote
account existence.

Consequences worth stating:

- **Single session**: the legacy protocol allows one session per account, so
  signing in here displaces a desktop client, and a later desktop login
  displaces this session.
- **No TLS**: the password crosses the network in cleartext; use this only on
  a trusted local network.

Client behaviour:

- The login form asks only for the RTX account and password. The RTX host and
  port come from build-time Vite configuration in
  `apps/desktop/src/rtxDefaults.ts`: `MODERN_RTX_HOST` is required for
  real-server sign-in, and `MODERN_RTX_PORT` defaults to `8000`. A missing
  or invalid host disables sign-in with a configuration error; these values are
  not editable login controls. The client connects to its configured backend.
- After login the browser stores the token, the server-returned identity and
  the expiry in `localStorage` (`modern-rtx.session.v1`); the RTX account name
  is kept separately (`modern-rtx.rtx-account.v1`) for prefill. On startup the
  client revalidates with `GET /v1/session` instead of trusting the stored
  token; `401` clears storage and returns to login, while an unreachable server
  keeps the token for a later retry but enters logged-out for this run.
- Passwords are never persisted; `localStorage` holds no password, digest or
  password-derived material. `localStorage` is readable by same-origin
  scripts, so XSS would expose the token; this is an accepted trade-off for a
  trusted single-application deployment, not a secure store.
- The session TTL defaults to 12 hours (`DEFAULT_SESSION_TTL`) and is
  configurable.
- Peer rows are created when a message to the legacy server is accepted or an
  inbound frame arrives: `legacy_peers(account_id, rtx_wire_id)` with the RTX
  account name as alias. A manually added peer keeps its `manual` source and
  local note when traffic appears later. RTX address-book entries are not
  merged into contacts; they appear only in the read-only organization
  directory, which is populated from the directory sync (see
  [`info-server-8010.md`](info-server-8010.md)).
- `GET /v1/messages?peer=` returns history whenever the caller has message rows
  with that peer, so legacy peers can be opened; a name with no rows still
  returns `400`.
- A note is a local label only: it is never sent, never used for addressing and
  only affects display. Deleting a conversation removes only the caller's
  messages and keeps the contact; deleting a contact keeps the messages.
  `rtx`-sourced peers are read-only and the server answers `409` for edits or
  deletes.

The server uses the real live gateway over the PostgreSQL store, so password
login reaches a real RTX server. After a successful login the client's
`session_connected` may still be `false`, because the connection is established
asynchronously.

## 3. Account-level logout

`POST /v1/logout` is the only logout entry point; the account comes from the
bearer token.

1. Take a `cutoff` on arrival and, under the per-account lock, delete that
   account's web sessions created before the cutoff.
2. If no session survives, persist suppression in
   `accounts.session_suppressed` and quiesce the gateway: invalidate
   authorization, close the live session and stop the reconnect supervisor. If
   a newer session survives (a login that completed after the logout arrived),
   suppression is not recorded and the response has `signed_out: false`, so a
   stale logout cannot displace a newer login.
3. Suppression survives restarts: it is loaded on first access to the account,
   so queued sends and background reconnects do not sign the account in again.
4. Only a successful credential login clears suppression, at the commit
   boundary after final reconcile; a failed or cancelled login leaves it in
   place.
5. When the logout revoked a session, `{"type":"access_revoked"}` is
   broadcast. It carries only the account name; each socket rechecks its own
   token and is closed only if its token is gone. Sockets for sessions created
   after the cutoff stay open.
6. Revoked tokens cannot send: `POST /v1/messages` rechecks token existence and
   expiry inside the send critical section for both native and legacy routes,
   so a request authorized before logout and resumed after fails with `401`.

The frontend clears local state only after server confirmation; on failure it
keeps the session and reports that logout was not confirmed, and on `401` it
clears the session because the token was revoked.

There is no public bind/unbind/rebind API: RTX accounts are configured by
credential login and removed by account logout.

## 4. Outbound sequence

A send writes three frames in order, all command `0x0c00`, all level-2
protected with the message key negotiated at LOGIN:

| # | Frame | class / type | `a7` |
|---:|---|---|---:|
| 1 | session update | `Tencent.RTX.Session` / `RTX__MSG_TYPE_SESSION` | 1 |
| 2 | login-mode query | `Tencent.RTX.IM` / `Tencent.RTX.IM` | 1 |
| 3 | chat message | `Tencent.RTX.IM` / `Tencent.RTX.IM` | 0 |

All three share the header: `byte0 = 0x02`, `byte3 = 0x01`, `byte4 = 0x01`,
`opaque` is the dword returned by the LOGIN `0x0412` response, and `sequence`
increments per frame (the handshake uses 1 and 2, so the first `0x0c00` is 3).

Steps:

1. **Route**: `AppState::accept_message` validates the recipient, checks the
   idempotency key and capacity, then routes by whether the recipient has
   successfully signed in here (`accounts.native_enrolled`). Native recipients
   use the native route; everyone else uses the legacy gateway. No compile-time
   directory is involved. An idempotency hit returns the existing row, and a
   full store rejects, both before any routing or gateway work.
2. **Session**: the gateway looks up the sender's binding for host, RTX account
   and digest pair. No binding is `unavailable`; an unreachable or failed
   handshake is `unreachable`. Each web account holds at most one live session;
   with none, it connects and performs LOGIN.
3. **Encode**: all three bodies are built **before** the first write, so length,
   character or GUID-shape errors become `not_encodable` instead of a
   half-written message.
4. **Write**: the three frames go to the same connection; `sequence` advances
   only after they are written.
5. **Await replies**: one pending slot is registered per frame (three per send),
   and the receive loop hands each `0x0c00` reply to the matching sequence.
   Only the chat frame's reply decides the result; an explicit refusal of a
   prelude frame yields `prelude_refused`.
6. **Finish**: `accepted`, `refused` and `prelude_refused` end the exchange
   normally. A timeout, an unrecognised reply or a disconnect only drops this
   send's pending slots and does not mark the session dead. Only a write
   failure marks the session dead; the next send reconnects.

## 5. Inbound path

### 5.1 Frame handling

| Command | Handling |
|---|---|
| `0x0c01` | decrypt, split the body, classify as chat or not |
| `0x0c00` | reply to an outbound frame; dispatch by sequence to the waiting sender |
| other | ignored: not stored, not broadcast |

A frame is chat when `a7 = 0` **and** class is `Tencent.RTX.IM`. Module queries
with the same command (`a7 = 1`) are dropped. A reply decides only the frame
with its own sequence; unmatched replies are discarded, since handing a late
reply to another send would judge a frame the server never saw. Replies are
still classified by the strict status parser (`0x01` / `0x02` / empty /
unknown).

A bad frame does not kill the loop: an unparseable body, property document,
inner document or invalid UTF-16 logs one secret-free line and continues. The
frame-size limits come from the transport budget; a stream over the transport
limit is a transport error that ends the connection.

The body shape and the 8-byte inbound prefix are specified in
[`live-chat-frame.md`](live-chat-frame.md).

### 5.2 Read loop

- Each bound account has one read loop owning the connection's read half; no
  other task reads it.
- It starts after a successful bind as a background task, so the HTTP request
  does not wait for the connection.
- It ends on server EOF, transport failure, idle deadline, unbind/rebind
  cancellation, or session replacement (the old loop is cancelled and joined
  before the new one starts).
- After EOF or transport failure, the supervisor reconnects with bounded
  backoff while the account stays bound: at most `max_reconnect_attempts`
  (default 5) per disconnect, waiting `reconnect_backoff × n` (default 1 s,
  linear). Completing one heartbeat exchange resets the budget. Exhausting it
  stops with one log line and reports `is_connected = false`.
- The loop holds no lock while waiting for data, abandons the read on
  cancellation, joins task handles (up to 2 s) and never polls.
- Session lifetime is an idle deadline (`read_timeout`) refreshed by any inbound
  frame, including heartbeat replies, with a fixed 7-day transport ceiling.

### 5.3 Inbound idempotency and result

- Inbound identity comes from the frame's `im_message_id` (16 bytes).
- `client_message_id` = `im:{owning web account}:{16 bytes rendered as a UUID}`,
  `sender_id` = the peer's RTX account, `recipient_id` = the owning web
  account.
- The account prefix is required: `im_message_id` identifies the message, not
  the delivery. The same RTX message can be pushed to two bound accounts; with
  no account in the key the second would collide and be dropped, so the second
  user would never receive it.
- The store's unique key is `(sender_id, client_message_id)`, so a redelivery
  to the same account hits the existing row: one row, one broadcast.
- Outbound keys are unaffected: they use the client-supplied
  `client_message_id` (a UUID), so inbound and outbound keys cannot collide.
- Inbound rows use `route = legacy_inbound` and `gateway_outcome = received`.

### 5.4 Heartbeat: `0x0805`

- **Frame**: command `0x0805`, same header as ordinary outbound frames
  (`byte0 = 0x02`, `byte3 = 0x01`, `byte4 = 0x01`, incrementing `sequence`,
  LOGIN-issued opaque dword). The body is level-2 protection of empty plaintext
  (16 ciphertext bytes; the session key decrypts to zero bytes). The server
  replies with the same sequence and an equally protected empty body.
- **Cadence**: the implementation sends every 30 s by default
  (`LiveGatewayLimits::heartbeat_interval`, shorten-able in tests).
- **Scheduling**: one heartbeat task per session; the first heartbeat is sent
  one full interval after the session is established, and it is cancelled and
  joined (up to 2 s, then aborted) when the read loop ends. Heartbeats share the
  write lock and sequence allocator with sends, so they cannot interleave with
  a three-frame send or reuse a sequence.
- **Replies**: the receive loop recognises `0x0805` replies, records one health
  count, and never stores, broadcasts or matches them to a pending slot. The
  read loop treats the session as healthy.
- **Lifetime**: the effective rule is the idle `read_timeout`, not an absolute
  deadline, so a server that keeps answering is not cut off by the clock. The
  reconnect budget resets once a heartbeat reply arrives; a server that accepts
  and immediately disconnects never produces one, so the budget still runs out.
- Transport frame/byte budgets are sized for a 12-hour session with 30 s
  heartbeats, not for a small per-operation count.

## 6. Gateway results

| Result | Claims | Does not claim |
|---|---|---|
| `not_applicable` | message used the native route, no gateway | — |
| `simulated` | compiled-in mock receipt | any real delivery |
| `unavailable` | no usable gateway (unbound or fail-closed mock) | that the message was handed over |
| `unreachable` | configured, but connect or LOGIN failed | that the message was handed over |
| `connection_lost` | the session ended mid-send | peer receipt; reply unknown |
| `not_encodable` | body could not be encoded, nothing was sent | that the message was handed over |
| `accepted` | server replied `0x01` to the chat frame | peer received, displayed or read it |
| `refused` | server replied `0x02` to the chat frame | — |
| `prelude_refused` | server explicitly refused a prelude frame (`0x02`) | whether the chat frame was accepted |
| `unrecognised_reply` | server replied with an empty or unknown status | whether the server accepted |
| `reply_timeout` | no reply within the deadline; frames were written | whether the server received or accepted |
| `received` | the server pushed this frame to our session | that the peer wrote, displayed or read it |
| `image_upload_failed` | 8003 upload incomplete; no `<Img>` descriptor or chat frame written | that the message was handed over |
| `file_upload_failed` | 8003 upload incomplete; no `<File>` descriptor or chat frame written | that the message was handed over |
| `pending` | row persisted before dispatch, no gateway result recorded | whether frames were written; any delivery |

`delivery_not_implemented` is a legacy stored value kept only so old rows stay
readable; the live gateway no longer produces it. There are no states beyond
the typed failures above; `pending` is the only explicit unknown and is never
retried automatically. One send opens at most one connection and sends one
message.

## 7. Outbound attachments

Images (≤8 MiB) and ordinary files (≤16 MiB) are submitted as base64 through
authenticated `POST /v1/messages`; one message carries exactly one attachment.
The server strictly decodes it, identifies images by magic number as
PNG/JPEG/GIF/WebP and generates `{uuid}.{ext}` as the wire name; for files it
validates the sender's name as a basename and keeps the display name while
generating the disk key. The outbound file-name limit is 127 UTF-16 code units
(matching the one-byte length field of `cmd 2`); inbound display names may be up
to 255 because they are only displayed and downloaded.

`send_message` uploads **before** writing any chat frame, using the current
session's `x-0803` auth record (`Token` / `TokenKcs`) against the configured RTX
host on port `8003`:

1. plaintext handshake returns `Token` and an `enc2` challenge;
2. `cmd 2` (protected with the handshake session key) carries `ReceiverCount`
   twice, file length, file name and the owner/receiver strings, and replies
   with `status | FID | KEY | 0`;
3. `cmd 3` sends 1024-byte plaintext chunks;
4. `cmd 8` (protected) carries only `FID`.

Only a `cmd 8` reply of `0` lets the three-frame chat sequence proceed, with
`FID`/`KEY` from the reply and `FSIP`/`FSP`/`FSDomain` describing the address
that actually completed the upload. An upload failure yields
`image_upload_failed` or `file_upload_failed`; no chat frame is written, but the
sender's attachment remains in local storage and history.

`TransType = 1`; `FSeq` is a process-wide counter; the `cmd 2` owner string is
an explicit input (currently empty) because its runtime source is unproven.

Attachment messages announce themselves the same way as observed traffic:
`Txt` is `0x18 图片: {name} 0x19 {sender text}` (image) or
`0x18 附件: {name} 0x19 {sender text}` (file), and `Title` is
`<图片: …>` / `<附件: …>` plus the sender text. `<Img>` has 12 attributes
(including `Hash`) and `<File>` has 11 (no `Hash`); `Index` and `Pos` are derived
by the builder, with `Pos` the character offset of the opening marker in `Txt`
(`0` for a single object). The two control characters are written by the
builder; caller text remains constrained by the XML character set, so the body
cannot contain them itself.

Inbound attachment bytes use port `8003` in the opposite direction
(`0x0004`/`0x0005` shapes) and are stored through the image/file store. Ordinary
file messages share the shape with images but use `<File .../>` and the `附件: `
prefix.

For native recipients (already signed in here), attachments are stored locally
and served through the authenticated image/file routes; `8003` is not opened and
no chat frame is written (`not_applicable`).

Same-key requests are serialized: existence check, dispatch and row write share
one critical section, so concurrent retries hit the wire once. The message row
and attachment bytes commit in one write: a failure before the commit was
submitted leaves neither behind, but an error after the commit was submitted
leaves the outcome unknown, because the driver cannot tell a rolled-back
transaction from a committed one whose reply was lost. Such a request may
already have stored its row and its key, and its bytes are kept rather than
deleted. Reconcile it by retrying with the **same** key: an existing key
returns the stored row instead of writing a second one, and a new key is not a
way to force a fresh insert.
The same key with a different attachment (or text/attachment swapped) is
`409 conflict`. Legacy rows are written before dispatch with result `pending`,
so a crash between acceptance and result persistence keeps the idempotency
evidence: retrying returns that row without redispatch. Use a new
`client_message_id` to resend.

## 8. Recipient opaque byte and addressing

The `0x0c00` body contains an opaque recipient segment of
`ceil(token count / 8)` bytes. Its producer is not located and its bit order,
numbering source and per-receiver meaning are unproven. Two observed frames
otherwise identical differed in this byte, so it is not derived from message
content. It is therefore a configuration input,
`LiveGatewayLimits::recipient_opaque_byte`, default `0x01` (the value seen on
inbound frames). The default itself is an unverified assumption, and changing
it requires an explicit configuration change; no derivation formula exists.

Addressing:

- Validation: non-empty, at most the legacy account-name limit (147 bytes / 49
  UTF-16 code units), no NUL and no `;` (the receivers field is
  semicolon-separated, so a `;` would address several peers at once). Violations
  are `400`, not `500`.
- Routing: recipients that have successfully signed in here (`native_enrolled`)
  use native; everyone else uses the legacy gateway. No directory rows are
  fabricated for unknown accounts; `messages.sender_id` and
  `messages.recipient_id` intentionally have no foreign keys, since either end
  may be a legacy peer.

## 9. Limits

- Whether a real server accepts the configured recipient byte; only `0x01` is
  assumed.
- Multi-recipient behaviour: the length rule is known, but only single-recipient
  sends are implemented.
- Whether a real server accepts frames built here: `accepted` has only been
  observed on loopback.
- Whether a real server delivers to the peer or the peer reads it.
- The meaning of the inbound `0x0c01` 8-byte prefix and single-byte recipient.
- Whether preludes are required for chat and in what order.
- Whether a clean UTF-16 font name is accepted.
- The locale and time zone of `SessionCreateDate`, which is formatted as UTC
  `M/D/YYYY h:mm:ss AM/PM`.
- Attachment wire shapes are implemented for both directions and covered by
  codec unit tests, but real-server acceptance, status value ranges and the
  runtime owner value remain unproven. `ReceiverCount` is fixed at `1` here.
- End-to-end rendering of attachment announcements by a real recipient is not
  claimed.
- Whether a real server pushes `0x0c01` spontaneously, and whether a rejected
  password always appears as "closed after prelogin".
- Single-session displacement and server heartbeat tolerance are unmeasured;
  30 s is a chosen default, not a measured requirement.
- `0x080e` appears in traffic but its body is not understood; it is neither sent
  nor parsed and is ignored as an unknown command.
- No 12-hour connection has been observed end to end; idle deadlines, reconnect
  budgets and heartbeat cadence are proven with shortened loopback tests.

## 10. Code

- Gateway: `crates/modern-rtx-server/src/gateway.rs` (`LegacyGateway::deliver`,
  `LiveLegacyGateway`, `LiveGatewayLimits`, `validate_recipient_name`,
  `InboundSink`).
- Connection split: `crates/modern-rtx-legacy-transport/src/lib.rs`
  (`FramedTcp::split`), giving each half a single owner.
- Routing, recipient validation and inbound relay:
  `crates/modern-rtx-server/src/state.rs` (`InboundRelay`).
- Results: `crates/modern-rtx-protocol/src/dto.rs` (`GatewayOutcome`, `Route`).
- Attachments: `crates/modern-rtx-server/src/attachment_send.rs`,
  `attachment_fetch.rs` and `crates/modern-rtx-legacy-protocol/src/attachment_transfer.rs`.
- Storage: migrations `0003_legacy_send.sql` and `0004_legacy_inbound.sql`.
