# Native protocol v1

Contract for the modern-rtx central server and its clients. It is implemented
by `crates/modern-rtx-protocol` (Rust DTOs, `serde` + `utoipa`) and served by
`crates/modern-rtx-server`. The OpenAPI document in
[`native-openapi.json`](./native-openapi.json) is generated from that crate.

This is a **local demonstration** protocol. It is not a legacy RTX wire format,
not a production authentication system and not an interoperability claim.

## Scope and limits

- The only sign-in is a real RTX account and password (`POST /v1/sessions`).
  There is no synthetic directory, no refresh token and no provider selector.
- The account realm is always `rtx`. A successful LOGIN issues both the web
  session and the live legacy session that proved the password.
- The server binds IPv4 loopback by default. An explicit non-loopback `--bind`
  is accepted as an operator decision; the server itself has no TLS, so a TLS
  terminator belongs in front of it.
- State lives in PostgreSQL; `DATABASE_URL` is required for every runtime mode.
  There is no in-memory mode, no file-based mode and no `--database` switch.
  Sessions (default twelve hours, maximum 64), messages (maximum 1000 globally),
  contacts, the set of accounts activated (enrolled) in the native system and
  directory snapshots survive restart. Capacity is rejected, not silently
  evicted.
- Token and message bodies are never logged.
- Messages are namespaced `native`; legacy conversations are never merged.

## HTTP surface

All JSON. Timestamps are RFC 3339 UTC. IDs are UUID strings. Authenticated
endpoints require `Authorization: Bearer <token>`.

| Method | Path | Auth | Body / query | Success |
|---|---|---|---|---|
| GET | `/health` | no | — | `HealthResponse` |
| POST | `/v1/sessions` | no | `CreateSessionRequest` | `CreateSessionResponse` |
| GET | `/v1/session` | yes | — | `SessionResponse` |
| POST | `/v1/logout` | yes | — | `LogoutResponse` |
| GET | `/v1/contacts` | yes | — | `ContactsResponse` |
| POST | `/v1/contacts` | yes | `AddContactRequest` | `UpdateContactResponse` |
| PATCH | `/v1/contacts/{peer}` | yes | `UpdateContactRequest` | `UpdateContactResponse` |
| DELETE | `/v1/contacts/{peer}` | yes | — | `DeleteContactResponse` |
| GET | `/v1/conversations` | yes | — | `ConversationsResponse` |
| DELETE | `/v1/conversations/{peer}` | yes | — | `DeleteConversationResponse` |
| GET | `/v1/peers` | yes | — | `PeersResponse` |
| GET | `/v1/directory` | yes | `?offset&limit&q` | `DirectoryResponse` |
| POST | `/v1/directory/refresh` | yes | — | `DirectoryRefreshResponse` |
| GET | `/v1/messages` | yes | `?peer=<user_id>` | `MessagesResponse` |
| POST | `/v1/messages` | yes | `SendMessageRequest` | `Message` |
| GET | `/v1/events` | yes (in-band) | WebSocket upgrade | `101 Switching Protocols` |

`POST /v1/sessions` is the only sign-in. The request body is
`{ "user_id": "<RTX account>", "password": "<password>" }`. Both fields are
required; a missing one is a `400` that names it. The server verifies the
password by a real LOGIN against the RTX upstream configured for that server
process, and the live session that proves it is kept. Any unknown field
(including the removed `server_host`, `server_port` and `provider`) is rejected
with `invalid_request`.

A successful LOGIN creates the session **and activates** the account in the
native system in one step; a failed, unreachable or capacity-rejected login
creates no session and never activates. Activation is independent of sessions:
it is not removed by logout, disconnect or expiry. A `400` for a missing or
malformed field is decided before any digest is derived or connection opened.

`POST /v1/logout` signs the caller's account out **everywhere**. It revokes
every web session of the account that existed when the request arrived, records
a durable per-account suppression and closes the live RTX session, so no queued
send or background reconnect can sign the account back in. The account row, its
stored RTX gateway configuration and credential binding, its message history and
its images are preserved; only a new successful credential sign-in
(`POST /v1/sessions`) clears the suppression. The suppression is durable, so it
also survives a server restart.

The request has no body: the account is derived from the bearer token. The
response is `{ "revoked_sessions": <count>, "signed_out": <bool> }`. `signed_out`
is `false` when a sign-in completed after the logout request arrived: that newer
session survives and a stale logout is never allowed to defeat a later login.
The older sessions are revoked either way, so a client whose own token predates
the request must clear its local session.

There is no public bind/unbind/rebind endpoint: the RTX account is configured by
the credential sign-in and removed by the account-wide logout. The stored
internal gateway binding is not a session and is not exposed as a management
surface.

`SendMessageRequest` carries only `client_message_id`, `recipient_id`, `body` and
an optional `image`. Unknown fields are rejected, so a client cannot set the
sender: the server derives `sender_id` from the token.

### Outbound images

`image` is `{ "data_base64": "<standard base64>" }`. The decoded bytes must be a
PNG, JPEG, GIF or WebP recognised by its magic bytes and must be between 1 byte
and 8 MiB; the media type is derived from the bytes, never from a client string,
and the wire file name is a server-generated `{uuid}.{ext}`. `body` may be empty
only when an image is present. The route's `POST /v1/messages` body limit is
sized for the base64 expansion, and an oversized body is `payload_too_large`
(413) rather than a generic `400`.

For a legacy route the image is uploaded to the configured RTX host on the fixed
port 8003 *before* any chat frame is written, and the `<Img>` descriptor carries
the server-assigned `FID`/`KEY` plus the address the upload completed on. A
failed upload stores the message with `gateway_outcome: "image_upload_failed"`
and writes no chat frame. On a native route the bytes are stored once and served
to both participants through `GET /v1/messages/{message_id}/image`.

### Message acceptance

- `recipient_id` must be a known user and must differ from the sender.
- `body` must be at most 4096 UTF-8 bytes and must be non-blank unless an image
  is present.
- `client_message_id` must be a UUID.
- Idempotency is keyed on `(sender, client_message_id)`: an identical retry
  returns the original `Message` without a second event; a reuse with different
  content or recipient returns `conflict` (409). The image is part of the
  content: same key with a different image or media type, or with an image where
  the stored row has none (and the reverse), is a conflict and never replaces or
  upgrades the stored message. Same-key requests are serialised, so a concurrent
  retry cannot dispatch a second chat frame.
- The stored `message_id`/`created_at` are server-assigned before the accepted
  response. `accepted` means accepted by the server; it is **not** delivery,
  read or session-ready proof. An accepted message with an image stores the row
  and the image bytes in one write. A failure **before** the commit was
  submitted stores neither, and the retry is a fresh insert rather than a
  permanently image-less row. A failure **after** the commit was submitted has
  an unknown outcome, because the server may have committed it: the row, the
  idempotency key and the bytes may all exist, and the bytes are kept rather
  than deleted. Such a request is reconciled by retrying with the **same**
  `client_message_id`, which returns the stored row when the key exists.
- For a legacy route that row is written **before** the gateway dispatch, with
  `gateway_outcome: "pending"`, and the observed result is recorded afterwards.
  If the process ends in the dispatch window, or the result cannot be stored,
  the row keeps `pending`: it claims nothing about the wire (the frames may or
  may not have been written) and it keeps the idempotency key, so a retry
  returns it instead of sending again. A caller that needs a new attempt uses a
  new `client_message_id`.

Each accepted `Message` also records a typed `route` and `gateway_outcome`:

- `route` is `native` when the recipient is enrolled in the native system and
  `legacy_gateway` when it is not. Selection depends on **enrollment**, never on
  gateway or recipient liveness.
- `gateway_outcome` is `not_applicable` for a native route. For a legacy route it
  is the gateway's result: `simulated` (a synthetic mock receipt), `unavailable`
  (no usable binding), `pending` (the pre-dispatch row, see above) or a
  live-session result such as `accepted`. `simulated` is **not** legacy delivery
  or read.
- Because route and the recorded outcome are frozen with the message, an
  identical retry returns them unchanged even if the recipient has since
  enrolled, and the gateway is not invoked again.

`GET /v1/contacts` returns the caller's address book: the caller's traffic-derived
and manual peers, each carrying `realm` and `native_enrolled`, and `source` —
`rtx` for an entry derived from real traffic, `manual` for one the user added.
There is no compiled directory, so an account with no traffic has no contacts.
The RTX directory (below) is a separate read-only list and never creates a
contact or an enrolled account. A
`manual` entry may carry a `remark`, a **local label only** that is never sent on
the wire and never changes addressing or routing.

The two sources carry different rights: an `rtx` entry is read-only
(`409 conflict` on `PATCH` and `DELETE`, and on re-adding the same name), while a
`manual` entry can be edited (`PATCH` sets or clears the remark) and deleted.
Deleting a contact never deletes messages: the history stays readable through
`GET /v1/messages?peer=`. `DELETE /v1/conversations/{peer}` removes only the
caller's rows for that peer and answers with the number removed; another
account's rows and the address-book entry stay.

### RTX directory

`GET /v1/directory` is a read-only, flat address book of the caller's RTX
organization, downloaded from the RTX info server on the account's own live
session. It is separate from `GET /v1/contacts`: the directory is never merged
into the address book, never enrolls an account and never adds a peer. It is
account-isolated: a caller only ever reads the snapshot stored for their own
account.

Each entry carries the account (`NICK`) — the identity a chat is opened to — and
the display name (`NAME`), with the casing the document used. There is no
department field. The source document names department ids only, without a name
or a parent, so a tree would have to be invented; the ids are kept as
membership evidence in the store and are not exposed.

- `offset` defaults to `0`; `limit` defaults to `50` and is clamped to `100`, so
  no response is a whole company directory. Rows are ordered by account, and the
  caller pages until a response carries fewer than `limit` rows.
- `q` is a case-insensitive substring over the account and the display name; an
  absent or blank `q` browses the book. One endpoint therefore covers browsing
  and search.
- `status` describes the whole stored snapshot, never the returned page:
  `state` is `never`, `synced`, `failed` or `syncing`, with `failure_code` (a
  bounded code, never a server message or path), `member_count`,
  `department_count`, `synced_at` and `last_attempt_at`.

A sync is triggered once, on the account's first use after a successful
credential sign-in, and on `POST /v1/directory/refresh`. One wire transfer runs per
account at a time and a request inside a short cooldown joins the running or most
recent attempt, so the endpoint cannot be turned into a retry storm; it answers with
the status and never with the download. Both the transfer slot and the cooldown
belong to the account's lifecycle identity — the binding instance plus its
activation epoch, never the bare account name or a bare epoch, because a recreated
binding starts its epoch over. A transfer started before a sign-out is stale and
writes nothing, a newer sign-in that arrives while it is still open waits for it
and is started when it ends, and a request from an older lifecycle is refused
rather than queued or accepted while idle, so it can neither drop the new
session's sync nor leave the `syncing` overlay on. The sync is a background
task: it re-reads no credentials, writes nothing outside this server, keeps the
file in memory only, and commits the whole snapshot atomically. The first-use
trigger may fire before the RTX connection is live, so the task waits (bounded) for
it; if the connection does not appear, the attempt records the bounded `transport`
failure instead of silently doing nothing. A failed attempt keeps the previously
stored snapshot and records only its bounded code. The revalidation and every write
of an attempt run under the account's own lifecycle gates, so a sign-out or a
re-bind cannot interleave with a commit and a stale task never writes. `syncing` is
in-memory coordination, so a restart never leaves a status stuck on `syncing`; it is
cleared before the change is announced, so a client that refetches the status after
the event never sees a finished attempt as still running. A failed attempt is
announced too, so an open view replaces "正在同步" with the recorded outcome.

## WebSocket events (`GET /v1/events`)

1. The client upgrades, then sends exactly one JSON frame:

   ```json
   { "type": "authenticate", "token": "<session token>", "protocol_version": 1 }
   ```

2. The server authenticates and replies:

   ```json
   { "type": "ready", "user": { "user_id": "zhang3", "display_name": "zhang3", "realm": "rtx", "native_enrolled": true }, "protocol_version": 1 }
   ```

3. The server then pushes events:

   ```json
   { "type": "message", "message": { ... } }
   ```

   A message event is delivered only to sessions of its sender or recipient.

   ```json
   { "type": "contacts_changed" }
   ```

   This nonsensitive invalidation signal is sent to every authenticated client
   after a successful enrollment; the client refetches `GET /v1/contacts`. It
   carries no account data itself.

   ```json
   { "type": "directory_changed" }
   ```

   This nonsensitive invalidation signal is sent only to the sockets of the
   account whose RTX directory sync finished, whether it committed a snapshot or
   recorded a failure; the client refetches the first page of `GET /v1/directory`
   and its status. It carries no directory content itself.

   ```json
   { "type": "access_revoked" }
   ```

   This frame is sent to the sockets of an account whose logout revoked their
   own session (possibly a logout from another client), immediately before the
   server closes them with a policy close. It carries no account data; it exists
   so the revoked client clears its local session instead of believing it is
   still signed in. A client receiving it must drop its session token and return
   to the sign-in form.

   The announcement names the account, not a session, so the server revalidates
   each socket's own token when it arrives: only sockets whose token was revoked
   are closed, and a socket whose session was created after the logout cutoff
   (a newer sign-in that survived a stale logout) stays open. A logout that
   revokes nothing sends no frame.

4. Errors are sent as `{ "type": "error", "code": "...", "message": "..." }`
   followed by a safe close. Codes reuse the HTTP error enumeration.

Rules:

- The first frame must arrive within 5 seconds, otherwise the socket is closed
  with `unauthorized`.
- `protocol_version` must equal `1`; a mismatch closes with
  `unsupported_protocol`.
- Frames are capped at 16 KiB and no further client frames are accepted after
  authentication.
- Session expiry is enforced while the socket is open, not only at handshake.
- A client that cannot keep up with the bounded event queue is closed
  (`capacity_exceeded`) so it can reconnect and refetch history.
- History plus reconnect-and-refetch (merged by `message_id`) is the recovery
  path for missed events; retries use the same `client_message_id`.

### Origins

HTTP and WebSocket requests whose `Origin` header is present must be one of:

- `http://127.0.0.1:1420`
- `http://localhost:1420`
- `http://127.0.0.1:11420`
- `tauri://localhost`
- `http://tauri.localhost`

A missing `Origin` (native or test client) is allowed, but authentication is
still mandatory. Any other provided origin is refused with `forbidden_origin`.
The server does not use tokens in URLs. The `11420` origin is the isolated UI
port used by the project's own test harness; it is not a LAN or production
origin.

`--allow-origin ORIGIN` (repeatable) adds one explicit additional origin to the
allowlist for both surfaces. Only a serialized `http`/`https` origin is accepted
(no path, query, fragment, userinfo, wildcard or the opaque `null` origin);
invalid values are refused before the server listens, and a configured origin
matches itself exactly. The allowlist is the single source for both the HTTP
CORS layer and the WebSocket origin check.

A trusted browser origin receives the CORS response headers
(`Access-Control-Allow-Origin` with the exact origin, the allowed methods
`GET`, `POST`, `PATCH`, `DELETE` and the allowed headers `Authorization` and
`Content-Type`); a preflight for those methods and headers is answered the same
way. The origin list is never a wildcard and credentialed CORS is not enabled,
because the client authenticates with a bearer token rather than a cookie. An
origin that is not on the allowlist is refused with `forbidden_origin` — the
CORS layer never widens the allowlist.

## Errors

`ErrorResponse` uses a bounded code enumeration: `invalid_request`,
`unauthorized`, `forbidden_origin`, `not_found`, `conflict`,
`capacity_exceeded`, `unsupported_protocol`, `payload_too_large`,
`provider_unavailable`, `internal`. HTTP status codes are `400`, `401`, `403`,
`404`, `409`, `413`, `503`, `507` and `500` respectively. `provider_unavailable`
(503) is returned by the legacy gateway side when this server cannot act — for
example a sign-in against a state with no live gateway, or an unreachable RTX
server. The wire code is kept even though no provider is selectable any more.

## Client behaviour

- The client has one transport: the server API. It creates a session with
  `POST /v1/sessions`, sending the RTX account name, server address and
  password. There is no provider selector and no second identity path.
- The endpoint is one canonical origin. A loopback endpoint may use `http` or
  `https`; a remote endpoint must use `https`, because the session token would
  otherwise travel in plaintext. Credentials, a query, a fragment, a path and
  any non-canonical spelling are refused. The endpoint is configurable while no
  account is signed in; changing it supersedes a pending sign-in and clears the
  account state, so a session never survives a switch to another server. The
  event stream follows the endpoint's transport (`ws` for loopback `http`,
  `wss` for `https`).
- On a `contacts_changed` frame the client refetches `GET /v1/contacts` and
  replaces only the contact list; the selected conversation and its history are
  left untouched.
- On a `directory_changed` frame the client refetches the first page of
  `GET /v1/directory`. Directory search is debounced and each request carries a
  generation, so a slower response for an outdated query is discarded instead of
  overwriting a newer one. A page or refresh answer is checked against the session
  generation and token it was sent under before it can change shared state or end
  a session: an answer that arrives after a sign-out, a sign-in or a token
  replacement — or that was aborted, or that belongs to an older listing — is
  discarded, so a stale `401` never signs out the account that is now signed in.
  Labels belong to a listing (a full listing replaces them, a search page only
  adds), while the shared status belongs to the newest page or refresh that was
  started: a refresh that resolves after a later page reported a newer status
  leaves that newer status in place.
  The sidebar displays the book as its own read-only group (`RTX 组织通讯录`) and
  never merges it into the contact groups; a directory name is a known RTX account,
  so opening one loads its history like a contact, while a typed name with no known
  identity is still addressed without a history request. Display names learned from
  the directory are kept per account and a full listing replaces them, so a member
  the directory drops loses its label.
- Logout calls `POST /v1/logout` and clears local state only after the server
  confirms it. A failed request keeps the session and reports that the sign-out
  was not confirmed, rather than claiming the account is offline. An
  `access_revoked` frame clears the local session immediately.
- The client renders the canonical outcome of every stored message (`native` →
  native, `legacy_gateway` with `simulated` → simulated legacy gateway,
  `legacy_gateway` with `unavailable` → gateway unavailable) and never presents
  a simulated outcome as a legacy delivery.

## Running the server

```bash
cargo run -p modern-rtx-server
cargo run -p modern-rtx-server -- --bind 0.0.0.0:8787 --allow-origin https://modern-rtx.example.com
cargo run -p modern-rtx-server -- --export-openapi protocol/native-openapi.json
```

`--bind` defaults to `127.0.0.1:8787`. A non-loopback address is accepted as
an explicit operator decision and the listener is exposed on that interface
without TLS, so a TLS terminator belongs in front of it. `--allow-origin` is
the only way to admit a non-default browser origin, and the origins it admits
are the only ones the CORS layer and the WebSocket origin check accept.

## Source of truth

DTOs are defined once in `crates/modern-rtx-protocol`. TypeScript types are
generated from `native-openapi.json` into
`apps/desktop/src/generated/native-api.d.ts`; no hand-maintained DTO copy exists.

```bash
cargo run -p modern-rtx-server -- --export-openapi protocol/native-openapi.json
bun run generate:api     # regenerate the TypeScript types
bun run check:generated  # fail on any schema or type drift
```

The generator runs in the isolated `apps/desktop/tools/typegen` package (pinned
to TypeScript 5.9.3 because `openapi-typescript` needs the TypeScript 5 AST API);
the application typechecks with TypeScript 7.
