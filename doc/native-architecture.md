# Modern RTX native architecture

Design of the Modern RTX client, web application, central server and live legacy
gateway. It describes the current implementation and the boundaries that later
phases must respect.

## Components

- `crates/modern-rtx-protocol` — versioned contract: request/response DTOs,
  error enumeration and WebSocket frame schemas. It depends on no transport
  and holds no legacy wire details.
- `crates/modern-rtx-legacy-protocol` — offline codec for the observed legacy
  frame layout and its plaintext status selector, the offline 16-round TEA
  protection wrapper and level-1/level-2 body builders, one evidence-backed
  `0x0400` prelogin body/frame builder, one `0x0412` selector-1 LOGIN builder,
  one `0x0412` selector-2 LOGIN builder, one safe decoded-input `0x0412`
  selector-3 builder, a strict `0x0400` status-0 response parser with a
  separate caller-owned selector-1 input seam, a strict encrypted `0x0400`
  receive composition, and a strict single-key zero-prefixed `0x0412` response
  decrypt. It uses the
  maintained RustCrypto `md-5` crate only for selector compatibility; it is not
  linked into the server, the client or any transport. See
  [legacy framing](../protocol/legacy-framing.md),
  [legacy protection](../protocol/legacy-protection.md),
  [legacy prelogin](../protocol/legacy-prelogin.md),
  [legacy login selector 1](../protocol/legacy-login-selector1.md),
  [legacy login selector 2](../protocol/legacy-login-selector2.md),
  [legacy login selector 3](../protocol/legacy-login-selector3.md),
  [legacy prelogin response](../protocol/legacy-prelogin-response.md),
  [legacy prelogin receive](../protocol/legacy-prelogin-receive.md) and
  [legacy login receive](../protocol/legacy-login-receive.md).
- `crates/modern-rtx-server` — the central authority: HTTP handlers, real RTX
  credential sign-in, the native enrollment registry, the legacy gateway,
  in-memory or SQLite stores, WebSocket event fan-out and the
  `--export-openapi` CLI.
- `apps/desktop` — browser client: React 19 + Vite + Tailwind CSS 4 + shadcn/ui,
  with a framework-neutral `ChatService` and one compile-time transport adapter
  for the server API.
- `apps/desktop/src-tauri` — thin Tauri 2 shell over the same web build.
- `apps/desktop/tools/typegen` — build-tool package that generates the
  TypeScript contract from `protocol/native-openapi.json`. It pins TypeScript
  5.9.3 (isolated from the application, which uses TypeScript 7) because
  `openapi-typescript` requires the TypeScript 5 AST API.

## Adapters and client state

- `ChatAdapter` is the compile-time transport boundary:
  `{ capabilities, connect, disconnect, listContacts, loadMessages, sendMessage, subscribe }`.
  There is exactly one transport — the server API — so there is no transport
  selector and no dynamic plugin loader.
- `NativeAdapter` performs HTTP auth plus an authenticated WebSocket
  (`authenticate` first frame, `ready`, `message`/`contacts_changed`/`error`
  events), reconnects with backoff, and refetches history merged by server
  `message_id`.
- Reconnect refetches history for the selected peer and merges it; any history
  response merges into the live conversation by canonical `message_id` and is
  guarded by session and request generation, so a slower response can never
  replace a newer live event.
- A `contacts_changed` frame is a nonsensitive directory invalidation: the
  client refetches `GET /v1/contacts` under the session generation and replaces
  only the contact list, never the selected conversation or its history.
- Each stored message renders the server's canonical outcome (`Native`,
  `Simulated legacy gateway`, `Gateway unavailable`) and each contact shows the
  route a message to it takes. A message keeps the route it was accepted with.
- Editing the endpoint or account during a pending sign-in cancels that attempt
  (aborting its in-flight request), clears any stale identity, and leaves the
  app signed out.
- In the browser demo the Vite dev server proxies `/health` and `/v1` (with the
  WebSocket) to the server, and the endpoint defaults to the page's own
  loopback origin, so requests are same-origin. The server sends no CORS
  headers, so direct cross-origin browser calls are not supported; a
  deployment that serves the web build must proxy or share the API origin.
- The application service owns session, contacts, conversation, optimistic
  messages and connection state. Logout, endpoint change and session expiry
  abort requests, socket and reconnect timers and clear the previous identity;
  a session generation guards against late events and responses.
- Logout is account-wide: `POST /v1/logout` revokes every web session of the
  account, records a durable suppression and closes the live RTX session. The
  client clears local state only after the server confirms, and an
  `access_revoked` WebSocket frame clears it immediately. A failed request keeps
  the session and says the sign-out was not confirmed.
  There is no separate bind/unbind/rebind product surface.
- A credential sign-in issues its web session as provisional: the row
  authenticates nothing and does not count as a live session, so the durable
  suppression and the signed-out state stand until the client actually uses the
  token. That first use activates the session, clears the suppression and
  re-reconciles the account's receive path in one step, serialized with sign-in
  and logout by the account's lifecycle gate. A request cancelled (or a
  reconcile that fails) after that store commit leaves an account-level
  "reconcile required" marker: the next authorized request of the account
  re-reads the durable suppression and either finishes the activation or keeps
  the account signed out, so a logout that committed in between is never undone
  and the account still gets its receive path back. The marker never lets a
  revoked token revive an account, and only a request that settles it — or a
  logout that actually signed the account out and quiesced it — clears it. It
  keeps a cancelled or never-delivered sign-in from reviving the account or
  defeating a queued logout, and it reconnects a newer sign-in that survived an
  older logout's cutoff instead of leaving it reachable but not receiving.

## Trust boundary

- The client is untrusted. The server derives the sender from the session
  token and never accepts a sender identity in a request body; unknown fields
  are rejected. A client cannot address a conversation outside its own
  sessions, and message events are filtered to sender/recipient sessions.
- A send revalidates the session's own token inside the `(sender,
  client_message_id)` critical section, on both the native and the legacy
  route. A request authorized before an account-wide logout therefore fails
  closed with `401` even when a newer sign-in has meanwhile cleared the
  suppression, instead of dispatching through the new session.
- The event stream subscribes to revocation announcements before it
  authenticates and revalidates its own token when one arrives; only sockets
  whose token is gone are told `access_revoked` and closed.
- Tokens are random opaque UUIDv4 strings, carried only in the
  `Authorization` header and the WebSocket first frame. They are never placed
  in URLs and never logged.
- Origins are allowlisted; missing origin is tolerated for native/test clients
  but authentication is still required.
- The server holds no legacy dependency, no old credentials and no external
  database. It speaks only its own native protocol.

## Sign-in, enrollment and routing

- There is exactly one sign-in: `POST /v1/sessions` with a real RTX account
  name, its server host and port, and its password. All four fields are
  required; a missing one is a `400` that names it. The password is verified by
  a real legacy LOGIN, and the live session that proves it is kept.
- The account realm is always `rtx`; no synthetic identity exists and no
  provider selector is accepted. Sessions reference stored account rows, with
  stable `user_id` keys and display names never used as keys. A name that never
  signed in has no account row until traffic records it as a peer.
- Native enrollment is a separate registry keyed by stable `user_id`, not a
  property of a session. A successful LOGIN creates the session and activates
  the account together; logout, disconnect and expiry never deactivate it.
  Contacts expose `realm` and `native_enrolled`, and a successful enrollment
  broadcasts a `contacts_changed` WebSocket frame to authenticated clients.
- `LegacyGateway` is a separate boundary. The in-process `SimulatedGateway`
  returns a synthetic `simulated` receipt and `UnavailableGateway` fails closed;
  neither performs sockets or real delivery. The live gateway holds the real
  LOGIN session of a signed-in account.
- A message is routed once, at the idempotency boundary, from the recipient's
  enrollment: `native` when the recipient is enrolled, `legacy_gateway` when it
  is not. The chosen `route` and `gateway_outcome` are stored with the message, so
  an identical retry returns them unchanged (and never re-invokes the gateway)
  even if the recipient enrolled in between. Routing never depends on gateway or
  recipient liveness. A `simulated` outcome is not legacy delivery or read.

## State and delivery semantics

Local enqueue is not server acceptance; server acceptance is not delivery or
read. The server assigns the message ID and timestamp on acceptance,
deduplicates retries by `(sender, client_message_id)`, and rejects capacity
rather than evicting. Missing events are recovered by WebSocket
reconnect-and-refetch merged by `message_id`.

## Native and legacy separation

Native conversations use the `native` namespace. Legacy identities and
conversations are a distinct namespace; there is no automatic identity merge,
silent fallback or cross-network forwarding. On the server, an unenrolled
recipient is handed to the selected `LegacyGateway`. In normal operation that is
`LiveLegacyGateway`, which signs in per account, sends text, image, file and
organisation-directory requests to the configured RTX endpoint and reads the
frames the legacy server pushes back. `SimulatedGateway` is the development-mock
alternative: it returns a synthetic `simulated` outcome or fails closed and never
contacts a legacy network. The client has a single transport — the server API —
so there is no client-side transport choice and no second identity path.

## Explicit LAN origin

The server defaults to loopback: it binds loopback only and both the HTTP
and WebSocket surfaces accept only the built-in loopback/Tauri origins. An
operator can opt in to one exact additional origin for a LAN browser by passing
`--allow-origin <origin>` to the server and setting the same value in the client
build through `VITE_DEMO_LAN_ORIGIN`, while binding the Vite dev server to the
LAN address. The API port stays on loopback and the LAN page reaches it through
the client's same-origin proxy.

The frontend honours `VITE_DEMO_LAN_ORIGIN` only when it is an exact canonical
`http`/`https` origin that also matches the page's own origin, so a non-loopback
endpoint is accepted solely for that origin; every other non-loopback value is
still rejected, and a missing or invalid configuration keeps the loopback
default. This is an explicit opt-in, not a default; sign-in is a real RTX
account and password, but the server still has no TLS and no auth hardening.

A plain-HTTP LAN origin is not a browser secure context, so `crypto.randomUUID`
is absent there; the Vite harness injects a small Web Crypto based polyfill
(`getRandomValues`, same v4 layout) into the served HTML so client-generated
message ids keep working on that origin without changing the application.

## Deliberately deferred

Production authentication hardening and TLS deployment, multi-tenant account
management beyond one bound RTX account per web account, notifications,
packaging, a dynamic plugin loader and federation/P2P are out of scope for this
slice. The live legacy gateway is included and targets one configured endpoint;
it is not a general connection manager and carries no production-hardening
guarantee. The local server is not a production deployment.

## Provenance

This native implementation is independent work, written after prior review of
legacy reverse-engineering and disassembly material. It is therefore not a strict
clean-room implementation, and nothing here is a legal opinion or certification.
Its runtime and build artifacts do not depend on the legacy client binaries, and
no legacy code or data is loaded at runtime or build time.
