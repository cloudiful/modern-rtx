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
  maintained RustCrypto `md-5` crate only for selector compatibility; it is
  linked into the server (which drives the live legacy gateway) and into the
  legacy transport and legacy server crates; it is not linked into the client.
  See
  [legacy framing](../protocol/legacy-framing.md),
  [legacy protection](../protocol/legacy-protection.md),
  [legacy prelogin](../protocol/legacy-prelogin.md),
  [legacy login selector 1](../protocol/legacy-login-selector1.md),
  [legacy login selector 2](../protocol/legacy-login-selector2.md),
  [legacy login selector 3](../protocol/legacy-login-selector3.md),
  [legacy prelogin response](../protocol/legacy-prelogin-response.md),
  [legacy prelogin receive](../protocol/legacy-prelogin-receive.md) and
  [legacy login receive](../protocol/legacy-login-receive.md).
- `crates/modern-rtx-legacy-server` — the server and client halves of the
  legacy LOGIN handshake and their state machines, derived credential digests
  and a bounded loopback accept helper. The server uses it for its live legacy
  path.
- `crates/modern-rtx-legacy-transport` — bounded asynchronous TCP framing for
  the legacy codecs, connecting only to an explicitly supplied socket address.
  The server uses it as the legacy TCP path.
- `crates/modern-rtx-server` — the central authority: HTTP handlers, real RTX
  credential sign-in, the native enrollment registry, the legacy gateway,
  the PostgreSQL store, WebSocket event fan-out and the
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

- `ChatAdapter`, declared in `apps/desktop/src/services/types.ts`, is the
  compile-time transport boundary. There is exactly one transport — the server
  API — so there is no transport selector and no dynamic plugin loader.
- `NativeAdapter` performs HTTP auth plus an authenticated WebSocket
  (`authenticate` first frame, `ready`,
  `message`/`contacts_changed`/`directory_changed`/`error` events), reconnects
  with backoff, and refetches history merged by server `message_id`.
- Reconnect refetches history for the selected peer and merges it; any history
  response merges into the live conversation by canonical `message_id` and is
  guarded by session and request generation, so a slower response can never
  replace a newer live event.
- A `contacts_changed` frame is a nonsensitive directory invalidation: the
  client refetches `GET /v1/contacts` under the session generation and replaces
  only the contact list, never the selected conversation or its history.
- The account's RTX organisation directory is a bounded, paged snapshot:
  `GET /v1/directory` reads one page, `POST /v1/directory/refresh` starts a sync
  and reports its status, and the `directory_changed` WebSocket frame invalidates
  the client's cached pages without carrying directory content, after which the
  client refetches the first page and status.
- Each stored message renders the server's canonical `GatewayOutcome` through
  the client outcome mapping, and each contact shows the route a message to it
  takes. A message keeps the route it was accepted with.
- Editing the endpoint or account during a pending sign-in cancels that attempt
  (aborting its in-flight request), clears any stale identity, and leaves the
  app signed out.
- In the browser demo the Vite dev server proxies `/health` and `/v1` (with the
  WebSocket) to the server, and the endpoint defaults to the page's own
  loopback origin, so requests are same-origin. The server sends CORS headers
  only for the exact allowlisted origins (plus its origin guard); any other
  origin is refused, so cross-origin browser calls work only for an allowlisted
  origin. A deployment that serves the web build must use an allowlisted origin
  or proxy the API.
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
- The server depends on the legacy codec, transport and server crates and
  speaks the legacy protocol on the live gateway path. It persists
  credential-derived legacy compatibility digests that are replayable against a
  legacy server, so the database is a credential store; raw passwords are not
  stored. PostgreSQL is required in every runtime mode.

## Sign-in, enrollment and routing

- There is exactly one sign-in: `POST /v1/sessions` with a real RTX account
  name and its password. Both fields are required; a missing one is a `400`
  that names it. The password is verified by a real legacy LOGIN against the
  server process's runtime-configured RTX upstream, and the live session that
  proves it is kept.
- The account realm is always `rtx`; no synthetic identity exists and no
  provider selector is accepted. Sessions reference stored account rows, with
  stable `user_id` keys and display names never used as keys. A name that never
  signed in has no account row until traffic records it as a peer.
- Native enrollment is a separate registry keyed by stable `user_id`, not a
  property of a session. A successful LOGIN creates the session and activates
  the account together; logout, disconnect and expiry never deactivate it.
  Contacts expose `realm` and `native_enrolled`, and a successful enrollment
  broadcasts a `contacts_changed` WebSocket frame to authenticated clients.
- `LegacyGateway` is a separate boundary. The development mock uses
  `DevMockGateway`, which drives the real loopback codecs and performs no legacy
  network delivery. `SimulatedGateway` and `UnavailableGateway` are test doubles
  only. The live gateway holds the real LOGIN session of a signed-in account.
- A message is routed once, at the idempotency boundary, from the recipient's
  enrollment: `native` when the recipient is enrolled, `legacy_gateway` when it
  is not. A message pushed by the legacy server is stored with the third route
  `legacy_inbound`. The chosen `route` and `gateway_outcome` are stored with the
  message, so an identical retry returns them unchanged (and never re-invokes the gateway)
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
organisation-directory requests to the account's RTX endpoint and reads the
frames the legacy server pushes back. `DevMockGateway` is the development-mock
gateway: it drives the real loopback codecs and never contacts a legacy network.
`SimulatedGateway` and `UnavailableGateway` are test-only doubles. The client has
a single transport — the server API — so there is no client-side transport
choice and no second identity path.

## Explicit remote HTTPS endpoints

The server defaults to loopback: it binds loopback unless an operator passes
an explicit non-loopback `--bind`, and both the HTTP and WebSocket surfaces
accept only the built-in loopback/Tauri origins plus the origins listed with
`--allow-origin <origin>`. The allowlist is the single source for the HTTP
CORS layer and for the WebSocket origin check: a trusted origin gets the CORS
response headers (and a preflight answer) for the API's own methods and
headers, and any other origin is refused with `forbidden_origin`. The origin
list is never a wildcard and credentialed CORS is not enabled.

A client can point at a remote server explicitly. The endpoint is one
canonical origin: a loopback endpoint may use `http` or `https`, a remote
endpoint must use `https` — a remote plaintext `http` endpoint is refused,
because the session token would travel unencrypted. Credentials, a query, a
fragment, a path and any ambiguous spelling are refused as well. The endpoint
is configurable while no account is signed in; changing it supersedes a
pending sign-in and clears the account state, so a stale session never
survives a switch to another server. The event stream follows the endpoint's
transport, so a remote endpoint is reached over `wss`.

A browser page keeps talking to its own origin whenever that origin is usable:
a loopback page rides the local proxy, an `https` page rides its own secure
origin, and any other page (a remote plaintext page, or the `tauri://` window)
falls back to the local loopback server until the operator configures an
endpoint. The Tauri content-security policy allows `https:` and `wss:`
connections so a configured remote endpoint works, while remote plaintext
`http`/`ws` stays blocked and no insecure script source is permitted.

An explicit remote endpoint is still a demonstration path: the server has no
TLS of its own, so a TLS terminator belongs in front of a non-loopback bind,
and sign-in remains a real RTX account and password without additional auth
hardening.

A plain-HTTP page origin is not a browser secure context, so
`crypto.randomUUID` is absent there; the Vite harness injects a small Web
Crypto based polyfill (`getRandomValues`, same v4 layout) into the served HTML
so client-generated message ids keep working on that origin without changing
the application.

## Deliberately deferred

Production authentication hardening and TLS deployment, multi-tenant account
management beyond one bound RTX account per web account, notifications,
packaging, a dynamic plugin loader and federation/P2P are out of scope for this
slice. The live legacy gateway is included and targets the server process's
runtime-configured RTX host and port, stored per account; it is not a general
connection manager and carries no production-hardening guarantee. The local
server is not a production deployment.

## Provenance

This native implementation is independent work, written after prior review of
legacy reverse-engineering and disassembly material. It is therefore not a strict
clean-room implementation, and nothing here is a legal opinion or certification.
Its runtime and build artifacts do not depend on the legacy client binaries, and
no legacy code or data is loaded at runtime or build time.
