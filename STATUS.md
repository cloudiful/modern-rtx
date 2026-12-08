# Status

Current implementation status of the exported source tree. This page describes
what runs today and what is deliberately out of scope; it is not a progress log.

## Implemented

- Modern RTX client and web application as the primary product surface: a
  React/Vite desktop-style browser client with contacts, conversations, message
  history, image/file attachments and live events.
- Native HTTP/WebSocket server with versioned DTOs and an OpenAPI document.
- PostgreSQL store (SeaORM entities and an explicit migration), including
  attachment storage and restart recovery. `DATABASE_URL` is required for every
  runtime mode; there is no in-memory and no file-based fallback.
- Native in-process delivery between activated accounts.
- Live legacy gateway (`LiveLegacyGateway`) implementing text, image, file and
  organisation-directory sync against the configured RTX endpoint. The live path
  was previously verified against a real RTX server.
- Development-only mock (`dev-mock` feature) with fixed synthetic accounts and a
  sentinel password; it validates the local protocol contract and is not new
  real-RTX compatibility evidence.
- Loopback legacy paths inside the mock, using the real codecs and client
  drivers:
  - port-8000 LOGIN, heartbeat and chat frames;
  - port-8010 synthetic directory fetch and `UserList` parse;
  - port-8003 image/file upload, grant, chunks, finish and fragment download.
- Account-scoped, one-shot text and attachment fault scenarios for the mock.
- Tauri 2 shell configuration (optional; Windows NSIS client bundling is
  configured for release packaging).

## Limitations

- Synthetic loopback codec paths prove self-consistency between two halves of
  this process; they do not add evidence of real RTX interoperability beyond the
  prior live verification.
- Port-8000 `VISITINFO` module RPC is not implemented in the mock; its metadata
  is synthetic.
- Port-8015 offline-message pull is not implemented.
- The production file-server address policy is not reproduced; the mock dials
  its own ephemeral loopback listener and never accepts a caller-supplied dial
  target.
- Live mode uses the RTX host and port configured on the server process, stored
  per account; the server reads `MODERN_RTX_HOST` (`MODERN_RTX_PORT` is
  optional, default `8000`) at startup. The client has no built-in endpoint and
  sends no upstream address. It is not a general deployment or connection
  manager. The included gateway carries no production-hardening guarantee.
- No TLS, production authentication hardening, OS notifications, packaging or
  multi-tenant deployment.
- `accepted` is route-specific: native means the server stored the message,
  legacy means the RTX server accepted the frame. Neither is delivery or a read
  receipt, and `Received` is not a read receipt.

## Future work

- Replace remaining synthetic mock behavior with additional real codec paths
  where it can be validated without private services.
- Expand protocol coverage only with explicit evidence and tests.
- Harden deployment concerns separately from the local demo.
