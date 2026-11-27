# Modern RTX

[English](./README.md) · [简体中文](./README.zh-CN.md)

Modern RTX is a local messaging demo with a native HTTP/WebSocket server and
client, plus a separate legacy RTX codec boundary. It is **not** the original RTX
client, not a production service and not a compatibility layer.

The primary starting point is the development-only mock: it needs no RTX server
and no network once dependencies are installed. A real-server mode is described
separately and uses a fixed legacy endpoint.

## Quick start: external mock (no RTX)

Dependency install is the only step that needs network access. It fetches public
crates and public npm packages; the mock runtime never contacts an RTX server or
any external service.

Prerequisites:

- Rust stable with Cargo.
- Bun for the frontend workspace (a recent 1.x release; the lockfile is format
  v2).

```bash
# first time only, with network access; the lockfile is checked in
bun install --frozen-lockfile
cargo fetch --locked
```

Run the mock in one terminal:

```bash
cargo run --locked --offline -p modern-rtx-server --features dev-mock \
  --bin modern-rtx-dev-mock -- --bind 127.0.0.1:8791
```

Run the browser client in another terminal:

```bash
# bash
VITE_DEMO_API_TARGET=http://127.0.0.1:8791 bun run dev
```

```powershell
# PowerShell
$env:VITE_DEMO_API_TARGET='http://127.0.0.1:8791'; bun run dev
```

Open `http://127.0.0.1:1420` and sign in as `dev-alice`, `dev-bob` or
`dev-carol` with the documented sentinel password `dev-mock-sentinel`. The UI
marks itself as `DEV MOCK`; it never accepts real RTX credentials.

The mock binds loopback only and uses fixed synthetic accounts. See
[`doc/dev-mock.md`](doc/dev-mock.md) for its full scope, synthetic directory,
loopback 8000/8003 transfers, faults and limitations.

### Memory or SQLite

Without `--database`, the mock keeps everything in memory and loses it on exit.
To persist synthetic state, give it a database the mock owns:

```bash
cargo run --locked --offline -p modern-rtx-server --features dev-mock \
  --bin modern-rtx-dev-mock -- --bind 127.0.0.1:8791 \
  --database dev-mock.db
```

`dev-mock.db` and its `images/` and `files/` sibling directories belong to the
mock. The mock refuses a database that it did not create; do not point it at a
real server database. `.db` files are already ignored by Git.

## What is implemented

The primary product surface is the Modern RTX client and web application: a Rust
server, a React browser client and an optional Tauri shell. The Linux-side
deployment speaks to a real RTX server through the included `LiveLegacyGateway`,
which implements text, image, file and organisation-directory sync over the
configured legacy endpoint. That live path was previously verified against a real
RTX server. The `dev-mock` feature adds a synthetic counterpart that exercises the
same codecs locally.

| Area | Status |
| --- | --- |
| Native HTTP/WebSocket API and React client | Implemented and tested |
| Native in-process messaging between synthetic accounts | Implemented through the ordinary store/API path |
| Live legacy gateway (real RTX) | Implemented: text, image, file and organisation-directory sync |
| Loopback port-8000 text session in the mock | Real LOGIN, chat, heartbeat and protection codecs against an in-process peer |
| Loopback port-8010 directory in the mock | Real info-file fetch and `UserList` parse against a synthetic peer |
| Loopback port-8003 images and files in the mock | Real upload/download drivers against an in-process file service |
| Port-8000 `VISITINFO` module RPC | Not covered; the mock synthesizes metadata |
| Port-8015 offline-message pull | Not covered in this slice |
| Real RTX server compatibility | Evidence comes from prior live verification, not from the synthetic mode |

The synthetic loopback paths prove that this repository's encoders and parsers
are self-consistent. They validate the local protocol contract; they are not new
evidence that a real RTX client or server interoperates.

## Real-server mode (fixed endpoint)

The production-style server mode is separate from the external mock. It requires
a reachable RTX server and a real RTX account. This deployment uses one fixed
endpoint, `10.1.0.2:8000`; it is not a user-editable connection setting. The
gateway implementation (text, image, file and organisation-directory sync) is
complete and was previously exercised against a real RTX server; it carries no
production-hardening guarantee.

```bash
cargo run -p modern-rtx-server
```

Then start the client as above without `VITE_DEMO_API_TARGET` (the proxy targets
the normal loopback server port `8787`). Sign-in is a real RTX LOGIN. Do not use
real credentials with the development mock.

## Optional desktop shell

`apps/desktop/src-tauri` is a thin Tauri 2 shell. Its prerequisites are separate
from the web quick start: Tauri 2 and the platform webview libraries (`webkit2gtk`
and `rsvg2` on Linux). It has its own `Cargo.lock`, so building it fetches its
dependencies separately from the root workspace. The shell is optional; the
browser client is enough for development. The Tauri identifier remains
`com.cloud1ful.modern-rtx.demo`.

## Build, test and generated API

```bash
# Rust
cargo fmt --all -- --check
cargo test --workspace --locked --offline
cargo test --workspace --features modern-rtx-server/dev-mock --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo clippy --workspace --all-targets --features modern-rtx-server/dev-mock \
  --locked --offline -- -D warnings

# frontend
bun run typecheck
bun run test
bun run build
bun run check:generated

# regenerate the native contract after an API change
cargo run -p modern-rtx-server -- --export-openapi protocol/native-openapi.json
bun run generate:api
```

The mock is compiled only with the `dev-mock` feature; a normal build has no dev
routes and no `modern-rtx-dev-mock` binary. The checked-in generated TypeScript
types come from `protocol/native-openapi.json`.

## Documentation

- [`doc/dev-mock.md`](doc/dev-mock.md) — no-RTX mock: accounts, loopback
  protocol paths, faults, persistence and limits.
- [`doc/development.md`](doc/development.md) — environment setup, offline
  prerequisites, tests, generated files and troubleshooting.
- [`doc/native-architecture.md`](doc/native-architecture.md) — components and
  trust boundary.
- [`protocol/native-protocol.md`](protocol/native-protocol.md) — native protocol
  v1.
- [`protocol/`](protocol/) — legacy wire specifications.
- [`STATUS.md`](STATUS.md) — current implementation status and limitations.

## Limits

- `accepted` is route-specific: on the native route the server stored the
  message, and on the legacy route the RTX server accepted the frame. Neither is
  delivery or a read receipt, and a `Received` outcome is not a read receipt
  either. A mock peer receipt only means the local loopback peer answered.
- The mock is loopback-only, single-process and unhardened. It is not a
  production deployment, has no TLS, and must not be given real credentials.
- The live gateway targets one configured legacy endpoint and is not a general
  connection manager. It was verified against a real RTX server but comes with no
  production-hardening guarantee.
- No real RTX captures, account data, credentials or proprietary client binaries
  are included.

MIT licensed. See [`LICENSE`](LICENSE).
