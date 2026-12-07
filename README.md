# Modern RTX

[English](./README.md) · [简体中文](./README.zh-CN.md)

Modern RTX is a local messaging demo with a native HTTP/WebSocket server and
client, plus a separate legacy RTX codec boundary. It is **not** the original RTX
client, not a production service and not a compatibility layer.

The primary starting point is the development-only mock: it needs no RTX server
and no RTX network access once dependencies are installed. It still requires a
PostgreSQL database as described below. A real-server mode is described
separately and uses the legacy RTX host and port supplied at sign-in.

## Quick start: external mock (no RTX)

Dependency install is the only step that needs network access. It fetches public
crates and public npm packages; the mock runtime never contacts an RTX server or
any external service.

Prerequisites:

- Rust stable with Cargo.
- Bun for the frontend workspace. The root `packageManager` field pins the
  release (`bun@1.4.5`); the lockfile is format v2.

```bash
# first time only, with network access; the lockfile is checked in
bun install --frozen-lockfile
cargo fetch --locked
```

The mock needs a PostgreSQL database and its own schema. Set a safe placeholder
before starting it; this is distinct from the dedicated regression test URL.

```bash
# bash
export DATABASE_URL='postgres://user:password@localhost:5432/modern_rtx_dev'
```

```powershell
# PowerShell
$env:DATABASE_URL='postgres://user:password@localhost:5432/modern_rtx_dev'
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

### PostgreSQL

The mock stores its synthetic state in PostgreSQL, exactly like the ordinary
server, and needs `DATABASE_URL` plus a schema of its own:

```bash
DATABASE_URL='postgres://user:password@localhost:5432/modern_rtx_dev' \
cargo run --locked --offline -p modern-rtx-server --features dev-mock \
  --bin modern-rtx-dev-mock -- --bind 127.0.0.1:8791 \
  --attachments-dir data/dev-mock-attachments
```

The schema named by the connection URL's search path belongs to the mock: a
fresh schema is claimed with an ownership marker, a schema that already carries
that exact marker is accepted for a restart, and every other schema is refused
without a single write. Do not point the mock at the application's schema.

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

## Real-server mode (real RTX endpoint)

The production-style server mode is separate from the external mock. It requires
a reachable RTX server and a real RTX account. The client has no built-in RTX
endpoint: the build must set `MODERN_RTX_HOST` (for example
`rtx.example`), and `MODERN_RTX_PORT` is optional and defaults to `8000`.
Both are build-time Vite configuration — export them in the shell that starts
Vite or put them in `apps/desktop/.env.local` — not server runtime variables
and not editable login controls. Without a valid bare host the sign-in form
stays disabled and explains what to configure. The server honours the RTX host
and port supplied at sign-in and stores them per account. The gateway
implementation (text, image, file and organisation-directory sync) is complete
and was previously exercised against a real RTX server; it carries no
production-hardening guarantee.

```bash
cargo run -p modern-rtx-server
```

Then start the client as above without `VITE_DEMO_API_TARGET` (the proxy targets
the normal loopback server port `8787`), with `MODERN_RTX_HOST` exported in
that shell. Sign-in is a real RTX LOGIN. Do not use real credentials with the
development mock.

The server binds loopback by default. An explicit non-loopback `--bind` is
accepted for a deliberate remote setup, and the client can then be pointed at
that server from the endpoint field in the header, while no account is signed
in. A remote endpoint must be `https`: the client refuses a remote plaintext
`http` endpoint, and the server has no TLS of its own, so a TLS terminator
belongs in front of it.

## Optional desktop shell

`apps/desktop/src-tauri` is a thin Tauri 2 shell. Its prerequisites are separate
from the web quick start: Tauri 2 (`tauri` 2.13, `tauri-build` 2.8) and the
platform webview libraries (`webkit2gtk`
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

## Release packaging

`.github/workflows/release.yml` builds the separate release assets and, only for
a `v*` tag push, publishes one coordinated GitHub release with checksums. A
manual `workflow_dispatch` run validates and builds without creating or
rewriting a release. GitHub-hosted runs need a GitHub copy of this repository;
the current Forgejo remote has no such mirror, so no hosted workflow run or
Windows-native execution has been performed from this checkout.

Before building, every manifest must agree on one version and a tag must match
it apart from an optional leading `v`:

```bash
bun run release:check-version
bun run release:check-version --tag v0.1.0
```

The workflow produces exactly these payloads and `SHA256SUMS`:

- `modern-rtx-server-<version>-x86_64-unknown-linux-musl.tar.gz` — the Linux
  server binary and `LICENSE` only.
- `modern-rtx-server-<version>-x86_64-pc-windows-msvc.zip` — the Windows server
  executable and `LICENSE` only.
- `modern-rtx-client-<version>-windows-x64-setup.exe` — an unsigned NSIS x64
  installer for the Tauri client. Windows only; there is no Linux or macOS
  client asset.

No backend, database, credentials or frontend bundle is included in a server
archive. The installer does not sign code and has no updater: Windows
SmartScreen may warn, and the default WebView2 bootstrapper downloads the
runtime during installation, so installation needs network access. The Tauri
icon is the Lucide `messages-square` icon (ISC); its upstream license is bundled
with the installer through `apps/desktop/src-tauri/icons/LICENSE`.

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
- The live gateway uses the RTX host and port supplied at sign-in, stored per
  account; it is not a general connection manager. It was verified against a real
  RTX server but comes with no production-hardening guarantee.
- No real RTX captures, account data, credentials or proprietary client binaries
  are included.

MIT licensed. See [`LICENSE`](LICENSE).
