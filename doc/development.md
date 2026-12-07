# Development guide

This guide covers building, running and testing the repository as an external
developer. The no-RTX mock is the default development path; the real-server mode
is separate.

## Prerequisites

- Rust stable with Cargo. The workspace uses edition 2024 and resolver 3.
- Bun for the frontend workspace. The root `packageManager` field pins the
  release (`bun@1.4.5`); the lockfile is format v2.
- Optional desktop shell: Tauri 2 (`tauri` 2.13, `tauri-build` 2.8) plus the
  platform webview libraries
  (`webkit2gtk-4.1` and `rsvg2` on Linux). The browser client needs none of
  these. The Tauri crate has its own `Cargo.lock`, so its dependencies are
  fetched separately from the root workspace.
- Windows only: `scripts/dev-backend.mjs` launches
  `modern-rtx-server.exe` / `modern-rtx-dev-mock.exe` and is not portable. On
  Linux or macOS run the Cargo command directly:

  ```bash
  cargo run -p modern-rtx-server
  cargo run --features dev-mock -p modern-rtx-server --bin modern-rtx-dev-mock
  ```

## First install (network) and later offline use

The first dependency install needs network access; it uses public registries
only:

```bash
bun install --frozen-lockfile
cargo fetch --locked
```

After that, the mock and the test suites run without network access. The
repository does not ship a vendor directory or a warmed package cache.
Preconditions for a fully offline machine are therefore:

- a Cargo registry/cache populated by `cargo fetch --locked` (or a vendor
  directory plus a local `.cargo/config.toml`, which is ignored by Git), and
- a Bun cache populated with the exact `bun.lock` versions, for example by
  running `bun install --frozen-lockfile` once on a networked machine with the
  same Bun version and platform.

`bun.lock` points at `https://registry.npmjs.org/`. The root `Cargo.lock` and
`bun.lock` are checked in, and the Bun lockfile must be installed with
`bun install --frozen-lockfile`; this repository does
not claim that a frozen install was verified on an offline machine.

## Run the no-RTX mock

The mock needs `DATABASE_URL` naming the PostgreSQL database and the schema it
owns. Other local variables are optional overrides, documented in
[`.env.example`](../.env.example); copy it to `.env.local` if you need them.

```bash
# Safe placeholder; use your own local database and an empty schema the mock
# owns. This is distinct from the dedicated regression test URL.
export DATABASE_URL='postgres://user:password@localhost:5432/modern_rtx_dev'
cargo run --locked --offline -p modern-rtx-server --features dev-mock \
  --bin modern-rtx-dev-mock -- --bind 127.0.0.1:8791
```

In a second terminal:

```bash
VITE_DEMO_API_TARGET=http://127.0.0.1:8791 bun run dev
```

The Vite dev server binds `127.0.0.1:1420` by default and proxies `/health` and
`/v1` (including WebSocket) to the mock. The mock's default allowed origins are
`http://127.0.0.1:1420`, `http://localhost:1420`,
`http://127.0.0.1:11420`, `tauri://localhost` and `http://tauri.localhost`;
another port needs an explicit
`--allow-origin http://127.0.0.1:<port>`. Use `--port` only together with that
flag.

The mock stores its synthetic state in PostgreSQL, so it needs `DATABASE_URL`
and a schema of its own:

```bash
cargo run --locked --offline -p modern-rtx-server --features dev-mock \
  --bin modern-rtx-dev-mock -- --bind 127.0.0.1:8791 \
  --attachments-dir data/dev-mock-attachments
```

`--attachments-dir` overrides the attachment root (`MODERN_RTX_ATTACHMENTS_DIR`
or `data/attachments` are the fallbacks). The mock inspects the selected schema
read-only, claims a fresh schema with an ownership marker, accepts a schema
that already carries that exact marker for a restart, and refuses every other
schema without a single write. Never point the mock at the application's
schema.

## Run the real-server mode

Real-server mode is not the external mock and needs a reachable RTX server plus a
real RTX account:

```bash
cargo run -p modern-rtx-server
```

The client has no built-in RTX endpoint: real-server mode needs
`MODERN_RTX_HOST` in the client build (for example `rtx.example`), and
`MODERN_RTX_PORT` is optional and defaults to `8000`. Both are build-time
Vite configuration — export them in the shell that starts Vite or put them in
`apps/desktop/.env.local` — not server runtime variables and not editable login
controls, and without a valid bare host sign-in stays disabled. The GitHub
Windows client build reads the same names from repository Actions variables;
set them before packaging a real-server client. They are embedded in the
client bundle, not secrets. The server honours the RTX host and port
supplied at sign-in and stores them per account. The loopback API server binds `127.0.0.1:8787` by default; an explicit
non-loopback `--bind` is accepted for a deliberate remote setup, and the server
has no TLS of its own, so a TLS terminator belongs in front of it. The client
endpoint is configurable in the UI while no account is signed in: a remote
endpoint must be `https`, because a remote plaintext `http` endpoint is
refused. Sign-in is a real LOGIN, so use this mode only with an account you are
authorized to use.

The Windows developer helper rebuilds and restarts the backend while preserving
an isolated runtime root:

```powershell
bun run dev:backend -- --runtime-root "C:\path\to\isolated-dev-root"
```

It never logs in, sends messages or starts Vite. It is Windows-only.

## Tests and checks

Run both feature configurations; the mock code is compiled only with `dev-mock`.

```bash
cargo fmt --all -- --check
cargo test --workspace --locked --offline
cargo test --workspace --features modern-rtx-server/dev-mock --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo clippy --workspace --all-targets --features modern-rtx-server/dev-mock \
  --locked --offline -- -D warnings
```

Frontend:

```bash
bun run typecheck
bun run test
bun run build
bun run check:generated
```

`bun run test` is Vitest; `bun run build` is the Vite production build.
`bun run check:generated` re-exports the OpenAPI document and regenerates the
TypeScript types, then compares them with the committed artifacts. After an API
change, regenerate deliberately:

```bash
cargo run -p modern-rtx-server -- --export-openapi protocol/native-openapi.json
bun run generate:api
```

### Temporary verification policy

New integration, socket, browser or store scenarios are temporary verification:
run them when needed, then delete their scripts, fixtures and generated
artifacts before handoff. Retained unit tests must assert observable business
behavior, a meaningful boundary or error path, or a known regression. Do not
retain happy-path boilerplate or implementation-coupled mocks, and do not weaken
a failing assertion just to make a suite pass.

## Release packaging

The release workflow is `.github/workflows/release.yml`. It has five parts:
version validation, the normal verification gates against an ephemeral
PostgreSQL 18.7 database, a Linux musl server build, a Windows MSVC server build,
and a Windows Tauri client build. The release job downloads the three payloads,
writes `SHA256SUMS`, and publishes once. It runs only for a `v*` tag push; a
manual dispatch builds only.

All five manifests (root `Cargo.toml`, root `package.json`,
`apps/desktop/package.json`, `apps/desktop/src-tauri/Cargo.toml` and
`tauri.conf.json`) must carry the same stable version. A tag must match that
version apart from an optional leading `v`:

```bash
bun run release:check-version
bun run release:check-version --tag v0.1.0
```

The focused PostgreSQL regression target reads only
`MODERN_RTX_TEST_DATABASE_URL`; it never falls back to the runtime
`DATABASE_URL`. The named database must be a dedicated test database
(`modern_rtx_issue_<digits>`, `modern_rtx_task_<safe-id>`, or
`modern_rtx_ci_<run>_<attempt>`) with an ownership comment beginning
`Owned by modern-rtx`, or the regressions refuse it before creating any schema.
The workflow creates that database on the runner with a random, job-local
password, exposes PostgreSQL on loopback only, and never reuses stored generated
material.

The Linux musl build uses the pinned `cargo-zigbuild==0.24.1` and
`ziglang==0.17.1` tooling. To reproduce it locally:

```bash
rustup target add x86_64-unknown-linux-musl
uv tool run --from cargo-zigbuild==0.24.1 cargo-zigbuild zigbuild \
  --release --locked --target x86_64-unknown-linux-musl \
  -p modern-rtx-server --bin modern-rtx-server
```

Inspect the result with `file` and `readelf -l`: there must be no dynamic
interpreter, and the binary must run `--help` and `--export-openapi` without a
database. The Windows server target is `x86_64-pc-windows-msvc`.

The client build uses the existing `bun run desktop:build` path with the pinned
Bun release, invoked with `--target x86_64-pc-windows-msvc --bundles nsis -- --locked`
so the NSIS installer comes from the standalone target-specific bundle directory.
The Tauri bundle is active and targets NSIS only, so a client installer is
Windows-only. The icon source is
`apps/desktop/src-tauri/icons/messages-square.svg` (Lucide 1.84.0, ISC, explicit
blue stroke), converted with the native Tauri CLI icon command. The source SVG,
the generated `icons/icon.png` and `icons/icon.ico`, and the upstream
`icons/LICENSE` are tracked. The desktop bundle maps the unchanged root `LICENSE`
to `licenses/LICENSE` and the unchanged `icons/LICENSE` to
`licenses/LUCIDE-LICENSE`, so the project MIT notice and the Lucide ISC notice
both travel with the installer. The installer is unsigned and
has no updater, so SmartScreen may warn and the default WebView2 bootstrapper
needs network access at install time.

No GitHub mirror exists for this repository, so the workflow has not run on a
GitHub-hosted runner and no Windows-native build has been executed here. The
configuration, local musl build and smoke checks are the evidence this checkout
can provide.

## Troubleshooting

- **Origin rejected / 403**: the page origin must be exactly one of the allowed
  origins. Vite defaults to `http://127.0.0.1:1420`; a custom port needs
  `--allow-origin`. The API server itself never exposes CORS for arbitrary
  origins.
- **Remote endpoint refused in the client**: a remote endpoint must be `https`
  and must be spelled as one canonical origin. A remote plaintext `http`
  endpoint, an endpoint with credentials, a query, a fragment or a path is
  refused by design.
- **Connection refused**: both processes must be running. Check the mock bind
  (`127.0.0.1:8791`) and the Vite proxy target (`VITE_DEMO_API_TARGET`). The
  proxy refuses a non-loopback target.
- **Port already in use**: the mock defaults to `8791`, the real server to
  `8787`, and Vite to `1420` with `strictPort`. Stop the other process or choose
  a port and pass the matching origin flag.
- **Database refused**: the mock owns the schema named by the connection URL's
  search path. A fresh schema, or one carrying the exact `dev_mock_meta`
  ownership marker, is accepted; every other schema is refused. Do not point the
  mock at the application's schema.
- **Sign-in rejected in the mock**: only `dev-alice`, `dev-bob` and `dev-carol`
  with `dev-mock-sentinel` are accepted. Real credentials are deliberately
  refused.
- **No network on a new machine**: install dependencies first on a networked
  machine and carry the Cargo/Bun caches or vendor directory as described
  above. The runtime mock itself needs no RTX network; its PostgreSQL database
  must still be reachable.

## Related docs

- [`dev-mock.md`](dev-mock.md) — mock behavior, loopback protocol paths, faults
  and omissions.
- [`native-architecture.md`](native-architecture.md) — components and trust
  boundary.
- [`persistence.md`](persistence.md), [`image-storage.md`](image-storage.md) —
  store and attachment storage.
- [`../protocol/native-protocol.md`](../protocol/native-protocol.md) — native
  protocol v1.
