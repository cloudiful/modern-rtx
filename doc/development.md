# Development guide

This guide covers building, running and testing the repository as an external
developer. The no-RTX mock is the default development path; the real-server mode
is separate.

## Prerequisites

- Rust stable with Cargo. The workspace uses edition 2024 and resolver 3.
- Bun for the frontend workspace (a recent 1.x release; the lockfile is format
  v2).
- Optional desktop shell: Tauri 2 plus the platform webview libraries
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
bun install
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

`bun.lock` points at `https://registry.npmjs.org/`. The lockfile is checked in
and must be installed with `bun install --frozen-lockfile`; this repository does
not claim that a frozen install was verified on an offline machine.

## Run the no-RTX mock

The mock needs no environment variables. Optional local overrides are documented
in [`.env.example`](../.env.example); copy it to `.env.local` if you need them.

```bash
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

Persistence is optional:

```bash
cargo run --locked --offline -p modern-rtx-server --features dev-mock \
  --bin modern-rtx-dev-mock -- --bind 127.0.0.1:8791 --database dev-mock.db
```

`--images-dir` overrides the image directory and requires `--database`. The mock
writes an ownership marker into the database and refuses a file it did not
create. Keep the database, `images/` and `files/` together when copying state,
and never point the mock at a real server database.

## Run the real-server mode

Real-server mode is not the external mock and needs a reachable RTX server plus a
real RTX account:

```bash
cargo run -p modern-rtx-server
```

The client's fixed legacy endpoint is `10.1.0.2:8000`; it is not a user-editable
setting. The loopback API server binds `127.0.0.1:8787` by default. Sign-in is a
real LOGIN, so use this mode only with an account you are authorized to use.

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

## Troubleshooting

- **Origin rejected / 403**: the page origin must be exactly one of the allowed
  origins. Vite defaults to `http://127.0.0.1:1420`; a custom port needs
  `--allow-origin`. The API server itself never exposes CORS for arbitrary
  origins.
- **Connection refused**: both processes must be running. Check the mock bind
  (`127.0.0.1:8791`) and the Vite proxy target (`VITE_DEMO_API_TARGET`). The
  proxy refuses a non-loopback target.
- **Port already in use**: the mock defaults to `8791`, the real server to
  `8787`, and Vite to `1420` with `strictPort`. Stop the other process or choose
  a port and pass the matching origin flag.
- **Database refused**: the mock only opens an empty file or one carrying its
  own marker. Use a fresh path such as `dev-mock.db`; do not reuse a real server
  database.
- **Sign-in rejected in the mock**: only `dev-alice`, `dev-bob` and `dev-carol`
  with `dev-mock-sentinel` are accepted. Real credentials are deliberately
  refused.
- **No network on a new machine**: install dependencies first on a networked
  machine and carry the Cargo/Bun caches or vendor directory as described
  above. The runtime mock itself needs no network.

## Related docs

- [`dev-mock.md`](dev-mock.md) — mock behavior, loopback protocol paths, faults
  and omissions.
- [`native-architecture.md`](native-architecture.md) — components and trust
  boundary.
- [`persistence.md`](persistence.md), [`image-storage.md`](image-storage.md) —
  store and attachment storage.
- [`../protocol/native-protocol.md`](../protocol/native-protocol.md) — native
  protocol v1.
