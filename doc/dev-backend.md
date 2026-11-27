# Dev backend rebuild/restart helper

`bun run dev:backend` rebuilds the Rust backend incrementally and restarts the
copy it started before. It is a development convenience, not a process manager:
it never logs in, sends a message, captures traffic or touches Vite.

## Usage

```bash
# real LOGIN backend; runtime root defaults to data/dev-backend
bun run dev:backend

# point it at an existing isolated dev root (SQLite, images, logs)
bun run dev:backend -- --runtime-root "C:\path\to\isolated-dev-root"

# explicit database/images and a LAN page origin
bun run dev:backend -- \
  --runtime-root "C:\path\to\isolated-dev-root" \
  --database "C:\path\to\isolated-dev-root\state.sqlite" \
  --images-dir "C:\path\to\isolated-dev-root\images" \
  --allow-origin http://203.0.113.13:1420

# in-memory dev mock instead (no database, no RTX)
bun run dev:backend -- --mock

# build only; the previous backend stays stopped
bun run dev:backend -- --no-start --release
```

Run `bun run dev:backend -- --help` for every option. The server binds loopback
only; `--bind` exists for choosing a loopback port. Logs are written under
`<runtime-root>/logs/`.

## Build and cache

The helper runs `cargo build -p modern-rtx-server --locked --offline` from the
repository root and deletes any inherited `CARGO_TARGET_DIR` from the child
environment, so it always uses the default repository `target/` cache. It does
not clean anything. `--release` selects the release profile; `--mock` builds the
feature-gated `modern-rtx-dev-mock` binary and runs it in memory.

## Preservation

The runtime root is never deleted. For a real-login backend the helper derives
`<runtime-root>/state.sqlite` and `<runtime-root>/images/`, creates their parent
directories when missing, and leaves an existing database and image directory
untouched. It writes only logs and a pid record (`server.pid.json`) there. A
pre-existing `state.sqlite` (with its WAL) is the state the next browser sign-in
continues from.

## Ownership and failure behaviour

Before building, the helper stops only the backend recorded in its own pid
record, and it uses that record's own executable and runtime root rather than
the current invocation's, so changing `--release`/`--mock`, `--bind`,
`--runtime-root` or `--database` still replaces the previous backend. It refuses
a record that names another executable, a pid whose live executable differs from
the record, and any record without a readable process creation time or whose
live creation time differs from the recorded one (PID reuse); that process keeps
running. Ownership is only ever claimed for a process whose creation time was
read, so a record from an older helper version that lacks it is refused rather
than trusted.

A backend started outside the helper is not tracked. If it holds the binary and
makes the build fail, the helper reports the holding process(es) and refuses to
kill them; stop them manually and retry. On a build failure the backend stays
stopped: the helper never falls back to running the previous executable.
Nothing is killed by port.

After starting, the helper waits (up to 20 seconds) for `/health` to answer,
confirms that the listening port belongs to the child pid, and then confirms
that the pid still runs the built executable and that its creation time could be
read; only then does it write the pid record and report success. An early exit,
a bind failure or an unusable database is therefore a non-zero exit with the log
paths printed and no pid record, and another process answering on the port is
never mistaken for the child.

## RTX consequence

Restarting the backend drops its live RTX session. The helper does not log in,
so after a restart the browser must sign in again with the real RTX account and
password; any message send or capture remains an explicit user action.
