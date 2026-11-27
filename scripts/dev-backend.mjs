#!/usr/bin/env bun
// Rebuilds the modern-rtx backend with the default repo-root `target/` and
// restarts the copy this helper previously started. It never logs in, sends a
// message, captures traffic or starts Vite.
//
// The runtime root is preserved across restarts: the helper only writes a pid
// record and log files there. A `--database`/`--images-dir` pair is never
// deleted, so pointing it at an existing isolated dev root keeps that state.

import { spawn, spawnSync } from "node:child_process";
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve, basename } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const serverBinary = "modern-rtx-server.exe";
const mockBinary = "modern-rtx-dev-mock.exe";
const defaultServerBind = "127.0.0.1:8787";
const defaultMockBind = "127.0.0.1:8791";

const usage = `Usage: bun run dev:backend [options]

Rebuilds the modern-rtx backend with the default repo-root target/ and restarts
the copy this helper previously started. Existing SQLite/images are preserved.

Options:
  --runtime-root <dir>  Runtime root (default: data/dev-backend). Holds
                        state.sqlite, images/ and logs/ unless overridden.
  --database <path>     SQLite file (default: <runtime-root>/state.sqlite).
  --images-dir <path>   Image directory (default: <runtime-root>/images).
  --bind <addr>         Loopback bind (server default ${defaultServerBind}).
  --allow-origin <o>    Exact browser origin to allow; repeatable.
  --mock                Build/run the in-memory dev mock (${defaultMockBind}).
  --release             Build the release profile.
  --no-start            Build only; leave the backend stopped.
  -h, --help            Show this help.

Security/scope: loopback only; no login, message send, capture or RTX
credential is performed. Restarting drops any live RTX session, so the browser
must sign in again. Vite is left untouched.`;

function fail(message) {
  console.error(`dev-backend: ${message}`);
  process.exit(1);
}

function parseArgs(argv) {
  const options = {
    runtimeRoot: join(repoRoot, "data", "dev-backend"),
    database: null,
    imagesDir: null,
    bind: null,
    allowOrigins: [],
    mock: false,
    release: false,
    noStart: false,
  };
  const takeValue = (index, flag) => {
    const value = argv[index + 1];
    if (value === undefined || value.startsWith("--")) {
      fail(`${flag} requires a value`);
    }
    return value;
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    switch (arg) {
      case "--runtime-root":
        options.runtimeRoot = resolve(process.cwd(), takeValue(index, arg));
        index += 1;
        break;
      case "--database":
        options.database = resolve(process.cwd(), takeValue(index, arg));
        index += 1;
        break;
      case "--images-dir":
        options.imagesDir = resolve(process.cwd(), takeValue(index, arg));
        index += 1;
        break;
      case "--bind":
        options.bind = takeValue(index, arg);
        index += 1;
        break;
      case "--allow-origin":
        options.allowOrigins.push(takeValue(index, arg));
        index += 1;
        break;
      case "--mock":
        options.mock = true;
        break;
      case "--release":
        options.release = true;
        break;
      case "--no-start":
        options.noStart = true;
        break;
      case "-h":
      case "--help":
        console.log(usage);
        process.exit(0);
        break;
      default:
        fail(`unknown argument ${arg}\n\n${usage}`);
    }
  }
  if (options.mock && (options.database !== null || options.imagesDir !== null)) {
    fail("--mock keeps everything in memory; it does not accept --database or --images-dir");
  }
  return options;
}

const options = parseArgs(process.argv.slice(2));
const profile = options.release ? "release" : "debug";
const binary = options.mock ? mockBinary : serverBinary;
const expectedExe = join(repoRoot, "target", profile, binary);
const database = options.mock
  ? null
  : (options.database ?? join(options.runtimeRoot, "state.sqlite"));
const imagesDir = options.mock
  ? null
  : (options.imagesDir ?? join(options.runtimeRoot, "images"));
const logsDir = join(options.runtimeRoot, "logs");
const pidFile = join(options.runtimeRoot, "server.pid.json");

function normalized(value) {
  return value === null || value === undefined ? "" : resolve(value).toLowerCase();
}

// CIM serialises `CreationDate` as `/Date(<epoch milliseconds>)/`. Ownership is
// only ever claimed for a process whose creation time was read in that form.
const CREATION_DATE = /^\/Date\(-?\d+\)\/$/;

function validCreationDate(value) {
  return typeof value === "string" && CREATION_DATE.test(value);
}

function processIdentity(pid) {
  const script =
    `$p = Get-CimInstance Win32_Process -Filter "ProcessId = ${pid}"; ` +
    `if ($p) { $p | Select-Object ProcessId,ExecutablePath,CommandLine,CreationDate | ConvertTo-Json -Compress }`;
  const result = spawnSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    { encoding: "utf8", windowsHide: true },
  );
  if (result.status !== 0 || !result.stdout.trim()) {
    return null;
  }
  try {
    return JSON.parse(result.stdout);
  } catch {
    return null;
  }
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return "yes";
  } catch (error) {
    return error.code === "ESRCH" ? "no" : "unknown";
  }
}

function processesHolding(exe) {
  const escaped = exe.toLowerCase().replace(/'/g, "''");
  const script =
    `Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and ` +
    `([System.IO.Path]::GetFullPath($_.ExecutablePath)).ToLower() -eq '${escaped}' } | ` +
    `Select-Object ProcessId,ProcessName,ExecutablePath | ConvertTo-Json -Compress`;
  const result = spawnSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    { encoding: "utf8", windowsHide: true },
  );
  if (result.status !== 0 || !result.stdout.trim()) {
    return [];
  }
  try {
    const parsed = JSON.parse(result.stdout);
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    return [];
  }
}

function stopOwnBackend() {
  if (!existsSync(pidFile)) {
    return;
  }
  let record;
  try {
    record = JSON.parse(readFileSync(pidFile, "utf8"));
  } catch {
    fail(`refusing to continue: ${pidFile} is unreadable or not this helper's`);
  }
  const pid = record?.pid;
  if (!Number.isInteger(pid) || pid <= 1) {
    fail(`refusing to continue: ${pidFile} has no valid pid`);
  }
  if (alive(pid) === "no") {
    console.log(`dev-backend: removing stale pid record for ${pid}`);
    rmSync(pidFile, { force: true });
    return;
  }
  if (alive(pid) === "unknown") {
    fail(`refusing to signal pid ${pid}: its identity could not be confirmed`);
  }
  const identity = processIdentity(pid);
  if (!identity) {
    fail(`refusing to signal pid ${pid}: its identity could not be read`);
  }
  const liveExe = identity.ExecutablePath ?? "";
  const recordedExe = typeof record?.exe === "string" ? record.exe : "";
  const recordedName = basename(recordedExe).toLowerCase();
  if (recordedName !== serverBinary && recordedName !== mockBinary) {
    fail(`refusing to continue: ${pidFile} does not name this helper's backend`);
  }
  if (!recordedExe || normalized(liveExe) !== normalized(recordedExe)) {
    fail(
      `refusing to stop pid ${pid}: it now runs ${liveExe || "an unknown executable"}, ` +
        `not the recorded ${recordedExe || "binary"}; the pid may have been reused`,
    );
  }
  if (!validCreationDate(record?.createdAt)) {
    fail(
      `refusing to continue: ${pidFile} has no process creation time, so pid ${pid} ` +
        `cannot be proven to be the process this helper started`,
    );
  }
  if (String(identity.CreationDate ?? "") !== record.createdAt) {
    fail(
      `refusing to stop pid ${pid}: its creation time no longer matches the pid record, ` +
        `so the pid was reused`,
    );
  }
  console.log(`dev-backend: stopping own backend pid ${pid} (${recordedName})`);
  spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "inherit" });
  for (let attempt = 0; attempt < 50 && alive(pid) !== "no"; attempt += 1) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
  }
  if (alive(pid) !== "no") {
    fail(`own backend pid ${pid} did not stop; build skipped and backend left stopped`);
  }
  rmSync(pidFile, { force: true });
}

function build() {
  const cargoArgs = ["build", "-p", "modern-rtx-server", "--locked", "--offline"];
  if (options.mock) {
    cargoArgs.push("--features", "dev-mock", "--bin", "modern-rtx-dev-mock");
  }
  if (options.release) {
    cargoArgs.push("--release");
  }
  // Force the default repo-root target: an inherited CARGO_TARGET_DIR would
  // split the cache and hide the newly built binary from this helper.
  const env = { ...process.env };
  delete env.CARGO_TARGET_DIR;
  console.log(`dev-backend: cargo ${cargoArgs.join(" ")}`);
  const result = spawnSync("cargo", cargoArgs, {
    cwd: repoRoot,
    env,
    stdio: "inherit",
  });
  if (result.error) {
    fail(`could not run cargo (is it on PATH?): ${result.error.message}`);
  }
  if (result.status !== 0) {
    const holders = processesHolding(expectedExe);
    if (holders.length > 0) {
      const owners = holders.map((process) => `${process.ProcessId} (${process.ProcessName})`).join(", ");
      fail(
        `build failed; backend stays stopped. ${expectedExe} is held by ` +
          `process(es) ${owners} that this helper did not start, so it refuses to kill them; ` +
          `stop them manually and retry`,
      );
    }
    fail(`build failed; backend stays stopped (cargo exited ${result.status ?? "abnormally"})`);
  }
  if (!existsSync(expectedExe)) {
    fail(`build reported success but ${expectedExe} is missing; backend stays stopped`);
  }
}

function listeningPids(port) {
  const script =
    `Get-NetTCPConnection -State Listen -LocalPort ${port} -ErrorAction SilentlyContinue | ` +
    `Select-Object -ExpandProperty OwningProcess`;
  const result = spawnSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    { encoding: "utf8", windowsHide: true },
  );
  if (result.status !== 0 || !result.stdout.trim()) {
    return [];
  }
  return result.stdout
    .split(/\r?\n/)
    .map((value) => Number.parseInt(value.trim(), 10))
    .filter((value) => Number.isInteger(value));
}

function waitForReady(pid, bind, port, stdoutPath, stderrPath) {
  return (async () => {
    const deadline = Date.now() + 20_000;
    let lastError = "no health response";
    while (Date.now() < deadline) {
      const state = alive(pid);
      if (state === "no") {
        fail(
          `backend pid ${pid} exited before it became ready; it is not recorded as started. ` +
            `See ${stdoutPath} and ${stderrPath}`,
        );
      }
      if (state === "unknown") {
        fail(`backend pid ${pid} could not be inspected; it is not recorded as started`);
      }
      try {
        const response = await fetch(`http://${bind}/health`, {
          signal: AbortSignal.timeout(750),
        });
        if (response.ok) {
          const body = await response.json();
          if (body?.protocol_version !== undefined && listeningPids(port).includes(pid)) {
            return;
          }
          lastError =
            body?.protocol_version === undefined
              ? "health response has no protocol_version"
              : `port ${port} is held by another process`;
        } else {
          lastError = `health returned ${response.status}`;
        }
      } catch (error) {
        lastError = error?.message ?? String(error);
      }
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
    spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore" });
    fail(
      `backend pid ${pid} did not answer /health on ${bind} within 20s (${lastError}); ` +
        `it was stopped and is not recorded as started. See ${stdoutPath} and ${stderrPath}`,
    );
  })();
}

async function start() {
  mkdirSync(logsDir, { recursive: true });
  const stamp = new Date()
    .toISOString()
    .replace(/[:.]/g, "")
    .replace("T", "-")
    .replace("Z", "");
  const stdoutPath = join(logsDir, `server-${stamp}.out.log`);
  const stderrPath = join(logsDir, `server-${stamp}.err.log`);
  const args = [];
  const bind = options.bind ?? (options.mock ? defaultMockBind : defaultServerBind);
  const port = Number.parseInt(bind.slice(bind.lastIndexOf(":") + 1), 10);
  if (options.bind !== null) {
    args.push("--bind", options.bind);
  }
  if (!options.mock) {
    mkdirSync(dirname(database), { recursive: true });
    mkdirSync(imagesDir, { recursive: true });
    if (existsSync(database)) {
      console.log(`dev-backend: preserving existing database ${database}`);
    }
    args.push("--database", database, "--images-dir", imagesDir);
  }
  for (const origin of options.allowOrigins) {
    args.push("--allow-origin", origin);
  }

  const stdoutFd = openSync(stdoutPath, "a");
  const stderrFd = openSync(stderrPath, "a");
  let child;
  try {
    child = spawn(expectedExe, args, {
      cwd: repoRoot,
      detached: true,
      windowsHide: true,
      stdio: ["ignore", stdoutFd, stderrFd],
    });
  } finally {
    closeSync(stdoutFd);
    closeSync(stderrFd);
  }
  if (!child.pid) {
    fail("the backend process did not start");
  }
  child.unref();
  await waitForReady(child.pid, bind, port, stdoutPath, stderrPath);
  const identity = processIdentity(child.pid);
  const liveExe = identity?.ExecutablePath ?? "";
  if (!identity || normalized(liveExe) !== normalized(expectedExe)) {
    spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    fail(
      `backend pid ${child.pid} answered /health but is not ${expectedExe} ` +
        `(saw ${liveExe || "nothing"}); it was stopped and is not recorded as started`,
    );
  }
  if (!validCreationDate(identity.CreationDate)) {
    spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    fail(
      `backend pid ${child.pid} answered /health but its process creation time could not be ` +
        `read; it was stopped and is not recorded as started`,
    );
  }
  writeFileSync(
    pidFile,
    `${JSON.stringify(
      {
        pid: child.pid,
        exe: expectedExe,
        createdAt: identity.CreationDate,
        runtimeRoot: options.runtimeRoot,
        database,
        imagesDir,
        startedAt: new Date().toISOString(),
        args,
      },
      null,
      2,
    )}\n`,
  );
  console.log(`dev-backend: started pid ${child.pid} (${binary}, ${profile})`);
  console.log(`dev-backend: health http://${bind}/health`);
  console.log(`dev-backend: logs ${stdoutPath} and ${stderrPath}`);
  console.log(
    "dev-backend: Vite is untouched; a previous live RTX session is dropped, so sign in again",
  );
}

stopOwnBackend();
if (options.noStart) {
  build();
  console.log("dev-backend: build complete; --no-start leaves the backend stopped");
} else {
  build();
  await start();
}
