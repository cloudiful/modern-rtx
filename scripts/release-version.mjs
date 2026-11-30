#!/usr/bin/env bun
// Release preflight: every tracked manifest must agree on one version, and a
// release tag (when supplied) must match it exactly apart from an optional
// leading "v". Uses Bun's native TOML and JSON parsers instead of a handrolled
// manifest reader.
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));

const manifests = [
  { path: "Cargo.toml", read: readCargoVersion },
  { path: "package.json", read: readJsonVersion },
  { path: "apps/desktop/package.json", read: readJsonVersion },
  { path: "apps/desktop/src-tauri/Cargo.toml", read: readCargoVersion },
  { path: "apps/desktop/src-tauri/tauri.conf.json", read: readJsonVersion },
];

function fail(message) {
  console.error(`release preflight failed: ${message}`);
  process.exit(1);
}

async function readCargoVersion(path) {
  const document = Bun.TOML.parse(await Bun.file(`${root}${path}`).text());
  return path.endsWith("src-tauri/Cargo.toml")
    ? document.package?.version
    : document.workspace?.package?.version;
}

async function readJsonVersion(path) {
  return (await Bun.file(`${root}${path}`).json()).version;
}

function tagArgument(argv) {
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === "--tag") {
      return argv[index + 1] ?? "";
    }
    if (argv[index].startsWith("--tag=")) {
      return argv[index].slice("--tag=".length);
    }
  }
  return process.env.RELEASE_TAG ?? "";
}

const versions = new Map();
for (const manifest of manifests) {
  const version = await manifest.read(manifest.path);
  if (typeof version !== "string" || version.trim() === "") {
    fail(`${manifest.path} has no version`);
  }
  versions.set(manifest.path, version.trim());
}

const distinct = new Set(versions.values());
if (distinct.size !== 1) {
  const details = [...versions].map(([path, version]) => `  ${path}: ${version}`).join("\n");
  fail(`manifest versions disagree:\n${details}`);
}
const version = [...distinct][0];
if (!/^\d+\.\d+\.\d+$/.test(version)) {
  fail(`version ${JSON.stringify(version)} is not a stable MAJOR.MINOR.PATCH value`);
}

const rawTag = tagArgument(process.argv.slice(2)).trim();
if (rawTag !== "") {
  const tag = rawTag.startsWith("v") ? rawTag.slice(1) : rawTag;
  if (!/^\d+\.\d+\.\d+$/.test(tag)) {
    fail(`tag ${JSON.stringify(rawTag)} is not vMAJOR.MINOR.PATCH`);
  }
  if (tag !== version) {
    fail(`tag ${JSON.stringify(rawTag)} does not match manifest version ${version}`);
  }
}

if (process.env.GITHUB_OUTPUT) {
  const { appendFileSync } = await import("node:fs");
  appendFileSync(process.env.GITHUB_OUTPUT, `version=${version}\n`);
}

console.log(
  `release version ${version} is consistent across ${versions.size} manifests` +
    (rawTag === "" ? "" : ` and tag ${rawTag}`),
);
