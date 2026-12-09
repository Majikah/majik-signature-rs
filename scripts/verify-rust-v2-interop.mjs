#!/usr/bin/env node
/**
 * Verify Rust-generated V2 artifacts with the exact packed TypeScript 2.0.0 CLI
 * created by scripts/generate-ts-v2-interop.mjs.
 *
 * Usage:
 *   node scripts/verify-rust-v2-interop.mjs --interop-dir ./target/ts-v2-interop --rust-output-dir ./target/rust-v2-interop
 */

import { spawnSync } from "node:child_process";
import { readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";

function option(name) {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function commandName(name) {
  return process.platform === "win32" ? `${name}.cmd` : name;
}

function run(name, args, cwd, env) {
  const result = spawnSync(commandName(name), args, {
    cwd,
    env,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
    shell: process.platform === "win32",
    windowsHide: true,
  });

  if (result.error || result.status !== 0) {
    // Do not emit stdout/stderr from crypto CLI commands into CI logs.
    throw new Error(
      `${name} ${args[0] ?? ""} failed (exit ${result.status ?? "unknown"}).`,
    );
  }
  return result.stdout;
}

function parseJsonOutput(output, label) {
  try {
    return JSON.parse(output);
  } catch {
    throw new Error(`${label} did not emit valid --json output.`);
  }
}

function assertSuccess(result, label) {
  if (!result || result.ok !== true) {
    throw new Error(`${label} reported an unsuccessful result.`);
  }
}

async function main() {
  const interopDir = resolve(option("--interop-dir") ?? process.env.MAJIK_TS_INTEROP_DIR ?? "");
  const rustOutputDir = resolve(option("--rust-output-dir") ?? process.env.RUST_TS_INTEROP_OUTPUT_DIR ?? "");
  if (!interopDir || !rustOutputDir || interopDir === process.cwd() || rustOutputDir === process.cwd()) {
    throw new Error("Provide --interop-dir and --rust-output-dir (or their environment variables).");
  }

  const metadata = JSON.parse(await readFile(join(interopDir, "metadata.json"), "utf8"));
  const tarballName = metadata.packedCli;
  if (typeof tarballName !== "string" || !tarballName.endsWith(".tgz")) {
    throw new Error("Interop metadata does not identify the packed TypeScript CLI.");
  }

  const tarball = join(interopDir, tarballName);
  const keyFile = join(interopDir, metadata.keyFile);
  const env = {
    ...process.env,
    MAJIK_KEY_PASSPHRASE: process.env.MAJIK_KEY_PASSPHRASE || "interop-test-only-passphrase",
  };

  const runMjksig = (args) => run(
    "npx",
    ["--yes", "--package", tarball, "--", "mjksig", ...args],
    interopDir,
    env,
  );

  const detachedVerify = parseJsonOutput(
    runMjksig([
      "verify",
      join(rustOutputDir, "rust-generated.txt"),
      "--detached",
      join(rustOutputDir, "rust-generated.mjksig"),
      "--key",
      keyFile,
      "--json",
    ]),
    "TypeScript verification of Rust MJKSIG",
  );
  assertSuccess(detachedVerify, "TypeScript verification of Rust MJKSIG");

  const mapVerify = parseJsonOutput(
    runMjksig([
      "verify",
      join(rustOutputDir, "rust-generated-map-input"),
      "--map",
      join(rustOutputDir, "rust-generated.mjksmap"),
      "--key",
      keyFile,
      "--json",
    ]),
    "TypeScript verification of Rust MJKSMAP",
  );
  assertSuccess(mapVerify, "TypeScript verification of Rust MJKSMAP");

  await Promise.all([
    writeFile(join(rustOutputDir, "typescript-cli-verify-rust-mjksig.json"), JSON.stringify(detachedVerify, null, 2) + "\n"),
    writeFile(join(rustOutputDir, "typescript-cli-verify-rust-mjksmap.json"), JSON.stringify(mapVerify, null, 2) + "\n"),
  ]);

  await rm(tarball, { force: true });

  process.stdout.write(JSON.stringify({
    ok: true,
    signatureSdkVersion: metadata.signatureSdkVersion,
    majikKeyVersion: metadata.majikKeyVersion,
    checks: [
      "TypeScript CLI verified Rust-generated V2 detached .mjksig with the same trusted Majik Key.",
      "TypeScript CLI verified Rust-generated V2 .mjksmap with the same trusted Majik Key.",
    ],
  }, null, 2) + "\n");
}

main().catch((error) => {
  process.stderr.write(`Reverse TypeScript interoperability verification failed: ${error.message}\n`);
  process.exitCode = 1;
});
