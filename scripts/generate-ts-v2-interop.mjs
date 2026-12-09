#!/usr/bin/env node
/**
 * Generate real TypeScript 2.0.0 V2 fixtures for the Rust interoperability tests.
 *
 * The key is created by the published Majik Key CLI (npx) and remains
 * passphrase-encrypted on disk. Signatures and MJKSMAP files are produced by
 * the TypeScript SDK's actual mjksig CLI, invoked through npx from a locally
 * packed build of the pinned TypeScript source checkout.
 *
 * Usage:
 *   node scripts/generate-ts-v2-interop.mjs --ts-sdk-dir ../majik-signature
 *   node scripts/generate-ts-v2-interop.mjs --ts-sdk-dir ../majik-signature --output-dir ./target/ts-v2-interop
 *
 * MAJIK_KEY_PASSPHRASE may be supplied by the caller. A test-only passphrase
 * is used when omitted; it must never be used for a real key.
 */

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const TEST_PASSPHRASE = "interop-test-only-passphrase";
const FIXED_TIMESTAMP = "2026-12-09T04:00:00.000Z";
const DEFAULT_KEY_CLI_VERSION = "1.3.0";

function readOption(name) {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function commandName(name) {
  return process.platform === "win32" ? `${name}.cmd` : name;
}

function run(name, args, options = {}) {
  const result = spawnSync(commandName(name), args, {
    cwd: options.cwd,
    env: options.env ?? process.env,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
    shell: process.platform === "win32",
    windowsHide: true,
  });

  if (result.error || result.status !== 0) {
    // Do not echo captured stderr: the Majik Key generator prints the recovery
    // phrase there. Keep CI failures useful without risking disclosure.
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

function assertCliSuccess(result, label) {
  if (!result || result.ok !== true) {
    throw new Error(`${label} reported an unsuccessful result.`);
  }
}

async function main() {
  const tsSdkDirInput = readOption("--ts-sdk-dir") ?? process.env.MAJIK_SIGNATURE_TS_DIR;
  if (!tsSdkDirInput) {
    throw new Error("Provide --ts-sdk-dir or MAJIK_SIGNATURE_TS_DIR for the TypeScript SDK checkout.");
  }

  const tsSdkDir = resolve(tsSdkDirInput);
  const packagePath = join(tsSdkDir, "package.json");
  if (!existsSync(packagePath)) {
    throw new Error(`TypeScript SDK package.json was not found in ${tsSdkDir}.`);
  }

  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  if (packageJson.name !== "@majikah/majik-signature" || packageJson.version !== "2.0.0") {
    throw new Error("The interoperability producer must be @majikah/majik-signature 2.0.0 source.");
  }

  const requestedOutput = readOption("--output-dir") ?? process.env.MAJIK_TS_INTEROP_DIR;
  const outputDir = requestedOutput
    ? resolve(requestedOutput)
    : await (async () => {
        const { mkdtemp } = await import("node:fs/promises");
        return mkdtemp(join(tmpdir(), "majik-ts-v2-interop-"));
      })();

  await mkdir(outputDir, { recursive: true });
  const keyPath = join(outputDir, "majik-key.json");
  const messagePath = join(outputDir, "typescript-message.txt");
  const detachedPath = join(outputDir, "typescript-message.mjksig");
  const mapInputDir = join(outputDir, "typescript-map-input");
  const mapPath = join(outputDir, "typescript-folder.mjksmap");

  const env = {
    ...process.env,
    MAJIK_KEY_PASSPHRASE: process.env.MAJIK_KEY_PASSPHRASE || TEST_PASSPHRASE,
  };

  // The SDK's package-lock pins Majik Key 1.3.0. Invoke the published Majik Key
  // CLI rather than constructing a key fixture through private library APIs.
  const generatedKeyOutput = run(
    "npx",
    [
      "--yes",
      "--package",
      `@majikah/majik-key@${DEFAULT_KEY_CLI_VERSION}`,
      "--",
      "majik-key",
      "generate",
      "--size",
      "12",
      "--skip-confirm",
      "--label",
      "typescript-v2-interop",
      "--output",
      keyPath,
      "--json",
    ],
    { cwd: outputDir, env },
  );
  const generatedKey = parseJsonOutput(generatedKeyOutput, "Majik Key generate");
  assertCliSuccess(generatedKey, "Majik Key generate");
  if (!existsSync(keyPath)) {
    throw new Error("Majik Key CLI did not write the requested encrypted JSON key file.");
  }

  const publicKeysOutput = run(
    "npx",
    [
      "--yes",
      "--package",
      `@majikah/majik-key@${DEFAULT_KEY_CLI_VERSION}`,
      "--",
      "majik-key",
      "keys",
      keyPath,
      "--json",
    ],
    { cwd: outputDir, env },
  );
  const publicKeys = parseJsonOutput(publicKeysOutput, "Majik Key keys");
  assertCliSuccess(publicKeys, "Majik Key keys");

  // Build and pack the exact TypeScript SDK checkout. Version 2.0.0 is the
  // source version under parity review and must not silently resolve to an
  // older published npm dist-tag.
  run("npm", ["ci", "--no-audit", "--no-fund"], { cwd: tsSdkDir, env });
  run("npm", ["run", "build"], { cwd: tsSdkDir, env });
  const packedOutput = run(
    "npm",
    ["pack", "--json", "--pack-destination", outputDir],
    { cwd: tsSdkDir, env },
  );
  const packed = parseJsonOutput(packedOutput, "npm pack");
  const tarballName = packed?.[0]?.filename;
  if (typeof tarballName !== "string") {
    throw new Error("npm pack did not return the TypeScript SDK tarball filename.");
  }
  const tarballPath = join(outputDir, tarballName);

  const runMjksig = (args) => run(
    "npx",
    ["--yes", "--package", tarballPath, "--", "mjksig", ...args],
    { cwd: outputDir, env },
  );

  const versionOutput = runMjksig(["--version"]).trim();
  if (versionOutput !== "2.0.0") {
    throw new Error(`Expected the packed TypeScript CLI to be 2.0.0, received ${versionOutput || "no version"}.`);
  }

  await writeFile(messagePath, "TypeScript 2.0.0 generated this V2 interoperability fixture.\n", "utf8");

  const signOutput = runMjksig([
    "sign",
    messagePath,
    "--key",
    keyPath,
    "--detached",
    "--output",
    detachedPath,
    "--timestamp",
    FIXED_TIMESTAMP,
    "--content-type",
    "text/plain",
    "--hash-algorithm",
    "hash:sha3-512",
    "--json",
  ]);
  assertCliSuccess(parseJsonOutput(signOutput, "mjksig sign"), "mjksig sign");

  const verifyOutput = runMjksig([
    "verify",
    messagePath,
    "--detached",
    detachedPath,
    "--key",
    keyPath,
    "--json",
  ]);
  const verified = parseJsonOutput(verifyOutput, "mjksig verify");
  assertCliSuccess(verified, "mjksig verify");

  await mkdir(mapInputDir, { recursive: true });
  await writeFile(join(mapInputDir, "alpha.txt"), "TypeScript MJKSMAP entry alpha.\n", "utf8");
  await writeFile(join(mapInputDir, "beta.txt"), "TypeScript MJKSMAP entry beta.\n", "utf8");

  const mapSignOutput = runMjksig([
    "sign",
    mapInputDir,
    "--key",
    keyPath,
    "--map",
    "--output",
    mapPath,
    "--timestamp",
    FIXED_TIMESTAMP,
    "--hash-algorithm",
    "hash:sha3-512",
    "--json",
  ]);
  assertCliSuccess(parseJsonOutput(mapSignOutput, "mjksig MJKSMAP sign"), "mjksig MJKSMAP sign");

  const mapVerifyOutput = runMjksig([
    "verify",
    mapInputDir,
    "--map",
    mapPath,
    "--key",
    keyPath,
    "--json",
  ]);
  const mapVerified = parseJsonOutput(mapVerifyOutput, "mjksig MJKSMAP verify");
  assertCliSuccess(mapVerified, "mjksig MJKSMAP verify");

  const envelopeModuleUrl = pathToFileURL(join(tsSdkDir, "dist/protocol/v2/envelope.js")).href;
  const mapModuleUrl = pathToFileURL(join(tsSdkDir, "dist/protocol/v2/mjksmap.js")).href;
  const { MajikSignatureEnvelopeV2 } = await import(envelopeModuleUrl);
  const { MajikSignatureMapV2 } = await import(mapModuleUrl);

  const envelopeBytes = new Uint8Array(await readFile(detachedPath));
  const envelope = await MajikSignatureEnvelopeV2.fromMJKSIG(envelopeBytes);
  const envelopeJson = envelope.toJSON();
  if (envelope.version !== 2 || envelopeJson.signatures.length !== 1) {
    throw new Error("TypeScript CLI did not produce the expected V2 detached envelope.");
  }
  const signatureJson = envelope.signatures[0].toJSON();

  const mapBytes = new Uint8Array(await readFile(mapPath));
  const manifest = await MajikSignatureMapV2.fromMJKSMAP(mapBytes);
  const manifestJson = manifest.toJSON();
  if (manifest.version !== 2 || manifest.size !== 2) {
    throw new Error("TypeScript CLI did not produce the expected two-entry V2 MJKSMAP.");
  }

  const signerId = signatureJson.signerId;
  if (generatedKey.fingerprint !== signerId) {
    throw new Error("Majik Key CLI fingerprint does not match the TypeScript signature signerId.");
  }

  const signerKeys = signatureJson.keys.map((entry) => {
    const publicEntry = publicKeys.keys?.find((candidate) => candidate.id === entry.id);
    if (!publicEntry?.publicKey) {
      throw new Error(`Majik Key CLI did not expose public key material for ${entry.id}.`);
    }
    return { id: entry.id, publicKey: publicEntry.publicKey };
  });

  const expectedSigner = { signerId, keys: signerKeys };

  await Promise.all([
    writeFile(join(outputDir, "typescript-envelope.json"), JSON.stringify(envelopeJson, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-signature.json"), JSON.stringify(signatureJson, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-mjksmap.json"), JSON.stringify(manifestJson, null, 2) + "\n"),
    writeFile(join(outputDir, "expected-signer.json"), JSON.stringify(expectedSigner, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-cli-sign.json"), JSON.stringify(verified, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-cli-map-verify.json"), JSON.stringify(mapVerified, null, 2) + "\n"),
    writeFile(join(outputDir, "metadata.json"), JSON.stringify({
      schemaVersion: 2,
      signatureSdk: packageJson.name,
      signatureSdkVersion: packageJson.version,
      signatureSdkCommit: process.env.MAJIK_SIGNATURE_TS_REF ?? "local-checkout",
      majikKeyPackage: "@majikah/majik-key",
      majikKeyVersion: DEFAULT_KEY_CLI_VERSION,
      signerId,
      keyFile: basename(keyPath),
      messageFile: basename(messagePath),
      detachedEnvelope: basename(detachedPath),
      mapInputDirectory: basename(mapInputDir),
      mapFile: basename(mapPath),
    }, null, 2) + "\n"),
  ]);

  // The packed SDK is only needed for npx execution. Avoid leaving an extra
  // tarball in fixture output, while retaining the encrypted key for Rust
  // to unlock and use in the reciprocal Rust -> TypeScript direction.
  await rm(tarballPath, { force: true });

  process.stdout.write(JSON.stringify({
    ok: true,
    signatureSdkVersion: packageJson.version,
    majikKeyVersion: DEFAULT_KEY_CLI_VERSION,
    outputDir,
    typescriptArtifacts: [
      "typescript-message.mjksig",
      "typescript-envelope.json",
      "typescript-signature.json",
      "typescript-folder.mjksmap",
      "typescript-mjksmap.json",
      "expected-signer.json",
    ],
    rustKeyFixture: "majik-key.json",
  }, null, 2) + "\n");
}

main().catch((error) => {
  process.stderr.write(`TypeScript interoperability fixture generation failed: ${error.message}\n`);
  process.exitCode = 1;
});
