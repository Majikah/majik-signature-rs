#!/usr/bin/env node
/**
 * Verify Rust-generated V2 artifacts with the exact packed TypeScript 2.0.1 CLI
 * created by scripts/generate-ts-v2-interop.mjs.
 *
 * Usage:
 *   node scripts/verify-rust-v2-interop.mjs --interop-dir ./target/ts-v2-interop --rust-output-dir ./target/rust-v2-interop
 */

import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

function option(name) {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

function commandName(name) {
  return process.platform === "win32" ? `${name}.cmd` : name;
}

function run(name, args, cwd, env, stage = `${name} ${args[0] ?? ""}`) {
  const result = spawnSync(commandName(name), args, {
    cwd,
    env,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
    shell: process.platform === "win32",
    windowsHide: true,
  });

  if (result.error || result.status !== 0) {
    const cause = result.error?.message ?? `exit ${result.status ?? "unknown"}`;
    const diagnostics = [result.stderr, result.stdout].filter(Boolean).join("\\n").trim().slice(-1600);
    throw new Error(
      `${stage} failed (${cause}).${diagnostics ? `\\n--- CLI diagnostics (last 1600 chars) ---\\n${diagnostics}` : ""}`,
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
  const tsSdkDirInput = option("--ts-sdk-dir") ?? process.env.MAJIK_SIGNATURE_TS_DIR;
  if (!interopDir || !rustOutputDir || !tsSdkDirInput || interopDir === process.cwd() || rustOutputDir === process.cwd()) {
    throw new Error("Provide --interop-dir, --rust-output-dir, and --ts-sdk-dir (or their environment variables).");
  }
  const tsSdkDir = resolve(tsSdkDirInput);
  const sessionModulePath = join(tsSdkDir, "dist/protocol/v2/session.js");
  const tsPackage = JSON.parse(await readFile(join(tsSdkDir, "package.json"), "utf8"));
  if (tsPackage.name !== "@majikah/majik-signature" || tsPackage.version !== "2.0.1") {
    throw new Error("Reverse session verification requires the pinned TypeScript SDK 2.0.1 checkout.");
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
  const requireFromTsSdk = createRequire(join(tsSdkDir, "package.json"));
  const nobleFalconPath = requireFromTsSdk.resolve("@noble/post-quantum/falcon.js");
  const { falcon512padded, falcon1024padded } = await import(pathToFileURL(nobleFalconPath).href);

  const runMjksig = (args) => run(
    "npx",
    ["--yes", "--package", tarball, "--", "mjksig", ...args],
    interopDir,
    env,
    `TypeScript mjksig ${args[0] ?? "command"}`,
  );

  const falconResults = [];
  for (const [variant, primitive, header] of [
    ["512", falcon512padded, 0x39],
    ["1024", falcon1024padded, 0x3a],
  ]) {
    const message = new Uint8Array(await readFile(join(interopDir, `typescript-falcon-${variant}-message.bin`)));
    const publicKey = new Uint8Array(await readFile(join(interopDir, `typescript-falcon-${variant}-public-key.bin`)));
    const rustSignature = new Uint8Array(
      await readFile(join(rustOutputDir, `rust-generated-falcon-${variant}-signature.bin`)),
    );
    if (rustSignature.length !== primitive.lengths.signature || rustSignature[0] !== header) {
      throw new Error(`Rust Falcon-${variant} signature did not use the expected fixed padded Round 3 encoding.`);
    }
    if (!primitive.verify(rustSignature, message, publicKey)) {
      throw new Error(`Noble rejected the Rust-generated Falcon-${variant} Round 3 signature.`);
    }
    falconResults.push({ variant, verified: true, signatureLength: rustSignature.length });
  }


  const nobleMlDsaPath = requireFromTsSdk.resolve("@noble/post-quantum/ml-dsa.js");
  const { ml_dsa44, ml_dsa65, ml_dsa87 } = await import(pathToFileURL(nobleMlDsaPath).href);
  const nobleSlhDsaPath = requireFromTsSdk.resolve("@noble/post-quantum/slh-dsa.js");
  const { slh_dsa_sha2_128s, slh_dsa_sha2_128f, slh_dsa_sha2_192s, slh_dsa_sha2_192f, slh_dsa_sha2_256s, slh_dsa_sha2_256f, slh_dsa_shake_128s, slh_dsa_shake_128f, slh_dsa_shake_192s, slh_dsa_shake_192f, slh_dsa_shake_256s, slh_dsa_shake_256f } = await import(pathToFileURL(nobleSlhDsaPath).href);
  const postQuantumResults = [];
  for (const [variant, primitive] of [
    ["ml-dsa-44", ml_dsa44],
    ["ml-dsa-65", ml_dsa65],
    ["ml-dsa-87", ml_dsa87],
    ["slh-dsa-sha2-128s", slh_dsa_sha2_128s],
    ["slh-dsa-sha2-128f", slh_dsa_sha2_128f],
    ["slh-dsa-sha2-192s", slh_dsa_sha2_192s],
    ["slh-dsa-sha2-192f", slh_dsa_sha2_192f],
    ["slh-dsa-sha2-256s", slh_dsa_sha2_256s],
    ["slh-dsa-sha2-256f", slh_dsa_sha2_256f],
    ["slh-dsa-shake-128s", slh_dsa_shake_128s],
    ["slh-dsa-shake-128f", slh_dsa_shake_128f],
    ["slh-dsa-shake-192s", slh_dsa_shake_192s],
    ["slh-dsa-shake-192f", slh_dsa_shake_192f],
    ["slh-dsa-shake-256s", slh_dsa_shake_256s],
    ["slh-dsa-shake-256f", slh_dsa_shake_256f],
  ]) {
    const message = new Uint8Array(await readFile(join(interopDir, `typescript-${variant}-message.bin`)));
    const publicKey = new Uint8Array(await readFile(join(interopDir, `typescript-${variant}-public-key.bin`)));
    const rustSignature = new Uint8Array(await readFile(join(rustOutputDir, `rust-generated-${variant}-signature.bin`)));
    if (!primitive.verify(rustSignature, message, publicKey)) {
      throw new Error(`Noble rejected the Rust-generated ${variant} signature.`);
    }
    postQuantumResults.push({ algorithm: variant, verified: true, signatureLength: rustSignature.length });
  }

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

  const embeddedVerify = parseJsonOutput(
    runMjksig([
      "verify",
      join(rustOutputDir, "rust-generated-embedded.txt"),
      "--key",
      keyFile,
      "--json",
    ]),
    "TypeScript verification of Rust embedded V2 file",
  );
  assertSuccess(embeddedVerify, "TypeScript verification of Rust embedded V2 file");

  const embeddedFormatChecks = [
    ["pdf", "rust-generated-embedded-pdf.pdf"],
    ["png", "rust-generated-embedded-png.png"],
    ["office", "rust-generated-embedded-office.docx"],
  ];
  const embeddedFormatResults = [];
  for (const [format, fileName] of embeddedFormatChecks) {
    const result = parseJsonOutput(
      runMjksig([
        "verify",
        join(rustOutputDir, fileName),
        "--key",
        keyFile,
        "--json",
      ]),
      `TypeScript verification of Rust embedded V2 ${format} file`,
    );
    assertSuccess(result, `TypeScript verification of Rust embedded V2 ${format} file`);
    embeddedFormatResults.push({ format, result });
  }

  const { MajikSignatureSessionV2 } = await import(pathToFileURL(sessionModulePath).href);
  const rustSessionContent = new Uint8Array(
    await readFile(join(rustOutputDir, "rust-generated-session.txt")),
  );
  const rustSessionSidecar = new Uint8Array(
    await readFile(join(rustOutputDir, "rust-generated-session.mjksig")),
  );
  const expectedSessionContexts = JSON.parse(
    await readFile(join(rustOutputDir, "rust-generated-session-contexts.json"), "utf8"),
  );
  const expectedSignerPublicKeys = JSON.parse(
    await readFile(join(rustOutputDir, "rust-generated-session-signers.json"), "utf8"),
  );
  const trustedTsaPublicKeys = JSON.parse(
    await readFile(join(rustOutputDir, "rust-generated-session-tsa-signer.json"), "utf8"),
  );
  const sessionVerification = await MajikSignatureSessionV2.verifyFile(
    rustSessionContent,
    rustSessionSidecar,
    {
      expectedSessionContexts,
      expectedSignerPublicKeys,
      mimeType: "text/plain",
      trustedTsaPublicKeys,
      requireTSA: true,
      requireTrustedTSA: true,
    },
  );
  if (!sessionVerification.valid) {
    throw new Error(
      `TypeScript SDK rejected the Rust-generated V2 SignRoom session: ${sessionVerification.reason ?? "unknown reason"}.`,
    );
  }
  if (
    sessionVerification.tsaResults.length !== 1 ||
    !sessionVerification.tsaResults.every((result) => result.present && result.valid && result.trusted)
  ) {
    throw new Error("TypeScript SDK did not validate the Rust-generated SignRoom TSA attestation as trusted.");
  }

  await Promise.all([
    writeFile(join(rustOutputDir, "typescript-cli-verify-rust-mjksig.json"), JSON.stringify(detachedVerify, null, 2) + "\n"),
    writeFile(join(rustOutputDir, "typescript-cli-verify-rust-mjksmap.json"), JSON.stringify(mapVerify, null, 2) + "\n"),
    writeFile(join(rustOutputDir, "typescript-cli-verify-rust-embedded.json"), JSON.stringify(embeddedVerify, null, 2) + "\n"),
    writeFile(join(rustOutputDir, "typescript-cli-verify-rust-embedded-formats.json"), JSON.stringify(embeddedFormatResults, null, 2) + "\n"),
    writeFile(join(rustOutputDir, "typescript-sdk-verify-rust-signroom.json"), JSON.stringify(sessionVerification, null, 2) + "\n"),
    writeFile(join(rustOutputDir, "typescript-sdk-verify-rust-falcon-round3.json"), JSON.stringify(falconResults, null, 2) + "\n"),
    writeFile(join(rustOutputDir, "typescript-sdk-verify-rust-post-quantum.json"), JSON.stringify(postQuantumResults, null, 2) + "\n"),
  ]);

  await rm(tarball, { force: true });

  process.stdout.write(JSON.stringify({
    ok: true,
    signatureSdkVersion: metadata.signatureSdkVersion,
    majikKeyVersion: metadata.majikKeyVersion,
    checks: [
      "TypeScript CLI verified Rust-generated V2 detached .mjksig with the same trusted Majik Key.",
      "TypeScript CLI verified Rust-generated V2 .mjksmap with the same trusted Majik Key.",
      "TypeScript CLI verified the Rust-generated V2 embedded file.",
      "TypeScript CLI verified Rust-generated embedded V2 PDF, PNG, and Office files.",
      "Rust verified TypeScript-generated embedded V2 PDF, PNG, and Office files.",
      "TypeScript SDK verified Rust-generated V2 SignRoom session and trusted signature-scoped TSA attestation.",
      "Noble verified Rust-generated Falcon-512 and Falcon-1024 padded Round 3 signatures with TypeScript-generated keys.",
      "Noble verified Rust-generated ML-DSA-44/65/87 and all twelve SLH-DSA SHA2/SHAKE signatures with TypeScript-generated keys.",
    ],
  }, null, 2) + "\n");
}

main().catch((error) => {
  process.stderr.write(`Reverse TypeScript interoperability verification failed: ${error.message}\n`);
  process.exitCode = 1;
});
