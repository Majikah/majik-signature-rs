#!/usr/bin/env node
/**
 * Generate real TypeScript 2.0.2 V1 and V2 fixtures for the Rust interoperability tests.
 *
 * The key is created by the published Majik Key CLI (npx) and remains
 * passphrase-encrypted on disk. Signatures and MJKSMAP files are produced by
 * the exact published TypeScript SDK 2.0.2 package from the npm registry.
 * The package is installed separately for its public dist modules and packed
 * by exact version for reciprocal CLI verification.
 *
 * Usage:
 *   node scripts/generate-ts-v2-interop.mjs
 *   node scripts/generate-ts-v2-interop.mjs --output-dir ./target/ts-v2-interop
 *
 * MAJIK_KEY_PASSPHRASE may be supplied by the caller. A test-only passphrase
 * is used when omitted; it must never be used for a real key.
 */

import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const TEST_PASSPHRASE = "interop-test-only-passphrase";
const FIXED_TIMESTAMP = "2026-12-09T04:00:00.000Z";
const DEFAULT_KEY_CLI_VERSION = "1.3.0";
const SIGNATURE_SDK_PACKAGE = "@majikah/majik-signature";
const SIGNATURE_SDK_VERSION = "2.0.2";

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
    const stage = options.stage ?? `${name} ${args[0] ?? ""}`;
    const cause = result.error?.message ?? `exit ${result.status ?? "unknown"}`;
    // Never print the generator's stderr: it may contain the recovery phrase.
    if (options.redactOutput) {
      throw new Error(`${stage} failed (${cause}); command output was withheld because it may contain recovery material.`);
    }
    const diagnostics = [result.stderr, result.stdout]
      .filter(Boolean)
      .join("\n")
      .trim()
      .slice(-3000);
    throw new Error(
      `${stage} failed (${cause}).${diagnostics ? `\n--- command diagnostics (last 3000 chars) ---\n${diagnostics}` : ""}`,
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
  const requestedOutput = readOption("--output-dir") ?? process.env.MAJIK_TS_INTEROP_DIR;
  const outputDir = requestedOutput
    ? resolve(requestedOutput)
    : await (async () => {
        const { mkdtemp } = await import("node:fs/promises");
        return mkdtemp(join(tmpdir(), "majik-ts-v2-interop-"));
      })();

  await mkdir(outputDir, { recursive: true });
  const packageInstallRoot = join(outputDir, "_npm-sdk");
  await mkdir(packageInstallRoot, { recursive: true });
  run(
    "npm",
    ["install", "--prefix", packageInstallRoot, "--no-audit", "--no-fund", "--ignore-scripts", `${SIGNATURE_SDK_PACKAGE}@${SIGNATURE_SDK_VERSION}`],
    { cwd: outputDir, env: process.env, stage: `Install published ${SIGNATURE_SDK_PACKAGE}@${SIGNATURE_SDK_VERSION}` },
  );

  const tsSdkDir = join(packageInstallRoot, "node_modules", "@majikah", "majik-signature");
  const packagePath = join(tsSdkDir, "package.json");
  if (!existsSync(packagePath)) {
    throw new Error(`Published ${SIGNATURE_SDK_PACKAGE}@${SIGNATURE_SDK_VERSION} package was not installed at the expected path.`);
  }
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  if (packageJson.name !== SIGNATURE_SDK_PACKAGE || packageJson.version !== SIGNATURE_SDK_VERSION) {
    throw new Error(`Expected ${SIGNATURE_SDK_PACKAGE}@${SIGNATURE_SDK_VERSION}; received ${packageJson.name}@${packageJson.version}.`);
  }
  const keyPath = join(outputDir, "majik-key.json");
  const tsaKeyPath = join(outputDir, "majik-tsa-key.json");
  const messagePath = join(outputDir, "typescript-message.txt");
  const sessionFilePath = join(outputDir, "typescript-session.txt");
  const sessionSidecarPath = join(outputDir, "typescript-session.mjksig");
  const detachedPath = join(outputDir, "typescript-message.mjksig");
  const embeddedMessagePath = join(outputDir, "typescript-embedded-source.txt");
  const embeddedSignedPath = join(outputDir, "typescript-embedded-signed.txt");
  const formatFixtureDir = join(outputDir, "typescript-format-fixtures");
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
    { cwd: outputDir, env, stage: "Majik Key CLI generate", redactOutput: true },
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
    { cwd: outputDir, env, stage: "Majik Key CLI keys" },
  );
  const publicKeys = parseJsonOutput(publicKeysOutput, "Majik Key keys");
  assertCliSuccess(publicKeys, "Majik Key keys");

  // Create a separate TSA identity with the same public Majik Key CLI.
  const generatedTsaKeyOutput = run(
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
      "typescript-v2-interop-tsa",
      "--output",
      tsaKeyPath,
      "--json",
    ],
    { cwd: outputDir, env, stage: "Majik Key CLI TSA generate", redactOutput: true },
  );
  const generatedTsaKey = parseJsonOutput(generatedTsaKeyOutput, "Majik Key TSA generate");
  assertCliSuccess(generatedTsaKey, "Majik Key TSA generate");
  if (!existsSync(tsaKeyPath)) {
    throw new Error("Majik Key CLI did not write the requested encrypted TSA key file.");
  }

  const tsaPublicKeysOutput = run(
    "npx",
    [
      "--yes",
      "--package",
      `@majikah/majik-key@${DEFAULT_KEY_CLI_VERSION}`,
      "--",
      "majik-key",
      "keys",
      tsaKeyPath,
      "--json",
    ],
    { cwd: outputDir, env, stage: "Majik Key CLI TSA keys" },
  );
  const tsaPublicKeys = parseJsonOutput(tsaPublicKeysOutput, "Majik Key TSA keys");
  assertCliSuccess(tsaPublicKeys, "Majik Key TSA keys");

  // Load cryptographic primitives from the exact installed published npm
  // package dependency graph; do not build from a mutable source checkout.
  const requireFromTsSdk = createRequire(packagePath);
  const { zipSync, strToU8 } = requireFromTsSdk("fflate");
  const nobleFalconPath = requireFromTsSdk.resolve("@noble/post-quantum/falcon.js");
  const { falcon512padded, falcon1024padded } = await import(pathToFileURL(nobleFalconPath).href);
  const falconMessage = Buffer.from("Majik Signature Falcon Round 3 padded cross-language fixture.");
  const falconCases = [
    ["512", falcon512padded, new Uint8Array(48).fill(0x51)],
    ["1024", falcon1024padded, new Uint8Array(48).fill(0xa2)],
  ];
  for (const [variant, primitive, seed] of falconCases) {
    const { publicKey, secretKey } = primitive.keygen(seed);
    const signature = primitive.sign(falconMessage, secretKey);
    if (!primitive.verify(signature, falconMessage, publicKey)) {
      throw new Error(`Noble Falcon-${variant} generated a signature that did not verify locally.`);
    }
    if (signature.length !== primitive.lengths.signature) {
      throw new Error(`Noble Falcon-${variant} did not return its fixed padded signature length.`);
    }
    await Promise.all([
      writeFile(join(outputDir, `typescript-falcon-${variant}-message.bin`), falconMessage),
      writeFile(join(outputDir, `typescript-falcon-${variant}-public-key.bin`), publicKey),
      writeFile(join(outputDir, `typescript-falcon-${variant}-private-key.bin`), secretKey),
      writeFile(join(outputDir, `typescript-falcon-${variant}-signature.bin`), signature),
    ]);
  }

  // Exercise the same Noble post-quantum primitives registered by the TypeScript
  // SDK. Seeds are deterministic test-only material; private-key files are
  // deleted by the Rust interop test after each primitive has been exercised.
  const nobleMlDsaPath = requireFromTsSdk.resolve("@noble/post-quantum/ml-dsa.js");
  const { ml_dsa44, ml_dsa65, ml_dsa87 } = await import(pathToFileURL(nobleMlDsaPath).href);
  const nobleSlhDsaPath = requireFromTsSdk.resolve("@noble/post-quantum/slh-dsa.js");
  const { slh_dsa_sha2_128s, slh_dsa_sha2_128f, slh_dsa_sha2_192s, slh_dsa_sha2_192f, slh_dsa_sha2_256s, slh_dsa_sha2_256f, slh_dsa_shake_128s, slh_dsa_shake_128f, slh_dsa_shake_192s, slh_dsa_shake_192f, slh_dsa_shake_256s, slh_dsa_shake_256f } = await import(pathToFileURL(nobleSlhDsaPath).href);
  const pqMessage = Buffer.from("Majik Signature published npm ML-DSA and SLH-DSA compatibility fixture.");
  const pqCases = [
    ["ml-dsa-44", ml_dsa44, 0x44],
    ["ml-dsa-65", ml_dsa65, 0x65],
    ["ml-dsa-87", ml_dsa87, 0x87],
    ["slh-dsa-sha2-128s", slh_dsa_sha2_128s, 0x28],
    ["slh-dsa-sha2-128f", slh_dsa_sha2_128f, 0x29],
    ["slh-dsa-sha2-192s", slh_dsa_sha2_192s, 0x2a],
    ["slh-dsa-sha2-192f", slh_dsa_sha2_192f, 0x2b],
    ["slh-dsa-sha2-256s", slh_dsa_sha2_256s, 0x2c],
    ["slh-dsa-sha2-256f", slh_dsa_sha2_256f, 0x2d],
    ["slh-dsa-shake-128s", slh_dsa_shake_128s, 0x2e],
    ["slh-dsa-shake-128f", slh_dsa_shake_128f, 0x2f],
    ["slh-dsa-shake-192s", slh_dsa_shake_192s, 0x30],
    ["slh-dsa-shake-192f", slh_dsa_shake_192f, 0x31],
    ["slh-dsa-shake-256s", slh_dsa_shake_256s, 0x32],
    ["slh-dsa-shake-256f", slh_dsa_shake_256f, 0x33],
  ];
  for (const [algorithm, primitive, seedByte] of pqCases) {
    const seed = new Uint8Array(primitive.lengths.seed).fill(seedByte);
    const { publicKey, secretKey } = primitive.keygen(seed);
    const signature = primitive.sign(pqMessage, secretKey);
    if (!primitive.verify(signature, pqMessage, publicKey)) {
      throw new Error(`Noble ${algorithm} generated a signature that did not verify locally.`);
    }
    await Promise.all([
      writeFile(join(outputDir, `typescript-${algorithm}-message.bin`), pqMessage),
      writeFile(join(outputDir, `typescript-${algorithm}-public-key.bin`), publicKey),
      writeFile(join(outputDir, `typescript-${algorithm}-private-key.bin`), secretKey),
      writeFile(join(outputDir, `typescript-${algorithm}-signature.bin`), signature),
    ]);
  }

  const packedOutput = run(
    "npm",
    ["pack", "--json", "--pack-destination", outputDir, `${SIGNATURE_SDK_PACKAGE}@${SIGNATURE_SDK_VERSION}`],
    { cwd: outputDir, env, stage: `Pack published ${SIGNATURE_SDK_PACKAGE}@${SIGNATURE_SDK_VERSION}` },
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

  const cliVersionOutput = runMjksig(["--version"]).trim();
  if (cliVersionOutput !== packageJson.version) {
    throw new Error(
      `Expected the packed mjksig CLI to report ${packageJson.version}; received stdout=${JSON.stringify(cliVersionOutput)}.`,
    );
  }

  await writeFile(messagePath, "TypeScript 2.0.2 generated this V2 interoperability fixture.\n", "utf8");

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

  await writeFile(
    embeddedMessagePath,
    "TypeScript 2.0.2 embedded V2 file fixture for Rust interoperability.\\n",
    "utf8",
  );
  const embeddedSignOutput = runMjksig([
    "sign",
    embeddedMessagePath,
    "--key",
    keyPath,
    "--output",
    embeddedSignedPath,
    "--timestamp",
    FIXED_TIMESTAMP,
    "--content-type",
    "text/plain",
    "--hash-algorithm",
    "hash:sha3-512",
    "--json",
  ]);
  const embeddedSign = parseJsonOutput(embeddedSignOutput, "mjksig embedded sign");
  assertCliSuccess(embeddedSign, "mjksig embedded sign");

  const embeddedVerifyOutput = runMjksig([
    "verify",
    embeddedSignedPath,
    "--key",
    keyPath,
    "--json",
  ]);
  const embeddedVerified = parseJsonOutput(embeddedVerifyOutput, "mjksig embedded verify");
  assertCliSuccess(embeddedVerified, "mjksig embedded verify");

  // Exercise the actual format-specific handlers, not only the universal text
  // fallback. These small fixtures are structurally valid and deterministic.
  await mkdir(formatFixtureDir, { recursive: true });
  const pdfSourcePath = join(formatFixtureDir, "sample.pdf");
  const pngSourcePath = join(formatFixtureDir, "sample.png");
  const officeSourcePath = join(formatFixtureDir, "sample.docx");
  await writeFile(
    pdfSourcePath,
    "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
    "utf8",
  );
  await writeFile(
    pngSourcePath,
    Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==",
      "base64",
    ),
  );
  const officePackage = zipSync({
    "[Content_Types].xml": strToU8(
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
    ),
    "_rels/.rels": strToU8(
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
    ),
    "word/document.xml": strToU8(
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>TypeScript 2.0.2 Office interop sample.</w:t></w:r></w:p></w:body></w:document>',
    ),
  }, { level: 0 });
  await writeFile(officeSourcePath, officePackage);

  const formatFixtures = [
    {
      name: "pdf",
      sourcePath: pdfSourcePath,
      signedPath: join(outputDir, "typescript-embedded-pdf.pdf"),
      mimeType: "application/pdf",
    },
    {
      name: "png",
      sourcePath: pngSourcePath,
      signedPath: join(outputDir, "typescript-embedded-png.png"),
      mimeType: "image/png",
    },
    {
      name: "office",
      sourcePath: officeSourcePath,
      signedPath: join(outputDir, "typescript-embedded-office.docx"),
      mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    },
  ];

  for (const fixture of formatFixtures) {
    const formatSignOutput = runMjksig([
      "sign",
      fixture.sourcePath,
      "--key",
      keyPath,
      "--output",
      fixture.signedPath,
      "--timestamp",
      FIXED_TIMESTAMP,
      "--content-type",
      fixture.mimeType,
      "--hash-algorithm",
      "hash:sha3-512",
      "--json",
    ]);
    const formatSign = parseJsonOutput(formatSignOutput, `mjksig ${fixture.name} embedded sign`);
    assertCliSuccess(formatSign, `mjksig ${fixture.name} embedded sign`);

    const formatVerifyOutput = runMjksig([
      "verify",
      fixture.signedPath,
      "--key",
      keyPath,
      "--json",
    ]);
    const formatVerify = parseJsonOutput(formatVerifyOutput, `mjksig ${fixture.name} embedded verify`);
    assertCliSuccess(formatVerify, `mjksig ${fixture.name} embedded verify`);
  }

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
  const signatureModuleUrl = pathToFileURL(join(tsSdkDir, "dist/majik-signature.js")).href;
  // npm hoists dependencies to the install root; resolve through the
  // published SDK package rather than assuming a nested node_modules path.
  const keyModulePath = requireFromTsSdk.resolve("@majikah/majik-key");
  const keyModuleUrl = pathToFileURL(keyModulePath).href;
  const hashModuleUrl = pathToFileURL(join(tsSdkDir, "dist/core/hash/index.js")).href;
  const { MajikSignature } = await import(signatureModuleUrl);
  const { MajikKey, KeyId } = await import(keyModuleUrl);
  const { HASH_ALGORITHM_ID, MajikHash } = await import(hashModuleUrl);
  const cborModuleUrl = pathToFileURL(join(tsSdkDir, "dist/core/cbor/cbor.js")).href;
  const { encodeCBOR } = await import(cborModuleUrl);
  const v1SignatureModuleUrl = pathToFileURL(join(tsSdkDir, "dist/protocol/v1/signature.js")).href;
  const { MajikSignatureRecordV1 } = await import(v1SignatureModuleUrl);
  const v1EnvelopeModuleUrl = pathToFileURL(join(tsSdkDir, "dist/protocol/v1/envelope.js")).href;
  const { MajikSignatureEnvelope } = await import(v1EnvelopeModuleUrl);

  const hashContent = new TextEncoder().encode("Majik Signature cross-language hash value fixture.");
  const hashCases = [
    ["sha-256", HASH_ALGORITHM_ID.SHA_256],
    ["sha-384", HASH_ALGORITHM_ID.SHA_384],
    ["sha-512", HASH_ALGORITHM_ID.SHA_512],
    ["sha3-256", HASH_ALGORITHM_ID.SHA3_256],
    ["sha3-512", HASH_ALGORITHM_ID.SHA3_512],
  ];
  const typescriptHashJson = Object.fromEntries(
    hashCases.map(([name, algorithm]) => [
      name,
      MajikHash.digest(hashContent, algorithm).toJSON(),
    ]),
  );
  const typescriptHashHex = Object.fromEntries(
    hashCases.map(([name, algorithm]) => [
      name,
      MajikHash.digest(hashContent, algorithm).toHex(),
    ]),
  );
  const typescriptHashCbor = hashCases.map(([name, algorithm]) => [
    name,
    encodeCBOR(MajikHash.digest(hashContent, algorithm).toCBOR()),
  ]);

  // Pin the legacy V1 record wire formats to the same published package and
  // the same CLI-generated Majik Key used by the V2 fixture set.
  const v1Content = new TextEncoder().encode("TypeScript 2.0.2 V1 signature serialization fixture.");
  const v1SigningKey = MajikKey.fromJSON(await readFile(keyPath, "utf8"));
  await v1SigningKey.unlock(env.MAJIK_KEY_PASSPHRASE);
  const v1Record = await MajikSignatureRecordV1.sign(v1Content, v1SigningKey, {
    timestamp: FIXED_TIMESTAMP,
    contentType: "text/plain",
  });
  const v1RecordJson = v1Record.toJSON();
  const v1RecordCbor = v1Record.toCBOR();
  const v1RecordSerialized = v1Record.serialize();
  const v1PublicKeys = MajikSignatureRecordV1.publicKeysFromMajikKey(v1SigningKey);
  const v1Verification = MajikSignatureRecordV1.verify(v1Content, v1Record, v1PublicKeys);
  if (!v1Verification.valid) {
    throw new Error(`The published TypeScript V1 signature fixture did not verify: ${v1Verification.reason ?? "invalid signature"}.`);
  }
  const v1Envelope = MajikSignatureEnvelope.empty().withSignature(v1Record.toJSON());
  if (v1Envelope.version !== 1 || v1Envelope.signatures.length !== 1) {
    throw new Error("The published TypeScript V1 envelope fixture did not retain its single signature.");
  }
  const v1EnvelopeJson = v1Envelope.toJSON();
  const v1EnvelopeCbor = v1Envelope.toCBOR();
  const v1EnvelopeSerialized = v1Envelope.serialize();
  v1SigningKey.lock();

  const envelopeBytes = new Uint8Array(await readFile(detachedPath));
  const envelope = await MajikSignatureEnvelopeV2.fromMJKSIG(envelopeBytes);
  const envelopeJson = envelope.toJSON();
  if (envelope.version !== 2 || envelopeJson.signatures.length !== 1) {
    throw new Error("TypeScript CLI did not produce the expected V2 detached envelope.");
  }
  const signatureRecord = envelope.signatures[0];
  const signatureJson = signatureRecord.toJSON();
  const signatureCbor = signatureRecord.toCBOR();
  const signatureCompactJson = signatureRecord.toCompact();
  const signatureSerialized = signatureRecord.serialize();
  const envelopeCbor = envelope.toCBOR();
  const envelopeSerialized = envelope.serialize();

  const mapBytes = new Uint8Array(await readFile(mapPath));
  const manifest = await MajikSignatureMapV2.fromMJKSMAP(mapBytes);
  const manifestJson = manifest.toJSON();
  if (manifest.version !== 2 || manifest.size !== 2) {
    throw new Error("TypeScript CLI did not produce the expected two-entry V2 MJKSMAP.");
  }

  // Generate a SignRoom session signature and a separate TSA attestation via
  // the TypeScript SDK 2.0.2 APIs. Both private keys originate from the Majik
  // Key CLI and remain encrypted at rest.
  const sessionSigningKey = MajikKey.fromJSON(await readFile(keyPath, "utf8"));
  const sessionTsaKey = MajikKey.fromJSON(await readFile(tsaKeyPath, "utf8"));
  await sessionSigningKey.unlock(env.MAJIK_KEY_PASSPHRASE);
  await sessionTsaKey.unlock(env.MAJIK_KEY_PASSPHRASE);

  const sessionContent = "TypeScript 2.0.2 SignRoom session fixture with TSA attestation.\\n";
  const sessionPolicy = "immutable-typescript-v2-interop-policy";
  const sessionContext = {
    sessionId: "typescript-v2-interop-session",
    challengeId: "typescript-v2-interop-challenge",
    policyHash: createHash("sha256").update(sessionPolicy, "utf8").digest("base64"),
  };
  const sessionSigner = MajikSignature.expectedSignerFromKey(sessionSigningKey, [
    KeyId.ED25519,
    KeyId.ML_DSA_87,
  ]);
  const tsaSigner = MajikSignature.expectedSignerFromKey(sessionTsaKey, [
    KeyId.ED25519,
    KeyId.ML_DSA_87,
  ]);

  const sessionBase = await MajikSignature.signSessionFile(
    new Blob([sessionContent], { type: "text/plain" }),
    sessionSigningKey,
    {
      sessionContext,
      algorithms: [KeyId.ED25519, KeyId.ML_DSA_87],
      contentType: "text/plain",
      timestamp: FIXED_TIMESTAMP,
      mimeType: "text/plain",
    },
  );
  const tsaRequest = sessionBase.signature.buildTSARequestPayload(
    "signature",
    HASH_ALGORITHM_ID.SHA_512,
  );
  const tsaToken = await MajikSignature.signTSA(
    tsaRequest,
    sessionTsaKey,
    {
      id: "tsa.majikah.solutions",
      signerFingerprint: sessionTsaKey.fingerprint,
    },
    {
      timestamp: "2026-12-09T04:05:00.000Z",
      nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
      id: "typescript-v2-session-tsa-token",
      hashAlgorithm: HASH_ALGORITHM_ID.SHA_512,
    },
  );
  const attestedSessionSignature = await sessionBase.signature.withTSA(tsaToken, tsaSigner);
  const attestedSessionEnvelope = sessionBase.envelope.withSignature(attestedSessionSignature);
  const sessionSidecar = attestedSessionEnvelope.toMJKSIGBytes();

  const sessionExpectedContexts = {
    [sessionSigningKey.fingerprint]: sessionContext,
  };
  const sessionExpectedSigners = {
    [sessionSigningKey.fingerprint]: sessionSigner,
  };
  sessionSigningKey.lock();
  sessionTsaKey.lock();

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
    writeFile(join(outputDir, "typescript-signature.cbor"), signatureCbor),
    writeFile(join(outputDir, "typescript-signature-compact.json"), JSON.stringify(signatureCompactJson, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-signature-serialized.txt"), signatureSerialized, "utf8"),
    writeFile(join(outputDir, "typescript-hash-content.bin"), hashContent),
    writeFile(join(outputDir, "typescript-hashes.json"), JSON.stringify(typescriptHashJson, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-hashes-hex.json"), JSON.stringify(typescriptHashHex, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-v1-content.bin"), v1Content),
    writeFile(join(outputDir, "typescript-v1-signature.json"), JSON.stringify(v1RecordJson, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-v1-signature.cbor"), v1RecordCbor),
    writeFile(join(outputDir, "typescript-v1-signature-serialized.txt"), v1RecordSerialized, "utf8"),
    writeFile(join(outputDir, "typescript-v1-envelope.json"), JSON.stringify(v1EnvelopeJson, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-v1-envelope.cbor"), v1EnvelopeCbor),
    writeFile(join(outputDir, "typescript-v1-envelope-serialized.txt"), v1EnvelopeSerialized, "utf8"),
    ...typescriptHashCbor.map(([name, bytes]) =>
      writeFile(join(outputDir, `typescript-hash-${name}.cbor`), bytes),
    ),
    writeFile(join(outputDir, "typescript-envelope.cbor"), envelopeCbor),
    writeFile(join(outputDir, "typescript-envelope-serialized.txt"), envelopeSerialized, "utf8"),
    writeFile(join(outputDir, "typescript-mjksmap.json"), JSON.stringify(manifestJson, null, 2) + "\n"),
    writeFile(join(outputDir, "expected-signer.json"), JSON.stringify(expectedSigner, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-cli-sign.json"), JSON.stringify(verified, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-cli-embedded-sign.json"), JSON.stringify(embeddedSign, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-cli-embedded-verify.json"), JSON.stringify(embeddedVerified, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-cli-map-verify.json"), JSON.stringify(mapVerified, null, 2) + "\n"),
    writeFile(sessionFilePath, sessionContent, "utf8"),
    writeFile(sessionSidecarPath, sessionSidecar),
    writeFile(join(outputDir, "typescript-session-envelope.json"), JSON.stringify(attestedSessionEnvelope.toJSON(), null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-session-contexts.json"), JSON.stringify(sessionExpectedContexts, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-session-signers.json"), JSON.stringify(sessionExpectedSigners, null, 2) + "\n"),
    writeFile(join(outputDir, "typescript-session-tsa-signer.json"), JSON.stringify(tsaSigner, null, 2) + "\n"),
    writeFile(join(outputDir, "metadata.json"), JSON.stringify({
      schemaVersion: 2,
      signatureSdk: packageJson.name,
      signatureSdkVersion: packageJson.version,
      signatureSdkSource: "npm-registry",
      signatureSdkCommit: null,
      packageInstallPath: "_npm-sdk/node_modules/@majikah/majik-signature",
      majikKeyPackage: "@majikah/majik-key",
      majikKeyVersion: DEFAULT_KEY_CLI_VERSION,
      signerId,
      keyFile: basename(keyPath),
      messageFile: basename(messagePath),
      detachedEnvelope: basename(detachedPath),
      embeddedFile: basename(embeddedSignedPath),
      embeddedFormatFiles: formatFixtures.map((fixture) => basename(fixture.signedPath)),
      formatFixtureDirectory: basename(formatFixtureDir),
      mapInputDirectory: basename(mapInputDir),
      mapFile: basename(mapPath),
      packedCli: tarballName,
      tsaKeyFile: basename(tsaKeyPath),
      sessionFile: basename(sessionFilePath),
      sessionSidecar: basename(sessionSidecarPath),
      sessionContextMap: "typescript-session-contexts.json",
      sessionSignerMap: "typescript-session-signers.json",
      sessionTsaSigner: "typescript-session-tsa-signer.json",
    }, null, 2) + "\n"),
  ]);

  // Keep the packed CLI beside the generated fixtures. The reciprocal
  // verification script consumes the same exact 2.0.2 package tarball after
  // Rust emits its .mjksig and .mjksmap artifacts.

  process.stdout.write(JSON.stringify({
    ok: true,
    signatureSdkVersion: packageJson.version,
    majikKeyVersion: DEFAULT_KEY_CLI_VERSION,
    outputDir,
    typescriptArtifacts: [
      "typescript-message.mjksig",
      "typescript-embedded-signed.txt",
      "typescript-embedded-pdf.pdf",
      "typescript-embedded-png.png",
      "typescript-embedded-office.docx",
      "typescript-envelope.json",
      "typescript-envelope.cbor",
      "typescript-envelope-serialized.txt",
      "typescript-signature.json",
      "typescript-signature.cbor",
      "typescript-signature-compact.json",
      "typescript-signature-serialized.txt",
      "typescript-hash-content.bin",
      "typescript-hashes.json",
      "typescript-hashes-hex.json",
      "typescript-v1-content.bin",
      "typescript-v1-signature.json",
      "typescript-v1-signature.cbor",
      "typescript-v1-signature-serialized.txt",
      "typescript-v1-envelope.json",
      "typescript-v1-envelope.cbor",
      "typescript-v1-envelope-serialized.txt",
      "typescript-hash-sha-256.cbor",
      "typescript-hash-sha-384.cbor",
      "typescript-hash-sha-512.cbor",
      "typescript-hash-sha3-256.cbor",
      "typescript-hash-sha3-512.cbor",
      "typescript-folder.mjksmap",
      "typescript-mjksmap.json",
      "typescript-session.mjksig",
      "typescript-session-envelope.json",
      "typescript-session-contexts.json",
      "typescript-session-signers.json",
      "typescript-session-tsa-signer.json",
      "expected-signer.json",
    ],
    rustKeyFixture: "majik-key.json",
  }, null, 2) + "\n");
}

main().catch((error) => {
  process.stderr.write(`TypeScript interoperability fixture generation failed: ${error.message}\n`);
  process.exitCode = 1;
});
