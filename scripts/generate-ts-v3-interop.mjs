#!/usr/bin/env node
import { createRequire } from "node:module";
import { mkdir, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

if (!process.env.MAJIK_TS_SDK_DIR || !process.env.MAJIK_TS_V3_INTEROP_DIR) throw new Error("Interop directories are required.");
const root = resolve(process.env.MAJIK_TS_SDK_DIR);
const out = resolve(process.env.MAJIK_TS_V3_INTEROP_DIR);
const require = createRequire(join(root, "package.json"));
const keyUrl = pathToFileURL(require.resolve("@majikah/majik-key")).href;
const [{ MajikKey, KeyId }, { HASH_ALGORITHM_ID }, { MajikSignatureRecordV3 }, { MajikSignatureEnvelopeV3 }] = await Promise.all([
  import(keyUrl), import(pathToFileURL(join(root, "dist/core/hash/index.js")).href),
  import(pathToFileURL(join(root, "dist/protocol/v3/signature.js")).href),
  import(pathToFileURL(join(root, "dist/protocol/v3/envelope.js")).href),
]);
const mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const passphrase = "MajikSignatureTypeScriptInteropPassphrase123!";
const label = "Majik Signature 3.0.1 cross-language fixture";
const content = Buffer.from("Majik Signature TypeScript 3.0.1 V3 cross-language fixture.");
const algorithms = [KeyId.ED25519, KeyId.ML_DSA_87];
await mkdir(out, { recursive: true });
const key = await MajikKey.create(mnemonic, passphrase, label);
const empty = MajikSignatureEnvelopeV3.empty(
  { signers: { mode: "open" }, algorithms: { mode: "issuer" } }, key.fingerprint, algorithms,
);
const policyHash = empty.createPolicyHash(HASH_ALGORITHM_ID.SHA_256);
const record = await MajikSignatureRecordV3.sign(content, key, {
  algorithms, hashAlgorithm: HASH_ALGORITHM_ID.SHA_256, contentType: "text/plain",
  timestamp: "2027-01-02T00:00:00.000Z", policyHash,
});
const envelope = empty.withSignature(record);
const expected = MajikSignatureRecordV3.expectedSignerFromKey(key, algorithms);
await Promise.all([
  writeFile(join(out, "content.bin"), content),
  writeFile(join(out, "typescript-record.json"), JSON.stringify(record.toJSON())),
  writeFile(join(out, "typescript-record.cbor"), record.toCBOR()),
  writeFile(join(out, "typescript-expected-signer.json"), JSON.stringify(expected)),
  writeFile(join(out, "typescript-envelope.cbor"), envelope.toCBOR()),
  writeFile(join(out, "typescript-envelope.mjksig"), envelope.toMJKSIGBytes()),
]);
