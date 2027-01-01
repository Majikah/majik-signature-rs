#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

if (!process.env.MAJIK_TS_SDK_DIR || !process.env.MAJIK_TS_V3_INTEROP_DIR) throw new Error("Interop directories are required.");
const root = resolve(process.env.MAJIK_TS_SDK_DIR);
const out = resolve(process.env.MAJIK_TS_V3_INTEROP_DIR);
const [{ MajikSignatureEnvelopeV3 }, { MajikSignatureRecordV3 }] = await Promise.all([
  import(pathToFileURL(join(root, "dist/protocol/v3/envelope.js")).href),
  import(pathToFileURL(join(root, "dist/protocol/v3/signature.js")).href),
]);
const [transport, envelopeCbor, recordCbor, content, signerJson] = await Promise.all([
  readFile(join(out, "rust-envelope.mjksig")), readFile(join(out, "rust-envelope.cbor")),
  readFile(join(out, "rust-record.cbor")), readFile(join(out, "rust-content.bin")),
  readFile(join(out, "rust-expected-signer.json"), "utf8"),
]);
const expected = JSON.parse(signerJson);
const fromTransport = await MajikSignatureEnvelopeV3.fromMJKSIG(new Uint8Array(transport));
const envelope = MajikSignatureEnvelopeV3.fromCBOR(new Uint8Array(envelopeCbor));
if (!Buffer.from(fromTransport.toCBOR()).equals(Buffer.from(envelopeCbor))) throw new Error("MJKSIG and CBOR envelope bytes differ.");
if (!Buffer.from(envelope.toCBOR()).equals(Buffer.from(envelopeCbor))) throw new Error("Envelope CBOR is not canonical.");
const record = MajikSignatureRecordV3.fromCBOR(new Uint8Array(recordCbor));
const recordResult = await MajikSignatureRecordV3.verify(new Uint8Array(content), record, expected);
if (!recordResult.valid) throw new Error("TypeScript rejected the Rust V3 record.");
const result = await envelope.verify({ content: new Uint8Array(content), expectedSigners: [expected], requireTrustedSigners: true });
if (!result.valid || !result.contentVerified || !result.cryptographicallyValid || !result.trusted) {
  throw new Error("TypeScript rejected the Rust V3 envelope: " + (result.reason ?? JSON.stringify(result)));
}
const tampered = Uint8Array.from(content); tampered[0] ^= 1;
const bad = await envelope.verify({ content: tampered, expectedSigners: [expected], requireTrustedSigners: true });
if (bad.valid) throw new Error("TypeScript accepted altered content.");
