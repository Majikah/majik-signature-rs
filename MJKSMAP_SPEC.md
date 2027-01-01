# Majik Signature Map (`MJKSMAP`) Specification

[![Static Badge](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)


**Registered Media Type:** `application/vnd.majikah.mjksmap`
**Status:** Container version 2 (CBOR); logical V3 SDK manifests are available alongside historical V1/V2 manifest compatibility
**Manifest schemas:** V3 authenticated root envelope; V2 current legacy map model; V1 legacy compatibility
**Format:** Self-identifying binary container carrying a CBOR-native manifest
**Purpose:** Batch/folder/archive mapping of file paths to detached `MajikSignatureEnvelope` objects

---

## Current logical protocol V3

V3 MJKSMAP is a distinct authenticated manifest model available in the Rust and TypeScript SDKs. It is not the historical V1/V2 map schema described in the remaining sections of this document.

A V3 manifest contains a canonical creation timestamp, a sorted unique entry list, a SHA3-512 root digest, and an issuer-authenticated V3 root envelope. Each entry carries a normalized relative path, an algorithm-tagged digest of the exact file bytes, optional size/MIME metadata, and its own nested V3 file-signature envelope.

### V3 root commitment

The V3 root preimage is domain-separated by `majikah-mjksmap-manifest-v3:` and encodes version, timestamp, entry count, and canonical entries as deterministic CBOR. The root hash uses SHA3-512. The issuer signs this root payload with a V3 envelope and policy. A root digest detects changed manifest data; only verification of the root envelope against caller-trusted issuer keys authenticates the issuer's commitment.

### V3 path and resource validation

V3 rejects empty, oversized, control-containing, absolute/traversal, or non-canonical path segments and rejects duplicate paths after normalization. It applies configured entry, payload, path, and nested-envelope bounds. A valid manifest is not a filesystem sandbox; applications must enforce their own extraction, symlink, and storage containment policy.

### V3 verification outcomes

The SDK distinguishes:
1. deterministic-CBOR/schema and root-digest validation;
2. exact supplied-file path coverage, size, and content-digest verification;
3. root-envelope verification using caller-trusted issuer identity/policy; and
4. nested per-file envelope verification using caller-trusted signers.

Content-only `verify_files` does not authenticate the issuer. Use `verify_authenticated_files` or `verify_entry` with caller-trusted root/signer descriptors when issuer authenticity is required.

The Rust SDK exposes `MjksMapV3::create`, `from_json`, `from_cbor_bytes`, `to_cbor_bytes`, `verify_files`, `verify_authenticated_files`, `verify_entry`, and `resolve_entry`, together with bounded batch helpers in `protocol::v3::batch`. The Rust CLI currently keeps folder/MJKSMAP commands on V2; this is a CLI-surface difference, not a missing V3 SDK workflow.

## 1. Scope

`MJKSMAP` is the batch-oriented manifest format used by `MajikSignatureMap`.

A map stores one entry per signed file. Each entry contains:

- a normalized relative path;
- the SHA-256 hash of the file content represented by that entry; and
- a full `MajikSignatureEnvelope` containing one or more signer records and its associated envelope metadata.

`MJKSMAP` is a **structural container and lookup manifest**. It does not create, alter, or verify the cryptographic signatures inside its entries. Signature verification is performed by the normal `MajikSignature` APIs using the envelope stored for the matched entry.

The map may calculate per-file content hashes while resolving files by content. The current logical schema-v2 manifest also carries a SHA3-512 hash over a canonical representation of the complete manifest (including its ordered entries and entry count). This detects changes when checked against the retained hash, but it is not an issuer signature or an authenticated proof of origin.

---

## 2. Security Model

An `MJKSMAP` entry's embedded envelope cryptographically binds the signed file content through its `contentHash` and the signatures contained in that envelope.

However, the `MJKSMAP` container itself does **not** cryptographically authenticate its own manifest structure. Schema-v2 manifests include an unkeyed SHA3-512 integrity hash over the canonical manifest payload. A verifier can detect modification when the stored digest is compared with a trusted or previously retained digest. An attacker who can replace both the manifest and its unkeyed hash can recompute the digest, so this field does not authenticate the issuer or establish manifest provenance.

In particular, the map format alone does not cryptographically bind:

- the entry path to the signed content;
- the set of entries as a complete batch;
- the order of entries;
- the presence or absence of a particular entry; or
- the map file itself to a trusted issuer.

Changing an entry's `path`, removing an entry, or adding an unrelated entry does not by itself invalidate the cryptographic signatures stored inside the unchanged entry envelopes.

Applications that require authenticated manifest membership, path provenance, or proof that a batch is complete should authenticate the manifest itself separately (for example by signing an appropriate canonical manifest representation).

---

## 3. Design Properties

### 3.1 Path-keyed

Entries are logically keyed by normalized path rather than by content hash.

This allows multiple files with identical content to coexist in one map.

For example, both of the following are valid distinct entries:

```text
copies/a.txt
copies/b.txt
```

when both files have the same `contentHash`.

### 3.2 Content-hash indexed

Each entry also stores a SHA-256 content hash. The implementation maintains an in-memory secondary hash index so a file can be searched by content when its expected path is no longer present.

### 3.3 Immutable API model

`MajikSignatureMap` is intended to be immutable. Builder methods such as `withEntry()` and `withoutEntry()` return a new map instance rather than modifying the receiver.

### 3.4 Detached-envelope based

Every map entry stores a complete `MajikSignatureEnvelope`, making the map self-contained with respect to the per-file detached signature data.

---

## 4. Binary Container Format

An `.mjksmap` file contains a fixed 13-byte header followed by exactly one length-prefixed payload. The header version selects the payload encoding.

### 4.1 Layout

| Offset | Length | Description |
|---|---:|---|
| `0` | `MJKSMAP_MAGIC_LEN` | ASCII magic bytes `MJKSMAP` |
| `MJKSMAP_MAGIC_LEN` | `1` | Container version |
| `MJKSMAP_MAGIC_LEN + 1` | `1` | Reserved byte; must be `0x00` |
| `MJKSMAP_MAGIC_LEN + 2` | `4` | Payload length as unsigned big-endian 32-bit integer |
| `MJKSMAP_HEADER_LEN` | `payloadLen` | Version-selected payload bytes |

The header constants are unchanged across versions:

- Magic: ASCII `MJKSMAP`
- Magic length: `7` bytes
- Header length: `13` bytes
- Maximum payload length: `16 MiB`

### 4.2 Container versions

| Container version | Encoding | Read | Write |
|---|---|---|---|
| `0x01` | UTF-8 JSON manifest (legacy) | Yes | No |
| `0x02` | CBOR-native manifest (current) | Yes | **Yes — default** |

New `.mjksmap` files always use container version `0x02`. Version `0x01` exists only for backward compatibility with previously generated JSON containers.

The current algorithm-agile logical manifest schema is `2`. Readers also accept schema-v1 manifests from legacy JSON containers and earlier CBOR-v2 containers, then normalize them to the current runtime representation. The container version selects the payload encoding; it is independent of the logical manifest schema version.

### 4.3 Payload length and validation

The header records the exact number of payload bytes. Readers reject empty or oversized payloads, a declared length that exceeds the available buffer, and any trailing bytes after the declared payload.

Readers also require the reserved byte to be zero and require the payload to contain exactly one complete CBOR data item for version `0x02`. Version `0x01` is decoded as strict UTF-8 JSON.

### 4.4 Malformed binary input

Binary parsing fails with a serialization error when, among other cases:

- the input is too short to contain a complete header and non-empty payload;
- the magic bytes do not match `MJKSMAP`;
- the container version is unsupported;
- the reserved byte is nonzero;
- the payload length is invalid, oversized, truncated, or followed by trailing bytes;
- a v1 payload is not valid UTF-8 or JSON; or
- a v2 payload is malformed CBOR, contains more than one top-level data item, or does not match the MJKSMAP CBOR schema.

A v2 parsing failure is never retried as JSON.

## 5. Manifest Schema and CBOR Payload

The current algorithm-agile public object model is `MjksMapV2JSON` with logical schema version `2`. The legacy `MjksMapJSON` schema-v1 model remains readable and is normalized when imported through the V2 map API. The JSON API is retained for application interoperability; new binary writes from `MajikSignatureMapV2` use the CBOR-native schema-v2 representation.

### 5.1 Legacy logical manifest model (schema v1)

The root object has the following logical shape:

```json
{
  "version": 1,
  "createdAt": "2026-01-01T00:00:00.000Z",
  "entries": []
}
```

- `version` is the manifest schema version and must equal `1`.
- `createdAt` is a non-empty ISO 8601 timestamp.
- `entries` is an array of per-file entries; an empty array is valid.

`toJSON()` continues to return this JSON-compatible representation. In that public representation, binary values are represented by their existing Base64 or hexadecimal strings.

### 5.2 Current logical manifest model (schema v2)

The algorithm-agile V2 map model includes an integrity hash at the root:

```json
{
  "version": 2,
  "createdAt": "2026-01-01T00:00:00.000Z",
  "entries": [],
  "hash": {
    "alg": "hash:sha3-512",
    "hash": "lowercase-hex-encoded-64-byte-digest"
  }
}
```

The TypeScript model is:

```typescript
interface MjksMapV2HashPayload {
  version: 2;
  createdAt: string;
  entries: MjksMapEntryV2[];
  count: number;
}

interface MjksMapV2JSON {
  version: 2;
  createdAt: string;
  entries: MjksMapEntryV2[];
  hash: MajikHashJSON;
}
```

The hash preimage is the UTF-8 encoding of `JSON.stringify(canonicalPayload)`, where `canonicalPayload` is `MjksMapV2HashPayload` with these rules:

1. `version` is exactly `2`.
2. `createdAt` is the canonical ISO 8601 creation timestamp.
3. `entries` contains the validated, normalized entries in their stored array order. Array order is preserved.
4. `count` is derived from the manifest and must equal `entries.length`.
5. Every JSON object's property names, including nested entry and envelope objects, are sorted recursively in ascending lexical order before stringification. This ordering is locale-independent.
6. The root `hash` property is excluded from the preimage to avoid a circular commitment.

The digest algorithm is SHA3-512 (`hash:sha3-512`). The public JSON form uses the canonical `MajikHashJSON` representation: a namespaced algorithm ID and a 128-character lowercase hexadecimal digest. The hash is recomputed after structural validation; a supplied hash using another algorithm or a digest that does not match the canonical payload is rejected.

For compatibility, a schema-v2 object written before this hash field existed may be read without `hash`. Such an import is normalized in memory by computing the current hash, and every subsequent `toJSON()` or binary write includes it. This compatibility path cannot retroactively prove the integrity of the original hash-less object.

### 5.3 CBOR-native representation (container v2)

The schema-v2 payload is one standard CBOR map. It is converted through the shared CBOR wire adapters used by `MJKSIG`; it is **not** a generic CBOR encoding of the JSON object.

Binary data is represented as CBOR byte strings (`byte string` major type), rather than Base64/hex text. This includes:

- the manifest SHA3-512 `hash` digest (64 raw bytes; its algorithm ID remains CBOR text);
- each entry's algorithm-tagged `contentHash` digest (the byte length is determined by its declared algorithm);
- envelope signer IDs and public keys;
- per-signer content hashes and Ed25519 / ML-DSA signatures;
- allowlist hashes and signer IDs;
- seal hashes and sealer IDs;
- TSA digest values, nonces, and TSA signer fingerprints;
- revision-chain and session-context hashes; and
- chain-anchor digest values.

Text fields such as paths, timestamps, MIME types, identifiers, transaction signatures, and hash algorithm IDs remain CBOR text strings. File sizes and the derived entry count remain CBOR unsigned integers. Optional fields remain omitted when absent.

The root `hash` field in the CBOR map is the same SHA3-512 commitment as the JSON model, represented by the shared `MajikHash` CBOR mapping. The hash is computed from the canonical JSON logical payload described in §5.2, not from the serialized CBOR bytes.

The envelope uses the exact same CBOR-native field mapping as the standalone `MJKSIG` / `MajikSignatureEnvelope` adapter. A consumer must decode the binary fields to the existing JSON model before using the ordinary envelope APIs.

### 5.4 Why the binary mapping matters

Base64 expands binary data to approximately four-thirds of its original byte length. A CBOR byte string stores the underlying bytes directly, avoiding that textual expansion for hashes, public keys, signatures, and other binary envelope fields. CBOR does not compress the manifest; the size reduction comes from using binary fields instead of Base64 or hex encodings.

### 5.5 Backward compatibility

A reader selects the parser strictly from the container header:

- version `0x01`: parse the UTF-8 JSON payload and validate legacy manifest schema `1`;
- version `0x02`: decode one CBOR data item and validate the logical schema. Schema `2` validates its SHA3-512 manifest hash; schema `1` is accepted as a legacy map and normalized by the V2 runtime.

The V2 JSON model returns schema `2` and includes the root `hash`. Legacy schema-v1 JSON integrations remain supported through the V1 API and the explicit migration path.

## 6. Entry Structure

Each map entry has the following shape:

```json
{
  "path": "docs/report.pdf",
  "contentHash": "base64-sha256-digest",
  "envelope": {
    "version": 1,
    "signatures": []
  }
}
```

### 6.1 `path`

Type: `string`

Required: non-empty after trimming.

The implementation normalizes the path before storing it on the `MajikSignatureMap` instance.

Normalization is described in Section 7.

### 6.2 `contentHash`

Type: `string`

Required: non-empty after trimming.

The intended value is the Base64 representation of the SHA-256 digest of the file bytes represented by the entry.

In the public JSON model this is a canonical Base64-encoded 32-byte SHA-256 digest. In the v2 CBOR payload the same digest is a raw 32-byte byte string.

### 6.3 `envelope`

Type: object

Required: yes.

The value must be accepted by:

```ts
MajikSignatureEnvelope.fromJSON(entry.envelope)
```

so validation of the envelope structure is delegated to the existing envelope implementation rather than duplicated by `MajikSignatureMap`.

The envelope therefore retains the normal `Majik Signature` capabilities supported by the current envelope model, including multi-signature records and any supported allowlist, seal, timestamp, revision, or chain-anchor metadata.

---

### 6.4 Algorithm-agile V2 entry structure

The current V2 runtime uses the following entry model:

```typescript
interface MjksMapEntryV2 {
  path: string;
  contentHash: HashEntry;
  size?: number;
  mimeType?: string;
  envelope: MultiSigEnvelopeV2JSON;
}
```

`contentHash` is the canonical algorithm-tagged `MajikHashJSON` form (namespaced `alg` plus lowercase hexadecimal digest). The digest length is validated against the selected registered hash algorithm. The nested envelope uses the V2 policy and signer-record model defined by the MJKSIG protocol; it is not converted to a legacy V1 envelope during V2 serialization.

The root `hash` commits to every normalized entry object, including its path, content hash, optional size and MIME type, and complete nested envelope. The `count` member exists only in the hash preimage and is derived from `entries.length`; it is not an additional root JSON or CBOR field.


## 7. Path Normalization

The implementation applies the following normalization to paths before storing and looking them up as map keys:

1. Replace backslashes (`\\`) with forward slashes (`/`).
2. Trim leading and trailing whitespace from the complete path string.
3. Remove a Windows drive-letter prefix such as `C:` or `D:`.
4. Remove leading `/` characters.

Trimming uses the exact ECMAScript `String.prototype.trim()` whitespace and line-terminator set in both implementations. Rust mirrors this set explicitly rather than using its native Unicode whitespace classification. In particular, U+FEFF is trimmed while U+0085 is not. This rule applies to both MJKSMAP path normalization and SignRoom `sessionId`/`challengeId` validation; interior whitespace is preserved.

Examples:

| Input | Normalized path |
|---|---|
| `docs\\report.pdf` | `docs/report.pdf` |
| `C:\\Users\\Alice\\report.pdf` | `Users/Alice/report.pdf` |
| `/docs/report.pdf` | `docs/report.pdf` |
| `  docs/report.pdf  ` | `docs/report.pdf` |

### 7.1 Additional path acceptance and safety rules

Before an entry is accepted, both implementations enforce the following:

- The original input path must be a non-empty string.
- The original input string is limited to **4,096 UTF-16 code units before normalization**.
- NUL and other C0 control characters (`U+0000–U+001F`), DEL (`U+007F`), bidirectional override controls (`U+202A–U+202E`), and bidirectional isolate controls (`U+2066–U+2069`) are rejected.
- After the normalization in Section 7, an empty path and any path containing a segment exactly equal to `..` are rejected.
- Duplicate paths after normalization are rejected.

The implementation does not resolve `.` segments, collapse repeated internal separators, apply Unicode NFC/NFD normalization, resolve symbolic links, or check filesystem-specific case/alias rules. It strips leading slashes and a leading drive-letter prefix; this creates a logical relative map key but is **not** a filesystem sandbox or archive-extraction policy. Applications handling untrusted archives must still enforce root containment and platform-specific path rules before writing files.

The map index compares normalized path strings exactly and is case-sensitive.

### 7.2 Case sensitivity

Both implementations compare normalized path strings exactly (TypeScript `Map`, Rust `HashMap`). No case-folding is performed.

Therefore, path keys are case-sensitive at the map layer:

```text
Foo.txt
foo.txt
```

are distinct strings.

---

## 8. Duplicate Paths

Both implementations normalize every supplied path using Section 7 before checking uniqueness. Two distinct input strings that normalize to the same logical path are therefore rejected during JSON parsing/validation; they are not silently collapsed by the constructor.

`withEntry()` is an immutable builder that replaces an existing entry with the same normalized path rather than creating a duplicate. The uniqueness rule is identical for JSON input and builder-created entries.

---

## 9. File Resolution

`MajikSignatureMap` provides several levels of lookup.

### 9.1 Direct path lookup

```ts
map.getEntry(path)
```

returns the entry associated with the normalized path, without reading file contents or recomputing the hash.

### 9.2 Path + content integrity check

```ts
await map.findEntry(path, file)
```

performs the following:

1. Normalize the supplied path.
2. Look up the corresponding entry.
3. Read the file bytes.
4. Compute SHA-256.
5. Encode the digest as Base64.
6. Compare it with `entry.contentHash`.

The result distinguishes:

- no entry at the supplied path; and
- an existing entry whose content hash matches or does not match.

The method does not itself perform signature verification.

### 9.3 Content-hash lookup

```ts
await map.findEntriesByHash(file)
```

hashes the supplied file and returns **all** entries having the same stored `contentHash`.

This intentionally returns an array because duplicate-content entries are valid.

### 9.4 Relocation-tolerant resolution

```ts
await map.resolveEntry(path, file)
```

uses the following order:

1. Try the normalized path.
2. If an entry exists there, recompute the file hash.
3. If the hash matches, return `path_match`.
4. If the hash does not match, return `path_tampered`.
5. If there is no direct-path entry, hash the file and search by content hash.
6. If at least one content-hash match exists, return `relocated`.
7. Otherwise return `not_found`.

The current result type is effectively:

```ts
type MjksMapResolveResult =
  | { status: "path_match"; entry: MjksMapEntry }
  | { status: "path_tampered"; entry: MjksMapEntry }
  | { status: "relocated"; entry: MjksMapEntry; originalPath: string }
  | { status: "not_found" };
```

### 9.5 Duplicate-content relocation ambiguity

When a content-hash fallback finds multiple entries, the current implementation returns the **first** matching entry and exposes its `path` as `originalPath`.

This means content-only relocation is not inherently one-to-one when duplicate files share the same hash.

Applications requiring unambiguous whole-batch reconstruction should use the full set returned by `findEntriesByHash()` and perform their own batch-level matching policy.

---

## 10. Cryptographic Verification

For a schema-v2 manifest, parse through `MajikSignatureMapV2.fromJSON()` or `MajikSignatureMapV2.fromMJKSMAP()` first. The parser recomputes and checks the SHA3-512 root hash before exposing the normalized map. When a separately retained or trusted manifest digest is available, compare it with `map.hash` to detect replacement of the complete manifest. The in-document hash alone is not an authenticity proof: an attacker able to replace the map can also recompute its unkeyed hash.



`MajikSignatureMap` itself does not verify `Ed25519`, `ML-DSA-87`, TSA records, seals, or chain anchors.

After an entry has been resolved, callers should use the corresponding envelope with the normal `MajikSignature` verification APIs.

For example, the batch verification API uses the map to locate the correct entry, then delegates the cryptographic check to the signature layer.

Conceptually:

```text
MJKSMAP
  │
  ├── path ──────────────► locate file entry
  │
  ├── contentHash ───────► verify content identity
  │
  └── envelope ──────────► MajikSignature verification
```

The map therefore acts as a manifest/index rather than as another cryptographic protocol.

---

## 11. Envelope Equivalence with `MJKSIG`

The `envelope` field uses the same JSON envelope model as the standalone detached signature container (`MJKSIG`).

That means a map entry can be treated as a detached multi-signature envelope and converted with the same envelope APIs used elsewhere in the library.

For example:

```ts
const envelope = map.getEnvelope("docs/report.pdf");
```

returns a `MajikSignatureEnvelope` instance, or `null` when the path has no map entry.

The map does not alter the envelope's internal cryptographic semantics. V1 entries retain their legacy V1 envelope shape; V2 entries carry the algorithm-agile `MultiSigEnvelopeV2JSON` shape and are validated by `MajikSignatureEnvelopeV2`. Both envelope implementations expose the shared `EnvelopeHandler` inspection contract, including the policy-derived `allowedSigningAlgorithms` property.

---

## 12. Immutable Builder API

### `MajikSignatureMap.empty()`

The legacy `MajikSignatureMap.empty()` API creates logical schema version 1. The algorithm-agile `MajikSignatureMapV2.empty()` API creates logical schema version 2 with an empty `entries` array and a computed SHA3-512 `hash`. Both use the standard container-v2 CBOR encoding for new binary output.

### `withEntry(entry)`

Returns a new map containing the supplied entry.

The entry path is normalized before storage. If an existing stored entry has the same normalized path, that entry is replaced.

The receiver is not modified.

### `withoutEntry(path)`

Returns a new map with entries matching the normalized path removed.

The receiver is not modified.

---

## 13. Serialization APIs

### JSON

```ts
map.toJSON()
MajikSignatureMap.fromJSON(json)
```

`fromJSON()` accepts either:

- a `MjksMapJSON` object; or
- a JSON string.

The V2 parser validates the entry structures and recomputes the root SHA3-512 hash before constructing the map. A mismatching supplied hash is rejected. The explicit pre-hash schema-v2 compatibility path recomputes the hash for older inputs that do not contain one.

### Base64

Unlike `MajikSignature` and `MajikSignatureEnvelope`, `MajikSignatureMap` does not currently define a dedicated `serialize()` / `deserialize()` Base64 API. Its portable serialized representations are its JSON form and the `.mjksmap` binary container.

### Binary

```ts
map.toMJKSMAPBytes()
map.toMJKSMAP()
MajikSignatureMap.fromMJKSMAP(input)
```

`toMJKSMAPBytes()` returns a `Uint8Array`.

`toMJKSMAP()` returns a `Blob` using the configured `MJKSMAP_MEDIA_TYPE`.

`fromMJKSMAP()` accepts either a `Blob` or a `Uint8Array` and returns a `Promise<MajikSignatureMap>`.

---

## 14. Type-agnostic Input Conversion

The universal constructor helper:

```ts
MajikSignatureMap.from(input)
```

accepts any of:

- an existing `MajikSignatureMap` instance;
- a `MjksMapJSON` object;
- a JSON/binary `Uint8Array`; or
- a `Blob`.

Instances are returned unchanged. Binary inputs are parsed as `.mjksmap` containers. Object inputs are parsed as JSON map structures.

---

## 15. Structural Validation

```ts
map.validate()
```

re-runs shape validation and throws a `MajikSignatureValidationError` for structural failures.

```ts
map.isValid()
```

returns `false` instead of throwing for validation failures.

Current structural checks include:

### Root

- object, not `null`;
- not an array;
- Legacy schema v1 requires `version === 1`; current schema v2 requires `version === 2`;
- `createdAt` is a canonical ISO 8601 string;
- `entries` is an array;
- V2 `hash`, when supplied, must be a valid SHA3-512 `MajikHashJSON` matching the recursively key-sorted manifest payload and derived entry count.

### Entry

- entry is an object;
- `path` is a non-empty string;
- `contentHash` is a non-empty string;
- `envelope` is an object;
- envelope passes `MajikSignatureEnvelope.fromJSON()` validation.

### Duplicate path check

Duplicate path strings in the supplied JSON array are rejected.

The schema-v2 parser rejects undeclared root fields. The older V1 model retains its legacy parser behavior.

---

## 16. Format Identification

```ts
await MajikSignatureMap.isMJKSMAP(input)
```

is a **cheap magic-byte check**.

It checks only whether the leading bytes match the `MJKSMAP_MAGIC` sequence.

It does **not**:

- parse or validate the version-selected JSON/CBOR payload;
- validate the payload length;
- validate the schema version; or
- validate the contents of the map.

Consequently, `isMJKSMAP()` should be treated as a format sniff, not as proof that the input is a valid map.

---

## 17. Media Type and Extension

The format uses the following media type and extension:

| Property | Value |
|---|---|
| Extension | `.mjksmap` |
| Media type | `application/vnd.majikah.mjksmap` |
| Magic bytes | `MJKSMAP` |

The media type is emitted by `toMJKSMAP()` through the returned `Blob`.

---

## 18. Relationship to ZIP / Folder Batches

`MJKSMAP` is designed to accompany a group of files, including files extracted from a ZIP/archive or collected from a folder.

A typical layout is:

```text
project.zip
├── docs/
│   ├── report.pdf
│   └── appendix.pdf
├── assets/
│   └── cover.png
└── signatures.mjksmap
```

The paths stored in the manifest are intended to identify files relative to the batch/archive root.

The current map format does not itself encode directory metadata, archive metadata, filesystem permissions, symlink information, or filesystem timestamps.

The manifest also does not automatically include or exclude the `.mjksmap` file itself; deciding which files belong to a batch is the responsibility of the caller creating the map.

---

## 19. Recommended Batch Verification Flow

A typical batch verification process is:

```text
1. Load MJKSMAP
2. Parse and validate the manifest
3. For each supplied file:
   a. normalize its path
   b. try direct path lookup
   c. recompute SHA-256 if a path entry exists
   d. if the path is missing, search by content hash
   e. obtain the corresponding envelope
   f. verify the envelope using MajikSignature
4. Record the per-file verification result
5. Summarize the batch
```

The higher-level library API:

```ts
MajikSignature.verifyFilesFromMjksMap(...)
```

implements this workflow and returns a `FileVerifyResult[]` instead of requiring the caller to manually iterate over every entry.

---

## 20. Batch Verification Result Semantics

The current public batch verification result uses these statuses:

```ts
"verified"
"invalid"
"tampered"
"not_in_map"
```

Their intended meanings are:

### `verified`

A supplied file was matched to a map entry and the corresponding signature verification succeeded.

### `invalid`

A map entry was located, but cryptographic verification of its signature/envelope did not succeed.

### `tampered`

A direct path match was found, but the supplied file's hash does not match the stored `contentHash`.

### `not_in_map`

The supplied file could not be associated with an entry in the map.

The batch result may also include:

```ts
relocatedFrom?: string
```

when a file was found through content-hash fallback rather than its original path.

---

## 21. Current API Surface

The current `MajikSignatureMap` class exposes:

### Properties

```ts
version
createdAt
entries
size
hash
hashValue
```

### Lookup

```ts
getEntry(path)
hasEntry(path)
findEntry(path, file)
findEntriesByHash(file)
resolveEntry(path, file)
getEnvelope(path)
getAllEnvelopes()
```

### Immutable builders

```ts
withEntry(entry)
withoutEntry(path)
```

### Serialization

```ts
toJSON()
toMJKSMAPBytes()
toMJKSMAP()
```

### Parsing / creation

```ts
MajikSignatureMap.empty()
MajikSignatureMap.fromJSON(json)
MajikSignatureMap.fromMJKSMAP(input)
MajikSignatureMap.from(input)
```

### Validation / identification

```ts
validate()
isValid()
MajikSignatureMap.isMJKSMAP(input)
```

---

## 22. Size and Performance Considerations

Each entry embeds a complete `MajikSignatureEnvelope`, so map size grows with the number of files and signers rather than with file content size. Container v2 stores cryptographic binary fields as CBOR byte strings, avoiding Base64/hex expansion in the on-disk payload.

The map stores hashes rather than file bytes. A large video and a small text file therefore contribute approximately the same hash-field size, although their envelopes may differ depending on the number of signers and optional metadata.

Lookup by path is intended to be inexpensive because the implementation maintains an in-memory path index.

Lookup by content requires reading and hashing the candidate file.

For large batches, callers should avoid repeatedly hashing the same file bytes when they can reuse an already-computed SHA-256 digest. The binary payload is limited to 16 MiB; JSON API inputs allow up to 24 MiB to account for Base64 representation overhead, while legacy v1 binary JSON payloads remain subject to the 16 MiB container limit.

---

## 23. Compatibility and Versioning

The current binary writer uses container version `2` (CBOR). Readers accept container versions `1` (legacy JSON) and `2` (CBOR). Both payload encodings carry manifest schema version `1`.

Consumers must reject unsupported container versions rather than guessing how to interpret them.

Future versions may change the JSON structure or binary encoding while retaining the self-identifying header mechanism.

A future implementation should use a new supported version rather than silently changing version-1 semantics.

---

## 24. Reference Constants

The format is defined in the library by constants including:

```ts
MJKSMAP_MAGIC
MJKSMAP_MAGIC_LEN
MJKSMAP_HEADER_LEN
MJKSMAP_MEDIA_TYPE
MJKSMAP_SUPPORTED_VERSIONS
MJKSMAP_JSON_VERSION
MJKSMAP_CBOR_VERSION
MJKSMAP_SCHEMA_VERSION
MJKSMAP_VERSION
```

The current documented values are:

```text
MJKSMAP_MAGIC        = ASCII "MJKSMAP"
MJKSMAP_MAGIC_LEN    = 7
MJKSMAP_JSON_VERSION   = 0x01  (legacy JSON reader)
MJKSMAP_CBOR_VERSION   = 0x02  (current writer)
MJKSMAP_VERSION        = 0x02  (current container version)
MJKSMAP_SCHEMA_VERSION = 0x01
MJKSMAP_HEADER_LEN   = 13
```

`MJKSMAP_MEDIA_TYPE` is:

```text
application/vnd.majikah.mjksmap
```

---

## 25. Reference Example

### JSON form

```json
{
  "version": 1,
  "createdAt": "2026-09-23T03:00:00.000Z",
  "entries": [
    {
      "path": "docs/report.pdf",
      "contentHash": "<base64-sha256>",
      "envelope": {
        "version": 1,
        "signatures": [
          {
            "version": 1,
            "signerId": "<signer-id>",
            "signerEdPublicKey": "<base64-ed25519-public-key>",
            "signerMlDsaPublicKey": "<base64-ml-dsa-public-key>",
            "contentHash": "<base64-sha256>",
            "contentType": "application/pdf",
            "timestamp": "2026-09-23T03:00:00.000Z",
            "edSignature": "<base64-ed25519-signature>",
            "mlDsaSignature": "<base64-ml-dsa-87-signature>"
          }
        ]
      }
    }
  ]
}
```

The exact structure of the `envelope` is governed by the `MajikSignatureEnvelope` specification and implementation; `MJKSMAP` does not redefine those cryptographic fields.

---

## 26. Non-Goals

`MJKSMAP` does not by itself provide:

- cryptographic signing of the manifest;
- proof that a path is owned by a particular signer;
- proof that a manifest contains every file in an archive;
- proof that no extra files exist outside the manifest;
- archive extraction or filesystem traversal;
- filesystem metadata preservation;
- symlink policy;
- public-key trust or identity resolution; or
- cryptographic verification of embedded envelopes.

Those responsibilities belong to the surrounding application and the existing `MajikSignature` / `MajikSignatureEnvelope` layers.

---

## 27. Summary

`MJKSMAP` is a compact, versioned batch manifest that maps normalized file paths to SHA-256 content identifiers and detached `MajikSignatureEnvelope` objects.

Its main responsibilities are:

1. represent a collection of signed files;
2. provide efficient path-based lookup;
3. retain per-file content hashes for integrity checking and relocation lookup;
4. carry full detached multi-signature envelopes alongside their entries;
5. commit the schema-v2 manifest structure with a canonical SHA3-512 hash; and
6. convert binary envelope and manifest-hash fields to CBOR byte strings inside the self-identifying MJKSMAP v2 `.mjksmap` container.

Its cryptographic responsibility ends at carrying the existing signature envelopes. The actual authenticity decision remains with the `MajikSignature` verification layer and, where applicable, the application's trust policy for signer identities.
