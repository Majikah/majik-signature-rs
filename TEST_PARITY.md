# TypeScript ↔ Rust Test Parity

This document tracks behavioral parity between
[`@majikah/majik-signature`](https://github.com/Majikah/majik-signature)
and this Rust port.

## Parity contract

Parity means the same protocol inputs, canonical bytes, cryptographic rules,
accept/reject decisions, and observable verification outcomes. It does **not**
mean copying TypeScript/Vitest test code into Rust. Rust tests should exercise
the public Rust API and its native safety properties (ownership, bounded
`Read` streaming, checked conversions, parser limits, and secret cleanup).

For wire-level behavior, prefer shared, committed fixtures and test both
directions whenever possible:

- TypeScript-generated records and containers must be readable and verifiable
  by Rust.
- Rust-generated records and containers must be readable and verifiable by
  TypeScript.
- Negative vectors must assert the same rejection condition, not merely that
  both implementations return some error.
- A parser or structural inspection result is never a substitute for trusted-key
  cryptographic verification.

## Current Rust test mapping

| TypeScript test area | Rust coverage | Current status |
| --- | --- | --- |
| `majik-signature.test.ts`, legacy `handler.test.ts` | `tests/ts_core.rs`, `tests/embed.rs`, `tests/ts_interop.rs` | V1 core behavior and historical interop covered |
| `core/cbor/types.ts`, `cbor.test.ts`, `cbor-hardening.test.ts` | `core/cbor/types.rs`, `tests/cbor.rs`, `tests/fixtures/ts_cbor.json` | Shared codec, TS cbor-x fixtures, malformed input, duplicate keys, tags, trailing data and container bounds covered |
| `majik-hash.test.ts`, `majik-hash-streaming.test.ts` | `tests/protocol_v2.rs`, `tests/streaming.rs` | Hash registry and incremental hashing covered; continue adding shared fixed vectors |
| `signature-algorithms.test.ts`, `signature-validator.test.ts` | `tests/protocol_v2.rs` and `src/core/security/untrusted_input.rs` unit tests | Registry and algorithm verification covered; expand validator rejection vectors as schemas grow |
| `mjksmap.test.ts`, `mjksmap-hardening.test.ts` | `tests/mjksmap_hardening.rs`, `tests/embed.rs` | V1 logical manifest, CBOR container, path normalization and malformed-input hardening covered |
| `streaming-hash.test.ts`, `streaming-stress.test.ts` | `tests/streaming.rs` | Reader parity plus Rust-specific bounded-memory, cancellation, length and read-error tests |
| `signroom-session.test.ts` | `tests/signroom.rs` | V1 session-context, detached sidecar and TSA trust tests covered |
| `signroom-session-v2.test.ts` | `core/session_context.rs`, `protocol/v2/session.rs` | V2 algorithm-agile context hash and single-record raw-content sign/verify binding covered; multi-participant file orchestration, one-time challenge lifecycle, TSA and revision workflow remain outstanding |
| `mjksig-file-handler.test.ts`, `office-hardening.test.ts` | `tests/embed.rs`, `tests/ts_interop.rs` | Supported V1 file handlers and cross-language file fixtures covered |
| `majik-signature-envelope-v2.test.ts` | `protocol/v2/envelope.rs`, `tests/protocol_v2_runtime.rs` | V2 JSON envelope parsing, declared algorithm-union validation, immutable signature append, and trusted-key signer verification covered; full policy/seal/revision/anchor checks and typed V2 CBOR conversion remain outstanding |
| `majik-signature-v2-file.test.ts` | `protocol/v2/embed.rs`, `tests/protocol_v2_runtime.rs` | Raw-content detached V2 signing and verification covered; embedded format handlers, file-sidecar orchestration, V1 append and envelope policy workflows remain outstanding |
| `mjksmap-v2.test.ts` | `protocol/v2/mjksmap.rs`, `tests/protocol_v2_runtime.rs` | Logical V2 JSON manifest, typed hashes, normalized paths, immutable updates, content resolution and SHA3-512 root commitment covered; binary V2 CBOR container and V1 logical migration remain outstanding |
| `core/embed/embedded-envelope-codec-v2.ts` | `core/embed/embedded_envelope_codec_v2.rs` | Strict V2-prefixed CBOR transport and legacy JSON parsing covered; typed V2 envelope CBOR wire conversion remains outstanding |
| CLI tests | `tests/cli.rs` | Rust CLI-native end-to-end coverage |
| Locale / whitespace parity | `tests/collate.rs` | Rust collation behavior is tested independently |
| Experimental image stamp | `tests/stamp.rs` | Rust-native implementation; documented intentional differences from the TypeScript experimental implementation |

## Known V2 parity gaps

The Rust port now has initial, tested counterparts for V2 signature records,
algorithm-agile session-context commitments, raw detached signing/verification,
JSON envelope validation, logical JSON MJKSMAP integrity, and strict embedded
CBOR transport. These modules deliberately expose only the behavior actually
implemented. They are not a claim that the full TypeScript V2 workflows have
been ported.

Remaining V2 work:

- `majik-signature-envelope-v2.test.ts`: issuer-authenticated policy semantics,
  allowlist enforcement, complete seal and revision-chain commitment
  verification, chain-anchor trust, and typed V2 envelope CBOR conversion.
- `majik-signature-v2-file.test.ts`: format-aware V2 embed/strip/extract,
  detached-file sidecars, V1-envelope append/migration and policy-aware
  multi-signer file workflows.
- `majik-signature-v2-tsa.test.ts`: V2 TSA issuance, token serialization,
  signature/content scope binding, trusted TSA verification, and V1 token
  migration.
- `mjksmap-v2.test.ts`: V2 binary MJKSMAP container writer/reader, typed
  CBOR byte-string conversion, complete V1 manifest migration and full
  cross-language container fixtures. The logical JSON/path/hash layer is
  implemented, but does not currently serialize a V2 container.
- `signroom-session-v2.test.ts`: multi-participant session file workflows,
  independent per-signer algorithm profiles, one-time challenge lifecycle,
  trusted TSA integration and revision-chain/signature coordination. The
  authoritative context digest and single-record content binding are
  implemented.
- `protocol-compatibility-hardening.test.ts`: issuer policy enforcement,
  append authorization and V1-to-V2 logical schema migration.
- `utils/inspection.test.ts`, `utils/builders.test.ts`, and
  `utils.test.ts`: full inspection of V2 logical/container formats, V2
  migration/builders and streaming manifest helpers. Rust currently provides
  bounded binary header/full-V1-reader inspection, V1 JSON-container
  re-encoding to CBOR without logical schema migration, and V1 MJKSMAP
  construction helpers.

These are intentionally tracked as remaining behavior, not as missing source
paths: a corresponding Rust module/file now exists for every TypeScript
`src/**/*.ts` source file. The corresponding Rust APIs must continue to gain
behavior and tests as the remaining protocol surfaces are ported.

## Rust-specific hardening expectations

Rust coverage should additionally test properties that do not map one-to-one
to JavaScript:

- Exact byte limits and checked integer conversions before allocation or
  slicing.
- Bounded-memory `Read` processing, interrupted reads, cancellation,
  declared-length mismatches, and progress reporting.
- Parser limits and strict single-item decoding; reject duplicate map keys,
  invalid tags/shapes, and trailing bytes where the wire format requires one
  item.
- Strict Ed25519 verification and malformed fixed-size post-quantum key or
  signature material.
- Path normalization collisions and traversal rejection before file access.
- Rust ownership/type invariants around parsed JSON values; do not add JavaScript
  prototype, accessor, sparse-array, or Proxy checks that cannot exist in
  `serde_json::Value`.

The `core/streaming/` Rust modules are compatibility re-exports of the canonical `core/hash/streaming/` implementation, matching the TypeScript deprecated facade. The canonical Rust SHA-256 stream implementation is in `sha256_stream.rs`; `sha256.rs` remains a compatibility module name.

The Rust integration suite should keep reusing the TypeScript-generated
fixtures in `tests/fixtures/` and should add Rust-generated fixtures for the
reverse direction as each V2 format becomes available.
# TypeScript ↔ Rust Test Parity

This document tracks behavioral parity between
[`@majikah/majik-signature`](https://github.com/Majikah/majik-signature)
and this Rust port.

## Parity contract

Parity means the same protocol inputs, canonical bytes, cryptographic rules,
accept/reject decisions, and observable verification outcomes. It does **not**
mean copying TypeScript/Vitest test code into Rust. Rust tests should exercise
the public Rust API and its native safety properties (ownership, bounded
`Read` streaming, checked conversions, parser limits, and secret cleanup).

For wire-level behavior, prefer shared, committed fixtures and test both
directions whenever possible:

- TypeScript-generated records and containers must be readable and verifiable
  by Rust.
- Rust-generated records and containers must be readable and verifiable by
  TypeScript.
- Negative vectors must assert the same rejection condition, not merely that
  both implementations return some error.
- A parser or structural inspection result is never a substitute for trusted-key
  cryptographic verification.

## Current Rust test mapping

| TypeScript test area | Rust coverage | Current status |
| --- | --- | --- |
| `majik-signature.test.ts`, legacy `handler.test.ts` | `tests/ts_core.rs`, `tests/embed.rs`, `tests/ts_interop.rs` | V1 core behavior and historical interop covered |
| `core/cbor/types.ts`, `cbor.test.ts`, `cbor-hardening.test.ts` | `core/cbor/types.rs`, `tests/cbor.rs`, `tests/fixtures/ts_cbor.json` | Shared codec, TS cbor-x fixtures, malformed input, duplicate keys, tags, trailing data and container bounds covered |
| `majik-hash.test.ts`, `majik-hash-streaming.test.ts` | `tests/protocol_v2.rs`, `tests/streaming.rs` | Hash registry and incremental hashing covered; continue adding shared fixed vectors |
| `signature-algorithms.test.ts`, `signature-validator.test.ts` | `tests/protocol_v2.rs` and `src/core/security/untrusted_input.rs` unit tests | Registry and algorithm verification covered; expand validator rejection vectors as schemas grow |
| `mjksmap.test.ts`, `mjksmap-hardening.test.ts` | `tests/mjksmap_hardening.rs`, `tests/embed.rs` | V1 logical manifest, CBOR container, path normalization and malformed-input hardening covered |
| `streaming-hash.test.ts`, `streaming-stress.test.ts` | `tests/streaming.rs` | Reader parity plus Rust-specific bounded-memory, cancellation, length and read-error tests |
| `signroom-session.test.ts` | `tests/signroom.rs` | V1 session-context, detached sidecar and TSA trust tests covered |
| `signroom-session-v2.test.ts` | `core/session_context.rs`, `protocol/v2/session.rs` | V2 algorithm-agile context hash and raw-content sign/verify binding covered; full V2 multi-participant file orchestration, TSA and revision workflow remain outstanding |
| `mjksig-file-handler.test.ts`, `office-hardening.test.ts` | `tests/embed.rs`, `tests/ts_interop.rs` | Supported V1 file handlers and cross-language file fixtures covered |
| CLI tests | `tests/cli.rs` | Rust CLI-native end-to-end coverage |
| Locale / whitespace parity | `tests/collate.rs` | Rust collation behavior is tested independently |
| Experimental image stamp | `tests/stamp.rs` | Rust-native implementation; documented intentional differences from the TypeScript experimental implementation |

## Known V2 parity gaps

The TypeScript SDK has V2 suites for the envelope, file workflow, TSA, MJKSMAP,
and SignRoom. The current Rust V2 implementation covers algorithm-tagged
signature records, hash agility, trusted-key verification, ML-DSA parameter
sets, and SLH-DSA. It does **not** yet provide the following equivalent V2
surfaces, so these TypeScript suites must not be marked as passed by the
existing V1 tests:

- `majik-signature-envelope-v2.test.ts`: V2 envelope policy, allowlist,
  revision and seal commitments, and the V2 `.mjksig` container.
- `majik-signature-v2-file.test.ts`: V2 file embedding, detached files,
  multi-signer policies, and V1-to-V2 append workflows.
- `majik-signature-v2-tsa.test.ts`: algorithm-tagged V2 TSA tokens and
  signature-scoped TSA verification.
- `mjksmap-v2.test.ts`: V2 logical manifest, typed entry hashes and V2
  envelope binding.
- `signroom-session-v2.test.ts`: V2 authoritative session context, per-signer
  algorithm profiles, one-time challenge enforcement and V2 file-version
  commitments. The V2 context hash and single-record raw-content binding are
  implemented; multi-participant file orchestration, trusted TSA workflow,
  challenge lifecycle enforcement and V2 revision-chain integration remain.
- `protocol-compatibility-hardening.test.ts`: V2 issuer policy and
  cross-generation append/migration behavior beyond the current signature
  record layer.
- `utils/inspection.test.ts`, `utils/builders.test.ts`, and
  `utils.test.ts`: inspection, migration and developer construction helpers.

These are implementation gaps, not reasons to create empty Rust modules or
placeholder tests. Add the Rust API and its negative/positive tests together
when each protocol surface is ported.

## Rust-specific hardening expectations

Rust coverage should additionally test properties that do not map one-to-one
to JavaScript:

- Exact byte limits and checked integer conversions before allocation or
  slicing.
- Bounded-memory `Read` processing, interrupted reads, cancellation,
  declared-length mismatches, and progress reporting.
- Parser limits and strict single-item decoding; reject duplicate map keys,
  invalid tags/shapes, and trailing bytes where the wire format requires one
  item.
- Strict Ed25519 verification and malformed fixed-size post-quantum key or
  signature material.
- Path normalization collisions and traversal rejection before file access.
- Rust ownership/type invariants around parsed JSON values; do not add JavaScript
  prototype, accessor, sparse-array, or Proxy checks that cannot exist in
  `serde_json::Value`.

The `core/streaming/` Rust modules are compatibility re-exports of the canonical `core/hash/streaming/` implementation, matching the TypeScript deprecated facade. The canonical Rust SHA-256 stream implementation is in `sha256_stream.rs`; `sha256.rs` remains a compatibility module name.

The Rust integration suite should keep reusing the TypeScript-generated
fixtures in `tests/fixtures/` and should add Rust-generated fixtures for the
reverse direction as each V2 format becomes available.
