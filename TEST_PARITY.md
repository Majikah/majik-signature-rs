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
