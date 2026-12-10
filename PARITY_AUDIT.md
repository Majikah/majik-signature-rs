# TypeScript ↔ Rust Full Parity Audit

> **Historical audit — not the current Stage 1 status.** This document records an earlier
> TypeScript 2.0.0 / Rust branch comparison before the V2, streaming, CLI, policy,
> SignRoom, migration, MJKSMAP, Office hardening, and current API-parity work in PR #17.
> Its P0 findings describe that earlier snapshot and are not a current inventory of
> missing features. For current coverage and acceptance status, use
> [STAGE_1_PARITY.md](STAGE_1_PARITY.md) and [TEST_PARITY.md](TEST_PARITY.md).


**Comparison target**
- TypeScript source of truth: `Majikah/majik-signature` branch `main` (package 2.0.0)
- Rust port: `Majikah/majik-signature-rs` branch `test/security-parity-hardening` (crate 2.0.0)
- Sole intentional source-feature exclusion: image-stamp implementation under `core/stamp` and `experimental/stamp`.

## Executive result

The source-tree layout is close, but the implementations are **not yet behaviorally or publicly API-compatible**. Do not merge this PR as a parity-complete release.

A path-level comparison found 103 TypeScript source files and 116 Rust source files. After mapping TypeScript `index.ts` to Rust `mod.rs`, kebab-case names to snake_case, the root `index.ts` to `lib.rs`, and the root `utils.ts` barrel to `utils/mod.rs`, every non-image-stamp TypeScript source path has a Rust counterpart. The additional Rust modules are implementation-specific modules (e.g. `zipio`, `text`, `time`, `collate`, and module roots), not evidence of missing TS files.

Path parity does **not** establish API or behavior parity. The following are confirmed blockers.

## Confirmed compatibility gaps

### P0 — Root public API does not mirror TypeScript

TypeScript `src/index.ts` exports the V2-first high-level class as `MajikSignature`, with explicit `MajikSignatureV1` and `MajikSignatureV2` versioned APIs.

Rust currently re-exports `protocol::v1::signature::MajikSignature` at crate root, while the V2-first facade is exported under `MajikSignatureFacade`. This makes the unsuffixed Rust root API resolve to the legacy V1 record implementation, unlike TypeScript. The facade itself is currently narrower than the TypeScript high-level API. This requires a deliberate public API migration, compatibility aliases/deprecation plan, and compile-time consumer tests before claiming parity.

### P0 — V2 envelope feature set is materially incomplete

TypeScript `protocol/v2/envelope.ts` implements policy normalization and integrity, allowlist rules, seal generation/verification, revision-chain commitments and verification, chain anchors, JSON/CBOR conversion, MJKSIG container serialization/parsing, and V1 compatibility/migration behavior.

Rust `protocol/v2/envelope.rs` explicitly implements only strict JSON parsing, signature-set consistency, append, and trusted-key verification. Its module documentation correctly disclaims policy, seal, revision, anchor verification, CBOR conversion, and complete V1 envelope migration. These are not compatible yet.

### P0 — CLI is not feature/flag compatible

TypeScript CLI is V2-first by default and supports explicit `--v1`, `--v2`, `--algorithm`, and `--hash-algorithm`, with version-sensitive validation. Rust CLI currently has no equivalent protocol-version or algorithm/hash flags and routes operations through V1 types. Rust CLI tests currently cover only a small subset of embedded sign/inspect/verify/seal, map folder sign/verify, and usage failures. The TypeScript CLI suite contains a much broader parser, execution, detached, allowlist, V2, JSON, overwrite, batch, and failure matrix.

### P0 — V2 TSA has no Rust counterpart

The TypeScript V2 TSA suite covers algorithm-tagged issuance/attachment/verification, signature-scope timestamps, tampering, CBOR round trips, and legacy V1 token migration. The Rust parity audit identifies no complete V2 TSA runtime or test counterpart.

### P1 — V2 file workflows are partial

TypeScript covers embedded and detached V2 signing, multi-signer algorithm policy, V1 append without re-signing, trusted-key verification, seal/tamper detection, and direct envelope extraction. Rust has basic detached V2 signature/envelope foundations, but not the complete V2 file embedding, sidecar, migration, multi-signer, and sealing workflows.

### P1 — V2 MJKSMAP is partial

Rust has logical V2 manifest construction, typed hashes, normalized paths, and root commitment primitives. It does not yet mirror the TypeScript V2 binary CBOR container, full V1 logical migration, and complete fixture/failure matrix.

### P1 — SignRoom V2 is partial

Rust has context commitment primitives, but not the full TypeScript multi-participant file workflow, one-time challenge lifecycle, independent signer profiles, replay handling, and V2 TSA/revision orchestration.

### P1 — Cross-language fixtures are stale/incomplete

The Rust `tests/ts_interop.rs` header describes TypeScript-produced fixtures as coming from version 0.10.0, while the current TypeScript package is 2.0.0. The existing fixtures are not sufficient evidence of current V2 wire compatibility. Regenerate and commit current-version TypeScript-produced fixtures, then add Rust-produced fixtures that TypeScript verifies. Include JSON, CBOR, binary MJKSIG, MJKSMAP, and signature verification vectors for every supported stable workflow.

### P1 — Vitest assertion parity is not complete

The current 34-suite matrix correctly marks many suites Partial or Missing. Specific high-value unported cases include:
- Full Commander/Clap parser and command execution matrix.
- Text handler BOM, whitespace, invalid UTF-8, replacement-character, marker and legacy regression vectors.
- Office malicious archive corpus, central/local header inconsistency, duplicate entries and real expansion-bomb fixtures.
- All hash algorithms, digest serialization methods and streaming finalization/error boundaries.
- Full signature validator malformed-length, canonical Base64 and algorithm duplicate/order vectors.
- Full utility inspection and V1→V2 migration corpus.
- Exact ECMAScript whitespace/collation compatibility vectors where the Rust API is intended to preserve the same semantics.

## Rust-specific differences to preserve

These are acceptable where they do not alter protocol bytes or observable cross-language behavior:
- Ownership-based APIs and `Read`/iterator equivalents for JS `Blob` and `AsyncIterable`.
- Rust-native error types, `Result`, and panic-free input handling.
- `Zeroizing` temporary secret buffers and `#![forbid(unsafe_code)]`.
- Bounded readers, archive expansion limits, checked arithmetic, fallible reservations, and platform-specific filesystem protections.
- Rust module organization (`mod.rs`, snake_case) and CLI implementation via Clap.

Rust-specific hardening must not silently change accepted protocol inputs, canonical encodings, hash preimages, signature payloads, timestamps, or verification outcomes.

## Required completion gates

1. Resolve the crate-root public API mismatch with explicit V1 compatibility exports and compile-time examples for the TypeScript-equivalent root API.
2. Port V2 envelope policy/seal/revision/anchor/CBOR/container/migration behavior with exact shared vectors.
3. Port V2 TSA and full V2 file workflows.
4. Bring CLI commands, defaults, flags, parser rejection behavior, outputs and exit codes into parity.
5. Complete V2 MJKSMAP and SignRoom lifecycle behavior.
6. Regenerate current 2.0.0 TypeScript fixtures and add reverse Rust→TypeScript interoperability verification.
7. Convert each Partial/Missing Vitest scenario into named Rust tests or document a precise Rust-inapplicable reason.
8. Run both repositories' complete test suites and publish a parity report with exact commands, commit SHAs, and fixture provenance.

## Image-stamp exception

Only image-stamp-specific features are excluded from parity scope. Do not use this exclusion to omit generic hashing, CBOR, signature, envelope, file, or validation behavior merely because an image-stamp module happens to call it.
