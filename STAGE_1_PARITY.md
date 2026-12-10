# Stage 1 — TypeScript 2.0.1 / Rust parity completion

**Status snapshot:** 10 December 2026  
**Pull request:** [#17 — Stage 1 parity completion](https://github.com/Majikah/majik-signature-rs/pull/17)  
**Current state:** Draft; implementation and current CI are passing, but Stage 1 parity acceptance is not yet complete.

## Scope and compatibility baseline

Stage 1 targets stable, non-image-stamping behavioral and public-API parity between:

- TypeScript: `Majikah/majik-signature`, package `2.0.1`.
- Rust: `Majikah/majik-signature-rs`, crate `2.0.0`.

The Rust CI interoperability job currently pins TypeScript commit `fc4e20134de1b22fedeebfbf8c67592f69a55dda`. This is the fail-closed Falcon compatibility change from TypeScript PR [#18](https://github.com/Majikah/majik-signature/pull/18). **PR #18 is still open and Draft.** Merge it first, then update this Rust PR's interop pin to the resulting merged commit if it differs, and rerun bidirectional interoperability.

Rust base commit for this PR: `96542b1812b5255099556f4a11a209cb85c5be08`.

The experimental image-stamping package and `experimental/stamp` implementation are excluded. The historical `PARITY_AUDIT.md` is a pre-V2 snapshot and is not evidence of the current implementation state. Use this file and [TEST_PARITY.md](TEST_PARITY.md) as the active acceptance documents.

## Implemented and covered in PR #17

These are completed slices, not a claim that every TypeScript assertion or API edge case now has a Rust equivalent.

### Streaming signatures and hashing

- [x] Add algorithm-agile bounded reader hashing backed by the incremental `MajikHashWriter`.
- [x] Validate chunk bounds, checked byte counts, declared/maximum lengths, cancellation, progress callbacks, and reader errors.
- [x] Add V2 reader signing with the selected hash algorithm and V2 reader verification using the algorithm declared by the signature.
- [x] Expose stream sign/verify through V1 and V2 `ProtocolHandler` implementations and the crate-root `MajikSignature` facade.
- [x] Test SHA-256, SHA-384, SHA-512, SHA3-256, and SHA3-512; fragmented readers; tampering; length limits; cancellation; and generic protocol/facade dispatch.

The Rust interface is synchronous and reader-based (`Read`); it does not imitate Node/Web stream classes. Parity means equivalent byte commitments, wire records, and accept/reject behavior with bounded memory.

### Versioned public API and protocol handlers

- [x] Add the shared `ProtocolFileHandler` contract with typed, version-specific file, envelope, signer, sealer, TSA, and result models.
- [x] Implement the shared file/TSA contract for V1 and V2 while keeping trusted signer material explicit and version-specific.
- [x] Expose V1/V2 embedded and detached signing, embedded/detached verification, sealing, TSA issuance, and SignRoom operations through versioned handlers.
- [x] Expand the root `MajikSignature` facade with version-tagged compact record import/verification, V1-to-V2 migration, V2 file operations, envelope extraction/sealing, SignRoom, and TSA operations.
- [x] Test generic trait dispatch, versioned handler facades, cross-version trust rejection, compact record workflows, and root-facade operations.

### CLI and cross-language interoperability

- [x] Add subprocess coverage for detached V2 sidecars, source-file immutability, no-overwrite/explicit-overwrite behavior, tamper rejection, and V1 CLI selection.
- [x] Add a folder-output containment regression that rejects an output directory nested inside the input tree.
- [x] Retain TypeScript 2.0.1 usage-validation regressions for incompatible CLI options and protocol/hash/TSA selection.
- [x] Pin the TypeScript CLI source used by CI rather than testing against floating `main`.
- [x] Run bidirectional CLI interoperability: TypeScript-generated V2 artifacts are verified by Rust, and Rust-generated V2 artifacts are verified by TypeScript.

The full parser/flag/result matrix and all command-specific failure combinations remain open below.

### Office/ZIP hardening

- [x] Add bounded ZIP32 preflight and reject unsupported ZIP64 inputs, malformed/trailing data, invalid offsets, duplicate names, and inconsistent local/central directory metadata.
- [x] Cross-check local and central entry names and prevent multiple central entries from reusing a local-header offset.
- [x] Bound compressed input, uncompressed expansion, entry count, declared entry reads, and checked ZIP32 size/offset conversions.
- [x] Add unit tests for duplicate names with matching local/central headers, local/central name disagreement, reused local offsets, declared-size mismatches, expansion accounting, compressed-input limits, and entry-count limits.
- [x] Add Office integration tests for canonical round trips, rejecting generic ZIPs, duplicate package names, oversized entries, and trailing bytes.

The remaining Office/text format matrices and additional adversarial fixtures are listed below. The earlier ZIP fixture-literal issue is resolved; there is no pending fixture correction from that failure.

### V2 policy, SignRoom, MJKSMAP, migration, and inspection

- [x] Add issuer-policy tests for issuer-first signing, signed policy commitments, tampered commitment rejection during parsing, allowlisted participants, permitted algorithm subsets, non-allowlisted signers, and mismatched key profiles.
- [x] Add SignRoom tests for multiple participants, per-participant algorithm profiles under issuer policy, distinct challenge IDs, authoritative challenge/context mismatch, different-session mismatch, signed revision chains, and rejection of an unsigned latest revision.
- [x] Test signature-scoped TSA attestation with pinned trust in the SignRoom flow, alongside existing V2 TSA integrity/trust coverage.
- [x] Add buffered/reader MJKSMAP V2 entry-builder parity and reject content, MIME, path, and signer-content mismatches; cover expected length, maximum length, and cancellation.
- [x] Add a discriminated `migrate_to_latest` entry point for typed V1/V2 artifacts, JSON values/text, and binary MJKSIG/MJKSMAP containers.
- [x] Preserve historical V1 payload versions and signature bytes during logical migration; re-encode binary containers to the current representation without treating migration as verification.
- [x] Add migration and inspection tests for V1/V2 JSON and binary inputs, malformed/unknown inputs, and distinct container versus logical schema versions.

Durable one-time challenge consumption is not an SDK responsibility; the stateless SDK checks challenge uniqueness and authoritative context in the supplied envelope. Persistent replay prevention belongs to the SignRoom service.

## Remaining Stage 1 acceptance work — merge checklist

Do not mark Stage 1 complete just because the current CI is green. The following parity work remains. Each item must either be implemented and tested or explicitly excluded with a documented compatibility rationale and matching Rust behavior.

### 1. Signature algorithms and cryptographic compatibility

- [ ] Merge TypeScript compatibility prerequisite [PR #18](https://github.com/Majikah/majik-signature/pull/18).
- [ ] After #18 merges, pin Rust CI to the exact merged TypeScript commit and rerun bidirectional CLI interoperability.
- [ ] Keep Falcon-512 and Falcon-1024 reserved/unsupported in both registries until a vetted, explicitly defined Falcon Round-3 wire encoding is available and passes KATs, size/canonical-encoding tests, and bidirectional interoperability vectors.
- [ ] Complete the remaining algorithm registry/validator vectors: duplicate and reordered algorithm sets, malformed identifiers, key/signature lengths, encoding canonicality, and cross-version unsupported-algorithm cases.

Do not substitute FN-DSA/FIPS 206 for Falcon Round 3. These are distinct algorithms and wire formats; do not add an unvetted or unmaintained primitive merely to make registry names match.

### 2. Public API, serialization, and validation parity

- [ ] Finish remaining TypeScript convenience overloads and static helpers that have meaningful Rust equivalents.
- [ ] Complete serialized/compact record helpers, inspection helpers, and public-facade behavior against the TypeScript API.
- [ ] Add table-driven parse/serialization tests for malformed JSON, CBOR, binary containers, invalid field combinations, and boundary lengths.
- [ ] Confirm V2 parse/verify failures remain fail-closed and never fall back to V1 parsing.
- [ ] Complete hash and signature validator vectors for malformed/canonical hex and Base64, raw bytes, JSON, CBOR, and defensive-copy behavior where applicable.

### 3. CLI behavior and output contract

- [ ] Expand the parser/flag matrix across algorithm and hash selection, allowlists, TSA modes, map creation/co-signing, detached mode, bundle mode, folder/batch operations, and continue-on-error behavior.
- [ ] Complete JSON output schemas and stable result/error fields for every command and failure mode.
- [ ] Compare TypeScript and Rust validation diagnostics and exit codes for every command/option family, not only the currently covered usage regressions.
- [ ] Add process-interruption and atomic-output failure tests across overwrite/no-overwrite modes.
- [ ] Add filesystem race/symlink-boundary tests where Rust can make a meaningful platform-specific guarantee; document residual race boundaries rather than claiming a filesystem sandbox.

### 4. Embedded format handlers and archive hardening

- [ ] Complete the per-handler/MIME matrix for text, PDF, PNG, Office/ODF, and every other stable handler: recognition, append/extract/strip, verify, unsupported MIME, malformed input, and canonicalization.
- [ ] Add Office fixtures for path traversal, unsupported compression, CRC and declared-size disagreement, overlapping payload data, and realistic high-ratio expansion bombs.
- [ ] Complete text-handler regression vectors for BOM, newline conventions, malformed markers, whitespace, invalid UTF-8, U+FFFD, and legacy append behavior.
- [ ] Complete the handler mutation matrix for malformed embedded payloads, trailing bytes, and format-specific capability/skip behavior.

### 5. V2 envelope, TSA, SignRoom, and MJKSMAP

- [ ] Complete issuer-policy and append-authorization negative vectors, including exact signer key sets, issuer algorithm selection, permitted subsets, and all policy/version combinations.
- [ ] Complete envelope seal, revision, chain-anchor, CBOR, detached sidecar, and V1 migration cases against shared TypeScript fixtures.
- [ ] Complete TSA nonce uniqueness/format, timestamp boundaries, malformed tokens, token serialization/CBOR, nested TSA, trusted signer, and migration vectors.
- [ ] Expand SignRoom participant replay and TSA-orchestration combinations. Persistent one-time challenge consumption remains service-owned and is excluded from this stateless SDK.
- [ ] Complete MJKSMAP builder/reader matrices for path normalization, relocation, missing/tampered entries, duplicate content, continue-on-error, malformed inputs, and all declared length/MIME/content preconditions.

### 6. Migration, inspection, and shared cross-language fixtures

- [ ] Complete TypeScript builder, inspection, and utility preconditions/failure cases, including snapshot and streaming behavior where applicable.
- [ ] Finish parameterized V1/V2 signature, envelope, hash, CBOR, binary-container, migration, and inspection vectors.
- [ ] Generate remaining fixtures from the pinned TypeScript 2.0.1 source and verify them in Rust; verify Rust-generated fixtures in TypeScript.
- [ ] Refresh [TEST_PARITY.md](TEST_PARITY.md) after each accepted slice so every status is backed by a specific test or an explicit language-specific exclusion.

## Validation status and merge gate

**Implementation/test head:** `e58e58decc1d0b79b89634dcbcc15e89d896266d` — [CI run #500](https://github.com/Majikah/majik-signature-rs/actions/runs/48436418649) passed all three jobs.  
**Current documentation head:** `c409013056d6e8ab165442e80b1a64801b555b2a` — [CI run #503](https://github.com/Majikah/majik-signature-rs/actions/runs/48439832317) is validating the documentation-only follow-up commits.

Passed checks in that run:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-features`
- `cargo doc --workspace --no-deps`
- Windows CLI nested-output containment regression
- TypeScript 2.0.1 → Rust CLI artifact verification
- Rust → TypeScript 2.0.1 CLI artifact verification

Before merge:

1. Merge TypeScript PR #18 and update the Rust interoperability pin to the merged commit.
2. Complete the remaining Stage 1 checklist above or explicitly agree on exclusions and record their rationale.
3. Refresh the test map and review the remaining unsupported/partial areas.
4. Rerun the full required CI against the final PR head and obtain the final review.

## Explicitly deferred from this PR

- Experimental image stamping and `experimental/stamp`.
- Persistent one-time challenge storage/consumption; this belongs to the stateful SignRoom service.
- Implementing Falcon support before a safe, fixed, cross-language Falcon Round-3 encoding exists.
- README and CLI_README rewrites, broad module documentation/comment updates, and general DevEx polish. These are Stage 2 work and are not a substitute for completing the Stage 1 acceptance checklist.
