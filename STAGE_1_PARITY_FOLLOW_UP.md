# Stage 1 parity follow-up — remaining acceptance work

**Status snapshot:** 10 December 2026  
**Baseline PR:** [#17 — Stage 1 parity foundation and hardening](https://github.com/Majikah/majik-signature-rs/pull/17), merged as `08616d9ecc2540e058f9a092cc846fa9f260e1b8`.  
**Active continuation:** [PR #18](https://github.com/Majikah/majik-signature-rs/pull/18) on `feat/stage-1-parity-follow-up` (Draft).  
**Compatibility target:** TypeScript `Majikah/majik-signature` 2.0.1 at pinned commit `0f9a1897bef45db6d11f6d112bfbd61b1af091d6`; Rust crate 2.0.0.

This tracker contains only acceptance work not completed by the merged #17 implementation baseline. The checked coverage in [STAGE_1_PARITY.md](STAGE_1_PARITY.md) and the suite-by-suite evidence in [TEST_PARITY.md](TEST_PARITY.md) describe the delivered baseline. Do not move an item off this list until there is a specific public-API test, fixture, interoperability check, or a documented language-specific exclusion.

The Rust port is behavioral, not a literal translation of Vitest syntax. Keep seeded cross-SDK interoperability fixtures distinct from independent standards known-answer tests. Do not claim ACVP validation or certification from local vector coverage.

## 1. Independent cryptographic vectors and algorithm wire compatibility

- [ ] Expand independent FIPS 204/205 published or ACVP known-answer coverage beyond ML-DSA-44 and SLH-DSA-SHA2-128s, including the other parameter sets and available key-generation/signature-generation and negative-vector families.
- [ ] Add broader V1/V2 cross-version signature and unsupported-algorithm wire vectors, including explicit reject/fail-closed expectations. Keep Falcon Round 3 distinct from FN-DSA.

## 2. Public API, serialization, inspection, and downgrade resistance

- [ ] Finish TypeScript convenience overloads and static helpers only where a meaningful Rust equivalent exists; document language-specific exclusions rather than inventing JavaScript runtime behavior in Rust.
- [ ] Complete remaining serialized/compact-record helpers, inspection results/limits, and public-facade behavior against the pinned TypeScript 2.0.1 API.
- [ ] Extend fail-closed/no-downgrade coverage across remaining public API, compact-record, binary-container, and migration combinations.
- [ ] Complete canonical hex, JSON, CBOR, malformed-field/container-combination, and cross-language hash/signature fixture vectors, including reverse verification of Rust-produced records in TypeScript.

## 3. CLI contracts and filesystem edge cases

- [ ] Assert complete JSON result schemas and stable result/error fields for every remaining command, mode, success path, and failure family.
- [ ] Compare TypeScript and Rust diagnostics and exit codes across remaining command/option validation, TSA-token input, and operation-error cases.
- [ ] Expand platform-specific rename, symlink, output, and contention tests where the platform exposes meaningful guarantees. Preserve the documented trust boundary: metadata checks and staging are not a filesystem sandbox and do not eliminate TOCTOU races in attacker-writable directories.

Already-covered CLI slices—including help/version, unknown options on all commands, protocol-selector conflicts, Majik Key backup handling, `--order` normalization, selected JSON schemas, staged output, overwrite/no-clobber, contention, replacement failure, symlink boundaries, interruption, and bidirectional pinned-source CLI interoperability—must not be re-added as TODOs unless a specific uncovered contract is identified.

## 4. Embedded file handlers and archive boundaries

- [ ] Complete remaining per-handler unsupported-MIME permutations for stable formats.
- [ ] Add malformed embedded-payload, truncation, trailing-data, canonicalization, and legacy-append cases across the remaining format handlers.
- [ ] Finish format-specific capability/skip behavior and mutation regressions not represented by the existing text/PDF/JPEG/WAV/MP3/OOXML Word mutation port. Keep MSIX/Appx explicitly detached-only.

## 5. V2 envelopes, detached sidecars, TSA, and SignRoom

- [ ] Complete the remaining V2 signer-key-set, append-authorization, and policy-version negative combinations beyond the existing issuer-policy and policy-v0 coverage.
- [ ] Complete detached-sidecar malformed-container and I/O failure cases, plus the remaining V1/V2 envelope CBOR combinations.
- [ ] Complete remaining TSA payload semantics, trusted-signer serialization fixtures, and nested-token/migration combinations.
- [ ] Expand SignRoom participant replay and TSA-orchestration combinations. Persistent one-time challenge consumption is service-owned and remains outside this stateless SDK.

## 6. MJKSMAP readers, builders, and batch behavior

- [ ] Complete remaining buffered/reader builder preconditions and snapshot/streaming failure cases.
- [ ] Complete folder/batch continue-on-error, missing-file, and mixed-success/failure combinations. Preserve the TypeScript 2.0.1 path-exact V2 `resolve` contract; a new `Relocated` status would be an additive API change, not a parity fix.

## 7. Migration, inspection, utilities, and shared fixtures

- [ ] Complete remaining migration, builder, inspection, and utility preconditions/failure behavior, including snapshots and streaming where they have meaningful Rust equivalents.
- [ ] Finish parameterized V1/V2 signature, envelope, hash, CBOR, binary-container, migration, and inspection fixtures generated from the pinned TypeScript source.
- [ ] Verify TypeScript-generated fixtures in Rust and Rust-generated fixtures in TypeScript. Keep independent standards vectors separate from deterministic-seed cross-SDK fixtures.
- [ ] Refresh [TEST_PARITY.md](TEST_PARITY.md) after each accepted slice so coverage statements are tied to concrete tests or explicit exclusions.

## Required validation for each implementation slice

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
```

Also run the relevant Windows filesystem tests and both directions of the pinned TypeScript 2.0.1 ↔ Rust CLI interoperability whenever a change touches CLI, serialization, or shared wire behavior. Re-run the full workflow before merging the follow-up.

## Merge criteria

The follow-up is complete only when every item above is either implemented with direct evidence or explicitly excluded with a documented compatibility rationale and matching Rust behavior. A green CI run alone does not establish exhaustive parity.
