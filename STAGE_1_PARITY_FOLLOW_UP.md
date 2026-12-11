# Stage 1 parity follow-up — remaining acceptance work

**Status snapshot:** 11 December 2026  
**Baseline PR:** [#17 — Stage 1 parity foundation and hardening](https://github.com/Majikah/majik-signature-rs/pull/17), merged as `08616d9ecc2540e058f9a092cc846fa9f260e1b8`.  
**Active continuation:** [PR #18](https://github.com/Majikah/majik-signature-rs/pull/18) on `feat/stage-1-parity-follow-up` (Draft), current head `4579028b99e830e45981171b89acabae8ca24ada`.  
**Compatibility target:** published npm package `@majikah/majik-signature@2.0.2` (tag `v2.0.2`, release commit `f954bfbb1c3861b16fa78d3e15bccf70d005ccbf`); Rust crate 2.0.0. CI installs and packs that exact npm version rather than checking out a floating source branch.

**Latest branch validation:** current head `4579028b99e830e45981171b89acabae8ca24ada` passed all three jobs in [CI run #805](https://github.com/Majikah/majik-signature-rs/actions/runs/48707210848): workspace formatting/Clippy/tests/docs, Windows CLI path-containment regressions, and bidirectional CLI interoperability with the published TypeScript 2.0.2 package. The implementation/test tranche also passed [CI run #804](https://github.com/Majikah/majik-signature-rs/actions/runs/48706652230) on code/test head `8583bd24cb21bf883497405e85d01c40092e1985`.

This tracker contains only acceptance work not completed by the merged #17 baseline and the current #18 changes. The checked coverage in [STAGE_1_PARITY.md](STAGE_1_PARITY.md) and the suite-by-suite evidence in [TEST_PARITY.md](TEST_PARITY.md) describe the delivered baseline. Do not move an item off this list until there is a specific public-API test, fixture, interoperability check, or a documented language-specific exclusion.

The Rust port is behavioral, not a literal translation of Vitest syntax. Keep seeded cross-SDK interoperability fixtures distinct from independent standards known-answer tests. These local vectors do not establish ACVP validation or certification. The TypeScript 2.0.2 release commit changes only `package.json` and `package-lock.json` relative to the 2.0.1 code baseline; no TypeScript implementation or test files changed. The interop workflow therefore targets the published 2.0.2 npm artifact, not a historical source checkout.

## Completed in PR #18 so far

- [x] Add pinned NIST ACVP FIPS 204 pure external-interface `sigVer` vectors for ML-DSA-44/65/87: one positive and one standards-defined negative case for each parameter set. The test also rejects each positive signature when its explicit context is changed.
- [x] Add pinned NIST ACVP FIPS 205 pure external-interface `sigVer` vectors for all twelve SLH-DSA parameter sets, plus standards-defined negative vectors from SHA2 and SHAKE families. Vectors live in `tests/fixtures/slh_dsa_acvp_fips205.json`; ML-DSA vectors live in `tests/fixtures/ml_dsa_acvp_fips204.json`. The test fixture metadata pins ACVP-Server commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`.
- [x] Cover all six V2 signer-rule × algorithm-rule append combinations in `tests/envelope_policy_v2.rs` and reject invalid profiles for every constrained combination, including allowlist identity, issuer-exact profile, and explicit algorithm-allowlist violations.
- [x] Reject FN-DSA, non-signature KEM/hash identifiers, and unknown signature IDs in both V2 JSON and CBOR record key/signature fields.
- [x] Add malformed logical-V2 no-downgrade coverage in a current-CBOR MJKSIG binary container; both versioned envelope loaders, migration, and artifact inspection reject the malformed payload.
- [x] Add direct V1/V2 signature and envelope parser-boundary regressions for JSON and raw CBOR in `tests/protocol_version_wire_boundaries.rs`; direct parsers reject the opposite generation while the V2 record's explicit `from_legacy_json` migration entrypoint remains supported.
- [x] Exercise unrelated declared MIME hints against every signature-detectable built-in handler in `tests/handler_matrix.rs`. Text/markup is intentionally MIME-routed (not magic-byte-sniffed); its declared MIME behavior and generic unsupported MIME behavior remain covered separately.
- [x] Cover V2 CLI detached metadata, custom output, and seal round-trip behavior in `v2_cli_detached_metadata_custom_output_and_seal_roundtrip`.
- [x] Correct the V2 negative policy fixture so the issuer's allowlisted public-key profile matches the algorithm subset it actually selects; the regression now reaches the intended participant rejection instead of failing during issuer setup.

ACVP `keyGen` is outside this crate's API boundary: key generation is owned by Majik Key, not Majik Signature. Exact ACVP `sigGen` output vectors are also not a direct public-API parity target because the SDK signing API does not expose the deterministic seed/randomness input used by ACVP test-generation. Seeded TypeScript↔Rust signature interoperability remains covered separately.

## Completed in PR #18 and validated by CI runs #804 and #805

- [x] Port the historical SignRoom detached-PDF migration test in `tests/historical_signroom_migration.rs`. It imports the original TypeScript 2.0.1 baseline PDF and `.mjksig` fixtures (unchanged in the 2.0.2 package release), verifies every V1 signer, migrates the envelope without resigning, checks that all original algorithm signature bytes are preserved and `payloadVersion` remains 1, then verifies the detached PDF through the V2 file verifier. The test passed in [CI run #804](https://github.com/Majikah/majik-signature-rs/actions/runs/48706652230).

- [x] Reject unsupported V1 and V2 logical envelope schema versions and unsupported V2 policy versions in both JSON and raw CBOR; covered by `logical_envelope_and_policy_versions_reject_unsupported_json_and_cbor` in `tests/protocol_version_wire_boundaries.rs`. The policy issuer fixture uses a canonical Majik Key fingerprint. Passed full PR #18 CI run [#804](https://github.com/Majikah/majik-signature-rs/actions/runs/48706652230).

- [x] Re-run the complete PR workflow on the documentation-updated branch head; run [#805](https://github.com/Majikah/majik-signature-rs/actions/runs/48707210848) passed all three jobs on `4579028b99e830e45981171b89acabae8ca24ada`, including the Rust workspace checks, Windows filesystem regressions, and published TypeScript 2.0.2 ↔ Rust CLI interoperability.

## 1. Independent cryptographic vectors and algorithm wire compatibility

- [x] Expand independent pure-mode FIPS 204/205 `sigVer` coverage across every registered ML-DSA and SLH-DSA parameter set, including representative standards-defined negative cases and explicit context mismatch rejection. See `tests/fips_acvp.rs` and `tests/fixtures/*_acvp_fips20*.json`.
- [x] Add V2 JSON and CBOR record-wire rejection vectors for FN-DSA, KEM/hash IDs, and unknown signature IDs.
- [x] Reject direct cross-generation V1/V2 signature and envelope parsing in both JSON and raw CBOR, and assert that V1-to-V2 signature conversion remains explicit through `from_legacy_json`; see `tests/protocol_version_wire_boundaries.rs`.
- [ ] Add further historical payload-version and versioned container combinations beyond the direct logical record/envelope parser boundaries. Keep Falcon Round 3 distinct from FN-DSA.

Key-generation vectors are owned by Majik Key and are not an API implemented by this crate. ACVP signature-generation output vectors require deterministic randomness control that the Majik Signature public signing API does not expose; keep the existing seeded cross-SDK interoperability suite as the applicable signing compatibility check.

## 2. Public API, serialization, inspection, and downgrade resistance

- [ ] Finish TypeScript convenience overloads and static helpers only where a meaningful Rust equivalent exists; document language-specific exclusions rather than inventing JavaScript runtime behavior in Rust.
- [ ] Complete remaining serialized/compact-record helpers, inspection results/limits, and public-facade behavior against the pinned TypeScript 2.0.2 API.
- [x] Extend fail-closed/no-downgrade coverage across the root facade's typed/JSON/compact/stream entrypoints, V1/V2 record and envelope JSON/CBOR parsers, legacy JSON MJKSIG and current-CBOR MJKSIG containers, MJKSMAP schema/container headers, migration, and inspection.
- [ ] Complete canonical hex, JSON, CBOR, malformed-field/container-combination, and cross-language hash/signature fixture vectors, including reverse verification of Rust-produced records in TypeScript.

## 3. CLI contracts and filesystem edge cases

- [x] Assert stable JSON result schemas for the exercised command and mode families, including V1/V2 single-file operations, inspection/sealing, embedded folders, map creation/co-signing, detached folders, partial-success results, missing/unexpected map files, and V2 detached metadata/custom output/seal round-trips. Direct tests also cover missing/malformed detached sidecars and malformed V1/V2 TSA token inputs.
- [ ] Compare any remaining TypeScript/Rust validation diagnostics and operation-failure exit codes not represented by the current exact-message usage tests, the remaining-mode diagnostic matrix, and malformed TSA-token cases.
- [ ] Expand platform-specific rename, symlink, output, and contention tests where the platform exposes meaningful guarantees. Preserve the documented trust boundary: metadata checks and staging are not a filesystem sandbox and do not eliminate TOCTOU races in attacker-writable directories.

Already-covered CLI slices—including help/version, unknown options on all commands, protocol-selector conflicts, Majik Key backup handling, `--order` normalization, selected JSON schemas, staged output, overwrite/no-clobber, contention, replacement failure, symlink boundaries, interruption, and bidirectional pinned-source CLI interoperability—must not be re-added as TODOs unless a specific uncovered contract is identified.

## 4. Embedded file handlers and archive boundaries

- [x] Cover cross-format unsupported declared-MIME hints for every signature-detectable built-in format; the text handler is MIME-family routed rather than content-sniffed and is covered by declared-MIME and generic-unsupported-hint assertions.
- [ ] Add malformed embedded-payload, truncation, trailing-data, canonicalization, and legacy-append cases across the remaining format handlers.
- [ ] Finish format-specific capability/skip behavior and mutation regressions not represented by the existing text/PDF/JPEG/WAV/MP3/OOXML Word mutation port. Keep MSIX/Appx explicitly detached-only.

## 5. V2 envelopes, detached sidecars, TSA, and SignRoom

- [x] Cover all six V2 signer-rule × algorithm-rule positive append combinations and reject issuer-profile / algorithm-allowlist violations for open signer rules. Existing cases also reject non-allowlisted identities, mismatched key profiles, unknown policy versions, missing issuers, and tampered policy commitments.
- [x] Cover negative V2 policy append combinations for every constrained signer/algorithm rule pair: allowlisted identity violations, exact issuer-profile mismatch, algorithm allowlist violations, and malformed/unknown policy schema cases.
- [x] Cover detached-sidecar missing paths, malformed container bytes, and filesystem read errors (directory path) in CLI verification without emitting a JSON verification result.
- [ ] Add further historical payload and versioned-container V1/V2 envelope CBOR fixtures beyond the direct cross-generation and unsupported logical schema/policy-version parser rejection checks.
- [ ] Complete remaining TSA payload semantics and nested-token/migration combinations. Trusted-signer serialization and authority verification are already covered by `v2_tsa_token_and_trusted_signer_roundtrip_preserve_authority_verification`.
- [ ] Expand SignRoom participant replay and TSA-orchestration combinations. Persistent one-time challenge consumption is service-owned and remains outside this stateless SDK.

## 6. MJKSMAP readers, builders, and batch behavior

- [x] Cover buffered/reader builder parity, content/MIME/path mismatch, inconsistent signer content hashes, expected/max lengths, cancellation, source read errors, and short declared lengths in `tests/mjksmap_builder_v2.rs`. TypeScript `Blob` metadata is represented through Rust `Read` sources where applicable; JavaScript object snapshot behavior is not a separate Rust runtime contract.
- [x] Cover map and map-co-sign folder/batch fail-fast versus continue-on-error, partial results, missing/unexpected files, and duplicate-content path ambiguity in `tests/cli.rs`. Preserve the TypeScript 2.0.2 path-exact V2 `resolve` contract; a new `Relocated` status would be an additive API change, not a parity fix.

## 7. Migration, inspection, utilities, and shared fixtures

- [ ] Complete remaining migration, inspection, and utility preconditions/failure behavior not represented by the current malformed/truncated/version-dispatch tests. Rust builders are covered separately; JavaScript Blob metadata and object snapshot behavior should be documented as API-shape differences where no Rust equivalent exists.
- [x] Historical SignRoom detached PDF and `.mjksig` verification/migration fixture port: complete in `tests/historical_signroom_migration.rs`; source fixtures are byte-identical between the original TypeScript 2.0.1 baseline and the 2.0.2 release; the release commit changes only package metadata and the implementation/test tranche passed full CI run [#804](https://github.com/Majikah/majik-signature-rs/actions/runs/48706652230) on head `8583bd24cb21bf883497405e85d01c40092e1985`; the current branch head subsequently passed all three jobs in run [#805](https://github.com/Majikah/majik-signature-rs/actions/runs/48707210848).
- [ ] Finish parameterized V1/V2 signature, envelope, hash, CBOR, binary-container, migration, and inspection fixtures generated from the pinned TypeScript source.
- [ ] Verify TypeScript-generated fixtures in Rust and Rust-generated fixtures in TypeScript. Keep independent standards vectors separate from deterministic-seed cross-SDK fixtures.
- [x] Refresh [TEST_PARITY.md](TEST_PARITY.md) for the accepted ACVP, V2 policy, and existing builder/TSA/CLI coverage slices so status claims stay tied to concrete tests or explicit exclusions.

## Required validation for each implementation slice

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
```

Also run the relevant Windows filesystem tests and both directions of the pinned TypeScript 2.0.2 ↔ Rust CLI interoperability whenever a change touches CLI, serialization, or shared wire behavior. Re-run the full workflow before merging the follow-up.

## Merge criteria

The follow-up is complete only when every item above is either implemented with direct evidence or explicitly excluded with a documented compatibility rationale and matching Rust behavior. A green CI run alone does not establish exhaustive parity.
