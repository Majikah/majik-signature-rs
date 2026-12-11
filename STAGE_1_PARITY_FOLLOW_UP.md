# Stage 1 parity follow-up — remaining acceptance work

**Status snapshot:** 11 December 2026  
**Baseline PR:** [#17 — Stage 1 parity foundation and hardening](https://github.com/Majikah/majik-signature-rs/pull/17), merged as `08616d9ecc2540e058f9a092cc846fa9f260e1b8`.  
**Active continuation:** [PR #18](https://github.com/Majikah/majik-signature-rs/pull/18) on `feat/stage-1-parity-follow-up` (Draft).  
**Compatibility target:** published npm package `@majikah/majik-signature@2.0.2` (tag `v2.0.2`, release commit `f954bfbb1c3861b16fa78d3e15bccf70d005ccbf`); Rust crate 2.0.0. CI installs and packs that exact npm version rather than checking out a floating source branch.

**Latest code/test validation:** PR head `be5828f5f0fe4f29fefef97df6dacb33a0f85cca` passed both interop-script syntax checks, `cargo fmt --all -- --check`, strict workspace Clippy, all workspace tests, and docs in [CI run #883](https://github.com/Majikah/majik-signature-rs/actions/runs/48731179962). The Windows filesystem, macOS filesystem, and published-package interoperability jobs were skipped because #883 was triggered by a pull request. The full four-job workflow passed earlier on head `72cf60c6eb039315d0edbbbf5fd72db1e18be8c3` in [CI run #849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565); the three platform/interoperability jobs also passed individually on later intermediate head `e82c16f6d6e47376310c66deaffb30238aac4346` in [run #858](https://github.com/Majikah/majik-signature-rs/actions/runs/48725912267), although that run's core `ci` job was cancelled. Those earlier runs predate the latest V1 envelope fixture additions. Both V1 signature and V1 envelope JSON/CBOR/canonical-Base64 fixture paths are now implemented in both directions and compile. However, PR CI does not populate `MAJIK_TS_INTEROP_DIR`, so fixture-dependent integration tests deliberately skip; live published-package execution remains pending a master-push interop run. The current PR branch head contains subsequent documentation-only reconciliation commits; no implementation or fixture code changed after the validated code/test head.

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

## Completed in PR #18; earlier all-job validation

- [x] Port the historical SignRoom detached-PDF migration test in `tests/historical_signroom_migration.rs`. It imports the original TypeScript 2.0.1 baseline PDF and `.mjksig` fixtures (unchanged in the 2.0.2 package release), verifies every V1 signer, migrates the envelope without resigning, checks that all original algorithm signature bytes are preserved and `payloadVersion` remains 1, then verifies the detached PDF through the V2 file verifier. The test passed in [CI run #804](https://github.com/Majikah/majik-signature-rs/actions/runs/48706652230).

- [x] Reject unsupported V1 and V2 logical envelope schema versions and unsupported V2 policy versions in both JSON and raw CBOR; covered by `logical_envelope_and_policy_versions_reject_unsupported_json_and_cbor` in `tests/protocol_version_wire_boundaries.rs`. The policy issuer fixture uses a canonical Majik Key fingerprint. Passed full PR #18 CI run [#804](https://github.com/Majikah/majik-signature-rs/actions/runs/48706652230).

### Additional implementation slices in the current continuation

- [x] Add the historical physical-container × logical-schema matrix for MJKSIG and MJKSMAP in `tests/protocol_version_wire_boundaries.rs`: legacy JSON and current CBOR containers carrying supported V1 models, current CBOR carrying V2 envelopes with both V1 and V2 signature payload versions, V1-to-V2 migration, map root-hash verification, and rejection of V2 logical models smuggled into the legacy JSON container encoding.
- [x] Add V2 record public inspection helpers for schema/payload versions, content and signature metadata, expiry, TSA presence, structural validity, and untrusted embedded-key extraction; cover the exact `validUntil` boundary.
- [x] Add V2 envelope inspection accessors for policy/allowlist, issuer, effective algorithms, seal metadata, chain anchors, file versions, computed allowlist commitment, and seal information; test open, issuer-constrained, signed, and sealed states.
- [x] Add MJKSMAP V2 version, creation timestamp, and typed root-hash accessors; cover the metadata/hash-value contract.
- [x] Add V1 typed SHA-256 accessors for content, allowlist, revision-chain, and SignRoom context digests, plus V1 envelope default algorithm-profile and typed SHA3-512 seal-hash accessors.
- [x] Add bidirectional pinned-package serialization fixtures for V2 records (JSON, CBOR, compact JSON, canonical Base64 serialization) and envelopes (JSON, CBOR, canonical Base64 serialization); Rust and the TypeScript SDK verify generated record signatures against the separately trusted signer.
- [x] Implement bidirectional V1 signature and envelope fixture paths against the published TypeScript 2.0.2 SDK: TypeScript produces JSON, CBOR, and canonical Base64 for both models and Rust parses/round-trips/verifies them; Rust produces both models and the TypeScript reverse verifier parses and verifies them. The fixture-dependent tests are compiled in PR CI, while live execution is still gated to a master push.
- [x] Add bidirectional SHA-256, SHA-384, SHA-512, SHA3-256, and SHA3-512 fixtures in canonical JSON, lowercase hex, and native-byte CBOR, including CBOR tag-64 byte strings.
- [x] Add an MP3 legacy-append regression proving appended audio bytes survive extraction, stripping, and canonicalization.
- [x] Add macOS filesystem regression CI alongside Linux and Windows; the current macOS job exercises symlinks, no-clobber contention, interrupted staging, and nested output containment.

## 1. Independent cryptographic vectors and algorithm wire compatibility

- [x] Expand independent pure-mode FIPS 204/205 `sigVer` coverage across every registered ML-DSA and SLH-DSA parameter set, including representative standards-defined negative cases and explicit context mismatch rejection. See `tests/fips_acvp.rs` and `tests/fixtures/*_acvp_fips20*.json`.
- [x] Add V2 JSON and CBOR record-wire rejection vectors for FN-DSA, KEM/hash IDs, and unknown signature IDs.
- [x] Reject direct cross-generation V1/V2 signature and envelope parsing in both JSON and raw CBOR, and assert that V1-to-V2 signature conversion remains explicit through `from_legacy_json`; see `tests/protocol_version_wire_boundaries.rs`.
- [x] Cover the supported historical MJKSIG/MJKSMAP physical-container × logical-schema combinations and migration paths in `tests/protocol_version_wire_boundaries.rs`; keep V1 signature payloads inside V2 envelopes distinct from V2 signature payloads. Any additional archived format generation must be backed by a concrete TypeScript fixture before it is added. Keep Falcon Round 3 distinct from FN-DSA.

Key-generation vectors are owned by Majik Key and are not an API implemented by this crate. ACVP signature-generation output vectors require deterministic randomness control that the Majik Signature public signing API does not expose; keep the existing seeded cross-SDK interoperability suite as the applicable signing compatibility check.

## 2. Public API, serialization, inspection, and downgrade resistance

- [x] Add typed/read-only inspection helpers with meaningful Rust equivalents: V1 signature typed SHA-256 fields and fixed V1 algorithm profile; V1 typed seal hash; V2 signature metadata, validity/expiry and public-key extraction; V2 envelope policy/allowlist/effective-algorithm/seal/revision metadata; and V2 MJKSMAP version/time/typed root hash.
- [ ] Finish any remaining TypeScript convenience overloads/static helpers that have a meaningful Rust equivalent; document JavaScript-only behavior rather than inventing Rust runtime semantics.
- [x] Cover V2 record JSON/CBOR/compact/canonical-Base64 serialization and V2 envelope JSON/CBOR/canonical-Base64 serialization, including bidirectional published-package verification.
- [x] Add declared-payload upper-bound inspection checks for MJKSIG and MJKSMAP without allocating oversized payloads; see `rejects_unknown_unsupported_malformed_and_truncated_inspection_inputs` in `tests/inspection.rs`.
- [ ] Complete remaining inspection result parity and any V1/facade serialization helper whose TypeScript counterpart has no matching fixture yet.
- [x] Extend fail-closed/no-downgrade coverage across the root facade's typed/JSON/compact/stream entrypoints, V1/V2 record and envelope JSON/CBOR parsers, legacy JSON MJKSIG and current-CBOR MJKSIG containers, MJKSMAP schema/container headers, migration, and inspection.
- [x] Add bidirectional cross-language SHA-2/SHA-3 hash fixtures for all five registered digest algorithms in JSON, lowercase canonical hex, and native-byte CBOR; add bidirectional V2 record/envelope JSON, CBOR, compact, and serialized fixtures. The pinned-package verification passed in CI run [#849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565).
- [x] Implement bidirectional V1 signature **and envelope** fixture paths against the published TypeScript 2.0.2 SDK. The producer emits JSON, CBOR, and canonical Base64 for both V1 models; Rust parses and verifies the TypeScript-produced record/envelope fixtures; Rust emits record/envelope fixtures which the TypeScript SDK reverse verifier parses and verifies. PR run [#883](https://github.com/Majikah/majik-signature-rs/actions/runs/48731179962) compiles the integration tests and syntax-checks both scripts. Fixture-dependent test bodies deliberately skip without `MAJIK_TS_INTEROP_DIR`.
- [ ] Execute the bidirectional published-package V1 signature and envelope fixture exchange in a master-push interop run; PR events intentionally skip the expensive package job. Then expand further V1 migration, historical-container, inspection, malformed-field, and payload combinations beyond the current fixture paths and supported matrix.

## 3. CLI contracts and filesystem edge cases

- [x] Assert stable JSON result schemas for the exercised command and mode families, including V1/V2 single-file operations, inspection/sealing, embedded folders, map creation/co-signing, detached folders, partial-success results, missing/unexpected map files, and V2 detached metadata/custom output/seal round-trips. Direct tests also cover missing/malformed detached sidecars and malformed V1/V2 TSA token inputs.
- [ ] Compare only the still-unrepresented TypeScript/Rust validation diagnostics and operation-failure exit-code cases. The `--json` flag, conflicting verify map/detached selectors, strict/order, help/version, unknown flags, and existing command schemas are already covered; do not recreate them as TODOs.
- [x] Run filesystem regressions on Linux, macOS, and Windows. The macOS job checks Unix symlink paths, no-clobber contention, interrupted staging, and nested output containment; Windows additionally checks Windows symlinks and path containment. All passed in CI run [#849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565).
- [ ] Add further platform-specific rename/replacement race cases only where the OS exposes a distinct guarantee worth asserting. Metadata checks and staging are not a filesystem sandbox and do not eliminate TOCTOU races in attacker-writable directories.

Already-covered CLI slices—including help/version, unknown options on all commands, protocol-selector conflicts, Majik Key backup handling, `--order` normalization, selected JSON schemas, staged output, overwrite/no-clobber, contention, replacement failure, symlink boundaries, interruption, and bidirectional pinned-source CLI interoperability—must not be re-added as TODOs unless a specific uncovered contract is identified.

## 4. Embedded file handlers and archive boundaries

- [x] Cover cross-format unsupported declared-MIME hints for every signature-detectable built-in format; the text handler is MIME-family routed rather than content-sniffed and is covered by declared-MIME and generic-unsupported-hint assertions.
- [x] Add MP3 legacy-appended audio-byte preservation through extraction, stripping, and canonicalization in `mp3_legacy_audio_append_is_preserved_by_strip_and_canonicalization`.
- [x] Reject a structurally parseable tampered embedded-envelope payload for PNG, ODF, MP4, FLAC, and Matroska; see `tests/handler_mutation_matrix.rs`.
- [ ] Add remaining format-specific truncation, trailing-data, canonicalization, and legacy-append cases outside the current handler mutation matrices.
- [x] Add embedded-envelope tamper rejection across PNG, ODF, MP4, FLAC, and Matroska in `png_odf_mp4_flac_and_matroska_reject_tampered_embedded_envelope_payloads`; retain the existing text/PDF/JPEG/WAV/MP3/Office mutation cases.
- [x] Keep MSIX/Appx explicitly detached-only; `msix_is_detected_but_embedded_signature_mutation_is_explicitly_unsupported` asserts that capability boundary.
- [ ] Expand remaining format-specific malformed/truncation/trailing-data, append, and canonicalization cases beyond the PNG/ODF/MP4/FLAC/Matroska tamper regression and existing Text/PDF/JPEG/WAV/MP3/Office mutation matrix.

## 5. V2 envelopes, detached sidecars, TSA, and SignRoom

- [x] Cover all six V2 signer-rule × algorithm-rule positive append combinations and reject issuer-profile / algorithm-allowlist violations for open signer rules. Existing cases also reject non-allowlisted identities, mismatched key profiles, unknown policy versions, missing issuers, and tampered policy commitments.
- [x] Cover negative V2 policy append combinations for every constrained signer/algorithm rule pair: allowlisted identity violations, exact issuer-profile mismatch, algorithm allowlist violations, and malformed/unknown policy schema cases.
- [x] Cover detached-sidecar missing paths, malformed container bytes, and filesystem read errors (directory path) in CLI verification without emitting a JSON verification result.
- [x] Add explicit V1/V2 MJKSIG and MJKSMAP container/schema matrix coverage, including current CBOR with V1 logical payloads, current CBOR with V2 schema and V1/V2 signature payload versions, legacy JSON V1 import, invalid legacy-JSON/V2 combinations, and migration integrity.
- [ ] Add further archived payload/container fixtures only if the TypeScript 2.0.2 compatibility surface contains additional supported generations not represented by this matrix.
- [ ] Complete only the TSA nested-token and migration combinations not represented by the current content/signature scope, trusted-pin, malformed-field, CBOR round-trip, and V1 migration coverage. Trusted-signer serialization and authority verification are already covered by `v2_tsa_token_and_trusted_signer_roundtrip_preserve_authority_verification`.
- [ ] Expand SignRoom participant replay and TSA-orchestration combinations. Persistent one-time challenge consumption is service-owned and remains outside this stateless SDK.

## 6. MJKSMAP readers, builders, and batch behavior

- [x] Cover buffered/reader builder parity, content/MIME/path mismatch, inconsistent signer content hashes, expected/max lengths, cancellation, source read errors, and short declared lengths in `tests/mjksmap_builder_v2.rs`. TypeScript `Blob` metadata is represented through Rust `Read` sources where applicable; JavaScript object snapshot behavior is not a separate Rust runtime contract.
- [x] Cover map and map-co-sign folder/batch fail-fast versus continue-on-error, partial results, missing/unexpected files, and duplicate-content path ambiguity in `tests/cli.rs`. Preserve the TypeScript 2.0.2 path-exact V2 `resolve` contract; a new `Relocated` status would be an additive API change, not a parity fix.

## 7. Migration, inspection, utilities, and shared fixtures

- [x] Add V1/V2 typed-hash and metadata inspection accessors, record expiry/validity helpers, and V2 envelope/MJKSMAP inspection helpers with direct public-API tests.
- [x] Add typed-object migration inputs for V1/V2 signature, envelope, and MJKSMAP instances in `migrate_to_latest`, covered by `migrate_to_latest_accepts_typed_v1_and_v2_protocol_instances`; preserve V1 `payloadVersion: 1` and normalize/validate V2 objects.
- [x] Reject non-MJKSIG bytes at the V1 signature migration entrypoint and cover over-limit declared MJKSIG/MJKSMAP payload lengths in inspection.
- [ ] Complete remaining migration/inspection result-limit and utility failure/precondition cases; JavaScript Blob metadata and object snapshot behavior remain API-shape differences without a direct Rust equivalent.
- [x] Historical SignRoom detached PDF and `.mjksig` verification/migration fixture port: complete in `tests/historical_signroom_migration.rs`; source fixtures are byte-identical between the original TypeScript 2.0.1 baseline and the 2.0.2 release; the release commit changes only package metadata and the implementation/test tranche passed full CI run [#804](https://github.com/Majikah/majik-signature-rs/actions/runs/48706652230) on head `8583bd24cb21bf883497405e85d01c40092e1985`; the following documentation baseline passed all three jobs in run [#805](https://github.com/Majikah/majik-signature-rs/actions/runs/48707210848).
- [x] Generate and verify TypeScript 2.0.2 ↔ Rust V2 record/envelope JSON, CBOR, compact, Base64 serialization, and five-algorithm hash JSON/hex/CBOR fixtures in both directions; current full workflow [#849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565) passed.
- [ ] Expand additional V1 envelope/container/migration/inspection fixture combinations and malformed field/container combinations beyond the new bidirectional standalone V1 signature and envelope JSON/CBOR/Base64 fixture paths and the supported historical container matrix.
- [x] Verify the new V2 record/envelope and SHA-2/SHA-3 fixtures in both directions against the exact published TypeScript 2.0.2 npm package; see CI run [#849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565).
- [ ] Expand additional V1 migration/container edge fixtures after the record-and-envelope exchange has been executed on master. Keep independent standards vectors separate from deterministic-seed cross-SDK fixtures.
- [x] Refresh [TEST_PARITY.md](TEST_PARITY.md) for the accepted ACVP, V2 policy, and existing builder/TSA/CLI coverage slices so status claims stay tied to concrete tests or explicit exclusions.

## Required validation for each implementation slice

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
```

The PR event validates script syntax, formatting, Clippy, workspace tests, and docs. The Windows/macOS filesystem and published-package interoperability jobs are intentionally master-push-only in `.github/workflows/ci.yml`; a green PR run therefore does not execute generated-fixture exchange. Do not mark the V1 record/envelope exchange complete until a master-push run includes the TypeScript producer, Rust fixture consumer, Rust producer, and TypeScript reverse verifier.

## Merge criteria

The follow-up is complete only when every item above is either implemented with direct evidence or explicitly excluded with a documented compatibility rationale and matching Rust behavior. A green CI run alone does not establish exhaustive parity.
