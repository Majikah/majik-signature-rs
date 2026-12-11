# Stage 1 parity follow-up — remaining acceptance work

**Status snapshot:** 11 December 2026  
**Baseline PR:** [#17 — Stage 1 parity foundation and hardening](https://github.com/Majikah/majik-signature-rs/pull/17), merged as `08616d9ecc2540e058f9a092cc846fa9f260e1b8`.  
**Active continuation:** [PR #18](https://github.com/Majikah/majik-signature-rs/pull/18) on `feat/stage-1-parity-follow-up` (Draft).  
**Compatibility target:** published npm package `@majikah/majik-signature@2.0.2` (tag `v2.0.2`, release commit `f954bfbb1c3861b16fa78d3e15bccf70d005ccbf`); Rust crate 2.0.0. CI installs and packs that exact npm version rather than checking out a floating source branch.

**Latest code/test validation:** PR head `acd24b37580912c63e51483d31645a57d383bd8e` passed both interop-script syntax checks, `cargo fmt --all -- --check`, strict workspace Clippy, all workspace tests, and documentation generation in [CI run #904](https://github.com/Majikah/majik-signature-rs/actions/runs/48753709403). The Windows filesystem, macOS filesystem, and published-package interoperability jobs were skipped because this was a pull-request event; those jobs remain master-push-only by design. Earlier full-workflow evidence remains available in [CI run #849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565), with the three gated jobs also passing individually in [run #858](https://github.com/Majikah/majik-signature-rs/actions/runs/48725912267). The V1 signature and envelope producer/consumer paths are implemented in both directions and compile, but their live exchange against the published package remains pending the master-push interop job.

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
- [x] Match TypeScript inspection's JavaScript `Number` behavior for schema metadata: preserve unsupported negative, fractional, and greater-than-255 values, and structurally validate integral `1.0`/`2.0` versions as their JavaScript-parsed integer values.
- [x] Match JSON migration behavior for integral-float schema versions and reject non-object JSON roots in both parsed and text input modes.
- [x] Reject a V2 TSA signing record that itself carries a nested TSA token, while preserving the recursive nesting-limit error ordering; enforce the TypeScript V1 TSA attachment restriction (SHA-256 content scope only) on native V2 records.
- [x] Extend V1 SignRoom participant validation with an explicit mixed-session-context rejection case.

## 1. Independent cryptographic vectors and algorithm wire compatibility

- [x] Expand independent pure-mode FIPS 204/205 `sigVer` coverage across every registered ML-DSA and SLH-DSA parameter set, including representative standards-defined negative cases and explicit context mismatch rejection. See `tests/fips_acvp.rs` and `tests/fixtures/*_acvp_fips20*.json`.
- [x] Add V2 JSON and CBOR record-wire rejection vectors for FN-DSA, KEM/hash IDs, and unknown signature IDs.
- [x] Reject direct cross-generation V1/V2 signature and envelope parsing in both JSON and raw CBOR, and assert that V1-to-V2 signature conversion remains explicit through `from_legacy_json`; see `tests/protocol_version_wire_boundaries.rs`.
- [x] Cover the supported historical MJKSIG/MJKSMAP physical-container × logical-schema combinations and migration paths in `tests/protocol_version_wire_boundaries.rs`; keep V1 signature payloads inside V2 envelopes distinct from V2 signature payloads. Any additional archived format generation must be backed by a concrete TypeScript fixture before it is added. Keep Falcon Round 3 distinct from FN-DSA.

Key-generation vectors are owned by Majik Key and are not an API implemented by this crate. ACVP signature-generation output vectors require deterministic randomness control that the Majik Signature public signing API does not expose; keep the existing seeded cross-SDK interoperability suite as the applicable signing compatibility check.

## 2. Public API, serialization, inspection, and downgrade resistance

- [x] Add typed/read-only inspection helpers with meaningful Rust equivalents: V1 signature typed SHA-256 fields and fixed V1 algorithm profile; V1 typed seal hash; V2 signature metadata, validity/expiry and public-key extraction; V2 envelope policy/allowlist/effective-algorithm/seal/revision metadata; and V2 MJKSMAP version/time/typed root hash.
- [x] Audit and complete TypeScript convenience/static helpers with meaningful Rust equivalents; document JavaScript-only behavior rather than inventing Rust runtime semantics.
- [x] Cover V2 record JSON/CBOR/compact/canonical-Base64 serialization and V2 envelope JSON/CBOR/canonical-Base64 serialization, including bidirectional published-package verification.
- [x] Add declared-payload upper-bound inspection checks for MJKSIG and MJKSMAP without allocating oversized payloads; see `rejects_unknown_unsupported_malformed_and_truncated_inspection_inputs` in `tests/inspection.rs`.
- [x] Complete the meaningful V1/facade helper surface and inspection result parity. V1 static operations map to typed Rust record/envelope/handler methods, including commitment/digest verification, key helpers, compact conversion, file/batch/revision operations, embedding, seals, signatories, stamps, TSA, and anchors. Inspection now preserves JavaScript numeric schema metadata and handles integral-float schema values consistently. JavaScript-only runtime type guards, Blob/File metadata reads, ArrayBuffer convenience overloads, and object snapshot semantics remain API-shape exclusions; Rust uses typed models, byte slices, and `Read` APIs.
- [x] Extend fail-closed/no-downgrade coverage across the root facade's typed/JSON/compact/stream entrypoints, V1/V2 record and envelope JSON/CBOR parsers, legacy JSON MJKSIG and current-CBOR MJKSIG containers, MJKSMAP schema/container headers, migration, and inspection.
- [x] Add bidirectional cross-language SHA-2/SHA-3 hash fixtures for all five registered digest algorithms in JSON, lowercase canonical hex, and native-byte CBOR; add bidirectional V2 record/envelope JSON, CBOR, compact, and serialized fixtures. The pinned-package verification passed in CI run [#849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565).
- [x] Implement bidirectional V1 signature **and envelope** fixture paths against the published TypeScript 2.0.2 SDK. The producer emits JSON, CBOR, and canonical Base64 for both V1 models; Rust parses and verifies the TypeScript-produced record/envelope fixtures; Rust emits record/envelope fixtures which the TypeScript SDK reverse verifier parses and verifies. PR run [#883](https://github.com/Majikah/majik-signature-rs/actions/runs/48731179962) compiles the integration tests and syntax-checks both scripts. Fixture-dependent test bodies deliberately skip without `MAJIK_TS_INTEROP_DIR`.
- [ ] Execute the bidirectional published-package V1 signature and envelope fixture exchange in a master-push interop run. PR events intentionally skip the package job and do not populate `MAJIK_TS_INTEROP_DIR`. The producer, Rust fixture consumers, Rust producer, and TypeScript reverse verifier are implemented and compile; the supported V1 migration/container/schema and inspection combinations are covered by `tests/protocol_version_wire_boundaries.rs`, `tests/migration_latest.rs`, `tests/historical_signroom_migration.rs`, and `tests/inspection.rs`. Do not invent additional historical generations without a concrete fixture in the published TypeScript 2.0.2 compatibility surface.

## 3. CLI contracts and filesystem edge cases

- [x] Assert stable JSON result schemas for the exercised command and mode families, including V1/V2 single-file operations, inspection/sealing, embedded folders, map creation/co-signing, detached folders, partial-success results, missing/unexpected map files, and V2 detached metadata/custom output/seal round-trips. Direct tests also cover missing/malformed detached sidecars and malformed V1/V2 TSA token inputs.
- [x] Compare TypeScript/Rust validation diagnostics and operation-failure JSON/exit-code behavior. `cli_usage_validation_matches_typescript_2_0_2`, `cli_diagnostics_and_exit_codes_are_stable_for_remaining_usage_modes`, `cli_custom_usage_diagnostics_match_the_stable_typescript_messages_exactly`, and `cli_json_result_schema_is_stable_for_every_command_and_operation_errors` cover the remaining diagnostic and error-output families; the `--json` flag, selector conflicts, strict/order, help/version, and unknown options remain covered.
- [x] Run filesystem regressions on Linux, macOS, and Windows. The macOS job checks Unix symlink paths, no-clobber contention, interrupted staging, and nested output containment; Windows additionally checks Windows symlinks and path containment. All passed in CI run [#849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565).
- [x] Audit further platform-specific rename/replacement race cases. Existing Linux/macOS/Windows tests exercise the distinct supported symlink, containment, no-clobber, staged replacement, contention, and interruption behavior. No additional stable OS-specific rename guarantee is exposed by the current contract; races against hostile concurrent mutation of attacker-writable directories remain an explicit TOCTOU limitation, not a sandbox guarantee.

Already-covered CLI slices—including help/version, unknown options on all commands, protocol-selector conflicts, Majik Key backup handling, `--order` normalization, selected JSON schemas, staged output, overwrite/no-clobber, contention, replacement failure, symlink boundaries, interruption, and bidirectional pinned-source CLI interoperability—must not be re-added as TODOs unless a specific uncovered contract is identified.

## 4. Embedded file handlers and archive boundaries

- [x] Cover cross-format unsupported declared-MIME hints for every signature-detectable built-in format; the text handler is MIME-family routed rather than content-sniffed and is covered by declared-MIME and generic-unsupported-hint assertions.
- [x] Add MP3 legacy-appended audio-byte preservation through extraction, stripping, and canonicalization in `mp3_legacy_audio_append_is_preserved_by_strip_and_canonicalization`.
- [x] Reject a structurally parseable tampered embedded-envelope payload for PNG, ODF, MP4, FLAC, and Matroska; see `tests/handler_mutation_matrix.rs`.
- [x] Complete the format-specific truncation, trailing-data, canonicalization, and legacy-append matrix across supported handlers. `tests/handler_matrix.rs` covers PDF, PNG, JPEG, WAV, MP3, MP4, FLAC, Matroska, ODF, and OOXML boundaries; `tests/handler_mutation_matrix.rs` covers format-specific embedded mutations and tampered envelope payloads. Text/PDF/JPEG/WAV/MP3/Office mutation families and PNG/ODF/MP4/FLAC/Matroska tampering are directly exercised.
- [x] Add embedded-envelope tamper rejection across PNG, ODF, MP4, FLAC, and Matroska in `png_odf_mp4_flac_and_matroska_reject_tampered_embedded_envelope_payloads`; retain the existing text/PDF/JPEG/WAV/MP3/Office mutation cases.
- [x] Keep MSIX/Appx explicitly detached-only; `msix_is_detected_but_embedded_signature_mutation_is_explicitly_unsupported` asserts that capability boundary.
- [x] Reconcile the mutation matrix with TypeScript's supported built-in handlers. PDF append/prepend, JPEG legacy trailing bytes, WAV chunk append, MP3 ID3/audio append, Office ZIP trailing bytes, PNG post-IEND chunks, MP4/FLAC/Matroska trailing data, malformed/truncated format structures, and parseable embedded-envelope tampering are covered. MSIX/Appx remains intentionally detached-only.

## 5. V2 envelopes, detached sidecars, TSA, and SignRoom

- [x] Cover all six V2 signer-rule × algorithm-rule positive append combinations and reject issuer-profile / algorithm-allowlist violations for open signer rules. Existing cases also reject non-allowlisted identities, mismatched key profiles, unknown policy versions, missing issuers, and tampered policy commitments.
- [x] Cover negative V2 policy append combinations for every constrained signer/algorithm rule pair: allowlisted identity violations, exact issuer-profile mismatch, algorithm allowlist violations, and malformed/unknown policy schema cases.
- [x] Cover detached-sidecar missing paths, malformed container bytes, and filesystem read errors (directory path) in CLI verification without emitting a JSON verification result.
- [x] Add explicit V1/V2 MJKSIG and MJKSMAP container/schema matrix coverage, including current CBOR with V1 logical payloads, current CBOR with V2 schema and V1/V2 signature payload versions, legacy JSON V1 import, invalid legacy-JSON/V2 combinations, and migration integrity.
- [x] Audit the published TypeScript 2.0.2 compatibility surface for additional archived payload/container generations; none beyond the currently tested supported matrix was identified. Require a concrete published-package fixture before adding any future generation.
- [x] Complete TSA nested-token and migration parity: nested TSA signing records are rejected with the TypeScript-specific shape error while excessive recursive depth retains the depth-limit error; migrated V1 signature-scope tokens and non-SHA-256 content rebinding are rejected by V2 `with_tsa`; existing content/signature scope, trusted-pin, malformed-field, CBOR round-trip, V1 migration, and authority-preserving trusted-signer serialization tests remain in place.
- [x] Complete the stateless SignRoom participant replay/session-context and TSA-orchestration cases: unique challenge reuse, missing/mismatched authoritative contexts, cross-session participant contexts, V2 per-participant TSA requirements/trust, and pinned signature-scope attestation are exercised. Durable one-time challenge consumption across independent requests remains service-owned and outside this SDK.

## 6. MJKSMAP readers, builders, and batch behavior

- [x] Cover buffered/reader builder parity, content/MIME/path mismatch, inconsistent signer content hashes, expected/max lengths, cancellation, source read errors, and short declared lengths in `tests/mjksmap_builder_v2.rs`. TypeScript `Blob` metadata is represented through Rust `Read` sources where applicable; JavaScript object snapshot behavior is not a separate Rust runtime contract.
- [x] Cover map and map-co-sign folder/batch fail-fast versus continue-on-error, partial results, missing/unexpected files, and duplicate-content path ambiguity in `tests/cli.rs`. Preserve the TypeScript 2.0.2 path-exact V2 `resolve` contract; a new `Relocated` status would be an additive API change, not a parity fix.

## 7. Migration, inspection, utilities, and shared fixtures

- [x] Add V1/V2 typed-hash and metadata inspection accessors, record expiry/validity helpers, and V2 envelope/MJKSMAP inspection helpers with direct public-API tests.
- [x] Add typed-object migration inputs for V1/V2 signature, envelope, and MJKSMAP instances in `migrate_to_latest`, covered by `migrate_to_latest_accepts_typed_v1_and_v2_protocol_instances`; preserve V1 `payloadVersion: 1` and normalize/validate V2 objects.
- [x] Reject non-MJKSIG bytes at the V1 signature migration entrypoint and cover over-limit declared MJKSIG/MJKSMAP payload lengths in inspection.
- [x] Complete migration/inspection result-limit and utility failure/precondition cases. This includes numeric schema metadata, integral-float normalization, malformed/non-object JSON roots, JSON text, typed V1/V2 models, binary containers, malformed/truncated headers, and declared payload ceilings. JavaScript Blob metadata and object snapshot behavior remain API-shape differences without a direct Rust equivalent.
- [x] Historical SignRoom detached PDF and `.mjksig` verification/migration fixture port: complete in `tests/historical_signroom_migration.rs`; source fixtures are byte-identical between the original TypeScript 2.0.1 baseline and the 2.0.2 release; the release commit changes only package metadata and the implementation/test tranche passed full CI run [#804](https://github.com/Majikah/majik-signature-rs/actions/runs/48706652230) on head `8583bd24cb21bf883497405e85d01c40092e1985`; the following documentation baseline passed all three jobs in run [#805](https://github.com/Majikah/majik-signature-rs/actions/runs/48707210848).
- [x] Generate and verify TypeScript 2.0.2 ↔ Rust V2 record/envelope JSON, CBOR, compact, Base64 serialization, and five-algorithm hash JSON/hex/CBOR fixtures in both directions; current full workflow [#849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565) passed.
- [x] Audit additional V1 envelope/container/migration/inspection fixture combinations and malformed field/container combinations. The full currently supported TypeScript 2.0.2 V1 logical/container matrix, historical SignRoom input, typed migration, and inspection paths are covered; any newly supported archived generation requires a source fixture from the published TypeScript package.
- [x] Verify the new V2 record/envelope and SHA-2/SHA-3 fixtures in both directions against the exact published TypeScript 2.0.2 npm package; see CI run [#849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565).
- [x] Audit the remaining V1 migration/container edge combinations against the published TypeScript 2.0.2 surface. The supported migration and historical-container cases are covered by the current fixtures and regression suites; the master-push job is retained solely to execute the already-implemented bidirectional V1 record/envelope exchange. Keep independent standards vectors separate from deterministic-seed cross-SDK fixtures.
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

The implementation and test-parity scopes above are now checked off or explicitly excluded with a documented Rust-language/service boundary. The final outstanding acceptance gate is execution of the bidirectional V1 record/envelope fixtures against the published TypeScript 2.0.2 package on a master-push run. A green PR CI run alone does not establish that external exchange.
