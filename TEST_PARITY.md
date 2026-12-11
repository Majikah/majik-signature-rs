# TypeScript ↔ Rust Test Parity Audit

This file tracks the TypeScript SDK and its Rust port:
- TypeScript: https://github.com/Majikah/majik-signature
- Rust: https://github.com/Majikah/majik-signature-rs

**Snapshot:** 11 December 2026. PR #17 is merged as `08616d9ecc2540e058f9a092cc846fa9f260e1b8`; it landed the Stage 1 parity foundation and hardening tranche, not exhaustive parity. The original PR #17 baseline used the exact merged TypeScript PR #19 commit `0f9a1897bef45db6d11f6d112bfbd61b1af091d6`; the active follow-up interoperability job installs the published `@majikah/majik-signature@2.0.2` npm package (tag target `f954bfbb1c3861b16fa78d3e15bccf70d005ccbf`). TypeScript PR #18 is closed without merging. This audit records suite-by-suite implementation evidence and language-specific exclusions. The active remaining acceptance checklist is [STAGE_1_PARITY_FOLLOW_UP.md](STAGE_1_PARITY_FOLLOW_UP.md); do not treat this table or the merged PR as a claim that every Vitest assertion is ported.

This audit distinguishes seeded cross-language interoperability fixtures from independent standards known-answer tests. The fixture generator installs and packs the exact published TypeScript npm package version `2.0.2`; it does not depend on a source checkout or floating `latest` dist-tag.

## What parity means

Parity is behavioral: the same protocol inputs, canonical bytes, cryptographic rules,
accept/reject decisions, and observable verification outcomes. It does not mean
translating Vitest syntax literally. Rust tests must call public Rust APIs and also
cover Rust-specific properties such as bounded readers, checked conversions,
ownership, concurrency, and secret-buffer cleanup.

For wire formats, use committed cross-language fixtures in both directions. A
structural parse or inspection result is never a substitute for trusted-key
cryptographic verification. Negative tests should assert the expected rejection
reason or validation boundary, not merely that an error occurred.

**This audit does not claim that every Vitest assertion or every expanded
parameterized fixture has a Rust equivalent yet.** The table distinguishes
implemented coverage from partial coverage and known missing behavior. A matching
Rust test filename alone does not count as parity.

## Vitest suite-by-suite mapping

| TypeScript Vitest suite | Rust counterpart / current coverage | Status |
| --- | --- | --- |
| cbor.test.ts | tests/cbor.rs, tests/fixtures/ts_cbor.json, tests/protocol_version_wire_boundaries.rs | V1/V2 signature/envelope CBOR conversion, native byte strings, optional fields, malformed shapes, schema validation, MJKSIG/MJKSMAP JSON/CBOR containers, and explicit container-encoding × logical-schema matrix. Supported V1/V2 schemas are exercised across legacy JSON/current-CBOR containers, including V1 payload preservation in V2 envelopes and fail-closed invalid combinations; add more archived generations only when TypeScript artifacts exist |
| cbor-hardening.test.ts | tests/cbor.rs, src/core/cbor/cbor.rs: malformed/truncated CBOR, duplicate/non-text keys, tags, trailing items, container framing, payload lengths, byte-slice offset parity | Covered for Rust slice semantics; JS ArrayBuffer/view edge cases are not literal Rust APIs |
| envelope-handler.test.ts | src/protocol/envelope_handler.rs, src/protocol/protocol_handler.rs, src/protocol/v1/handler.rs, src/protocol/v2/handler.rs, tests/public_api_v2.rs, tests/envelope_policy_v2.rs | Shared typed file-handler contract, V1/V2 generic and streaming dispatch, embedded/detached/seal/TSA/SignRoom facades, all six policy append combinations and constrained-policy rejection. New V2 envelope accessors expose policy/allowlist/effective algorithms/seal/anchors/revision metadata; V1 exposes fixed algorithm profile and typed seal hash. Some unrelated TypeScript overloads and broad malformed-input combinations remain |
| fix/fix_0_4_1.test.ts | tests/embed.rs, tests/ts_interop.rs, tests/text_handler_hardening.rs, tests/handler_matrix.rs | Partial byte-exact text/BOM/invalid-UTF-8/line-ending/marker behavior is covered. MP3 appended-audio preservation now has a direct strip/extract/canonicalization regression; other format-specific legacy append cases remain |
| fix/text-handler.test.ts | src/core/embed/handlers/text.rs, tests/embed.rs, tests/text_handler_hardening.rs | Substantial targeted byte coverage: marker planting, BOM, invalid UTF-8 and U+FFFD distinction, strict LF/CRLF plus trailing-byte rejection, diagnostic behavior, noncanonical Base64, and deterministic arbitrary-byte round trips; remaining whitespace and legacy append cases are open |
| handler.test.ts | tests/embed.rs, tests/ts_interop.rs, tests/handler_matrix.rs, tests/handler_mutation_matrix.rs, tests/handler_signature_matrix.rs | Structural matrix covers built-in handler MIME claims, cross-format unrelated declared-MIME hints for every signature-detectable built-in handler, and format-specific malformed/mutation behavior. Text/markup uses MIME-family routing rather than magic-byte sniffing. A pinned TypeScript 2.0.2 mutation matrix is ported for text, PDF, JPEG, WAV, MP3, and OOXML Word, including detached marker/PDF attacks and a five-byte WAV append. MSIX is detected but explicitly detached-only. The V2 matrix signs each supported family, verifies with a caller-pinned signer, and rejects payload mutations across text, PDF, PNG, JPEG, WAV, MP3, MP4, FLAC, Matroska, OOXML Word/Excel/PowerPoint, and ODF text/spreadsheet/presentation packages. Remaining gaps are exhaustive malformed boundaries, canonicalization, and legacy-append coverage across all remaining formats |
| hash-validator.test.ts | src/core/hash/validator.rs, tests/protocol_v2.rs, tests/ts_core.rs, tests/ts_v2_cli_interop.rs | Registered hash parsing and V1/V2 digest validation are present. Bidirectional fixtures now compare SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512 in JSON, canonical lowercase hex, and native-byte CBOR; broader malformed hash-field matrices remain |
| input-hardening.test.ts | V1/V2 validators, tests/cbor.rs, tests/mjksmap_hardening.rs | Partial: major byte, collection, nesting, and metadata limits exist; remaining validator fields/builders need table-driven positive and negative tests |
| majik-hash-streaming.test.ts | tests/protocol_v2.rs, tests/streaming.rs, tests/v2_streaming.rs | Substantial for bounded Rust readers and the V2 sign/verify path across SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512, including fragmented reads, tampering, expected/maximum lengths, cancellation, and protocol/root-facade dispatch; remaining TypeScript writer edge cases and shared digest fixtures remain |
| majik-hash.test.ts | tests/hash_value.rs, tests/protocol_v2.rs, tests/cbor.rs, tests/ts_v2_cli_interop.rs, scripts/generate-ts-v2-interop.mjs, scripts/verify-rust-v2-interop.mjs | Value-object coverage includes five digest algorithms, canonical JSON/hex/CBOR, Base64 compatibility, defensive copies, algorithm-sensitive equality, writer finalization, and bidirectional published TypeScript 2.0.2 fixtures. Rust accepts TypeScript CBOR tag-64 native byte strings and checks each digest independently |
| majik-signature-envelope-v2.test.ts | src/protocol/v2/envelope.rs, tests/protocol_v2_runtime.rs, tests/envelope_policy_v2.rs, tests/envelope_v2_parity.rs, tests/protocol_v2.rs | Coverage includes issuer-first policy, all six append combinations and negatives, public-key-set matching, V1 seal/revision migration, policy-v0 compatibility, revision-chain/seal verification, anchor binding, tamper detection, and sealed append rejection. New accessors expose policy/allowlist/effective algorithms, seal metadata, anchors, file versions, computed allowlist commitment, and seal info. Supported historical MJKSIG/MJKSMAP container/schema combinations are directly tested |
| majik-signature-v2-file.test.ts | src/protocol/v2/embed.rs, tests/protocol_v2_runtime.rs, tests/protocol_v2_file.rs, tests/handler_signature_matrix.rs, tests/cli.rs, tests/ts_v2_cli_interop.rs, tests/office_hardening.rs | Substantial targeted coverage: V2 embedded/detached signing, caller-trusted verification, tamper rejection across every built-in embedded-handler family, sidecar overwrite/tamper behavior, and bidirectional CLI interoperability are covered. The detached-only MSIX capability is explicit. Unsupported-MIME/malformed-input edge combinations, complete sidecar I/O failures, and the full multi-signer matrix remain |
| majik-signature-v2-tsa.test.ts | src/protocol/v2/signature.rs, tests/protocol_v2.rs, tests/tsa_payload_matrix_v2.rs, tests/signroom_v2.rs, tests/migration.rs, tests/ts_v2_cli_interop.rs | Expanded structural matrix rejects malformed nested token versions, token/identity bounds, impossible calendar/clock timestamps, malformed and noncanonical 32-byte nonces, malformed digest algorithms/lengths, and nested signature byte errors. Tests cover content/signature scopes, independently selected subject/request/token digests, trusted pinning, authority-preserving trusted-signer serialization round trips, tamper rejection, CBOR round trips, unique nonce generation, single TSA attachment, nesting limits, inclusive `validUntil`, and V1 TSA migration. Remaining: broader nested-token and migration combinations |
| majik-signature-v2.test.ts | tests/protocol_v2.rs, tests/protocol_v2_runtime.rs, tests/protocol_v2_validation_matrix.rs, tests/v2_streaming.rs, tests/public_api_v2.rs, tests/ts_v2_cli_interop.rs | V2 record shape validation covers malformed fields, versions, timestamps, hashes, key/signature sets, and trailing CBOR. New accessors cover schema/payload versions, signer/key/signature metadata, content type/hash/timestamp, optional commitments, TSA, structural validity, expiry, and embedded public-key extraction. Cross-language record fixtures cover JSON/CBOR/compact/Base64 serialization in both directions; ACVP FIPS 204/205 verification spans all parameter sets |
| majik-signature.test.ts | tests/ts_core.rs, tests/embed.rs, tests/signroom.rs, tests/ts_interop.rs, tests/envelope_policy_v2.rs, tests/ts_v2_cli_interop.rs, scripts/generate-ts-v2-interop.mjs, scripts/verify-rust-v2-interop.mjs | V1 signing/verification, expiry, TSA, multisig, embedding, detached envelopes, revisions, and typed SHA-256 metadata helpers are covered. New published-package fixture paths generate and verify both V1 signature records and V1 envelopes through JSON, CBOR, and canonical Base64 in both directions using the same Majik Key; Rust-side fixture consumers compile and the generator/reverse-verifier scripts pass syntax checks in PR CI. Actual npm-package fixture exchange is pending a master-push interop run because the expensive job is master-only |
| mjksig-cli.test.ts | tests/cli.rs, src/cli.rs, src/cli_core/io.rs, src/cli_core/operations.rs, src/cli_core/operations_v2.rs, tests/ts_v2_cli_interop.rs, .github/workflows/ci.yml | CLI JSON schemas cover exercised V1/V2 operations, map/folder partial failures, missing/unexpected map paths, detached metadata/custom output/seal round-trip, sidecar I/O failures, TSA malformed inputs, usage-vs-operation exit codes, unknown options, selectors, help/version, key backup import, and `--order` normalization. Filesystem tests cover staging, overwrite/no-clobber, contention, replacement failure, interruption, and Unix/Windows symlink boundaries; CI now also runs filesystem regressions on macOS. Both directions of published TypeScript 2.0.2 interoperability passed in #849. Remaining: OS-specific rename/TOCTOU boundaries and unrepresented command-specific diagnostics |
| mjksig-detached.test.ts | tests/embed.rs, tests/streaming.rs, tests/cbor.rs | Partial: detached signing, verification, sidecars, maps, expiry/order and revision behavior have representative coverage; the full fixture and failure matrix remains |
| mjksig-file-handler.test.ts | tests/embed.rs, tests/handler_matrix.rs, tests/handler_mutation_matrix.rs, tests/handler_signature_matrix.rs, tests/ts_interop.rs, tests/ts_v2_cli_interop.rs, tests/office_hardening.rs | Structural format coverage includes declared MIME claims, malformed/truncated PDF/PNG/JPEG/MP4/FLAC, metadata replacement, OOXML/ODF packages, Office ZIP hardening, and V2 trusted-key sign/verify/tamper across built-in handlers. Mutation coverage ports the Text/PDF/JPEG/WAV/MP3/Office families and now explicitly rejects parseable embedded-envelope tampering in PNG, ODF, MP4, FLAC, and Matroska. MSIX/Appx remains detached-only; remaining canonicalization, malformed/trailing-data, and legacy-append combinations remain |
| mjksmap-hardening.test.ts | tests/mjksmap_hardening.rs, tests/mjksmap_logical_v2.rs | Substantial: path traversal/control/length, normalization collisions, V1 path matching/tampering/relocation/not-found, immutable V1 upsert/removal, digest and metadata validation, count, V2 root-hash tampering, pre-hash JSON normalization, container framing, CBOR and JSON bounds are tested; remaining malformed archive/fixture-corpus edge combinations remain |
| mjksmap-v2.test.ts | src/protocol/v2/mjksmap.rs, tests/mjksmap_logical_v2.rs, tests/protocol_v2_runtime.rs, tests/migration.rs, tests/migration_latest.rs, tests/inspection.rs, tests/mjksmap_builder_v2.rs, tests/protocol_version_wire_boundaries.rs, tests/cli.rs | Logical/reader coverage includes typed hashes, normalized lookup, immutable replacement/removal, duplicate normalized JSON paths, algorithm-aware lookup, duplicate-content lookup, path-exact V2 `resolve`, root commitment tampering, CBOR framing, and V1 migration. New V2 accessors expose schema version, creation time, and typed root hash; the container matrix covers supported V1/V2 MJKSMAP JSON/CBOR combinations and migration |
| mjksmap.test.ts | tests/mjksmap_hardening.rs, tests/embed.rs, tests/cli.rs | Substantial targeted logical coverage: immutable upsert/removal, Windows path normalization, path lookup, content-hash lookup, path_match/path_tampered/relocated/not_found outcomes, batch sign/verify, map creation/co-signing JSON contracts, and missing/unexpected file results; real fixture-corpus parity and remaining require-all-present/authorized-key failure combinations remain |
| office-hardening.test.ts | src/core/embed/zipio.rs, src/core/embed/handlers/office.rs, tests/embed.rs, tests/office_hardening.rs, tests/handler_matrix.rs | Targeted adversarial Office ZIP coverage includes duplicate names, local/central name disagreement, reused local offsets/overlap, declared-size disagreement, unsupported compression, CRC mismatch, compressed-input/entry-count/expansion limits, a high-ratio DEFLATE expansion bomb, and traversal-named entries remaining virtual during in-memory round trips. OOXML Word/Excel/PowerPoint plus all three ODF MIME families now have package-sniff and round-trip fixtures; the full Office archive/MIME mutation matrix remains open |
| protocol-compatibility-hardening.test.ts | tests/cbor.rs, tests/ts_interop.rs, tests/public_api_v2.rs, tests/protocol_v2_validation_matrix.rs, tests/protocol_version_wire_boundaries.rs, tests/historical_signroom_migration.rs, tests/ts_v2_cli_interop.rs, V1/V2 protocol handlers | Compatibility includes cross-generation JSON/raw-CBOR rejection, unsupported schemas/policy versions, wire-ID rejection, no-downgrade paths, historical SignRoom PDF migration, supported MJKSIG/MJKSMAP container/schema combinations, and bidirectional V2 serializer/hash fixtures. Bidirectional V1 signature-record and envelope JSON/CBOR/canonical-Base64 fixture paths are implemented and Rust-compiled; live published-package execution remains pending master interop |
| security-adversarial.test.ts | src/core/security/untrusted_input.rs, tests/cbor.rs, tests/mjksmap_hardening.rs, tests/security_hardening.rs | Partial with language-specific exclusions: malformed JSON/CBOR shape and bounded-parser cases map to Rust; JS getters, proxies, inherited properties, and sparse arrays cannot exist in parsed serde values and must not be imitated |
| signature-algorithms.test.ts | src/core/signature/algorithms.rs, src/core/signature/handler.rs, tests/protocol_v2.rs, tests/signature_registry.rs, tests/falcon_round3.rs, tests/fips_acvp.rs, tests/fixtures/ml_dsa_acvp_fips204.json, tests/fixtures/slh_dsa_acvp_fips205.json, tests/ts_v2_cli_interop.rs, scripts/generate-ts-v2-interop.mjs, scripts/verify-rust-v2-interop.mjs | Substantial registry/primitive coverage: canonical sorted listing, invalid/duplicate selections, exact sizes for all 18 registered algorithms, TypeScript selection limits, FN-DSA and non-signature KEM/hash rejection, padded Falcon Round 3, RFC 8032 Ed25519 KAT, and seeded bidirectional Noble↔Rust interoperability across ML-DSA and all twelve SLH-DSA parameter sets. Independent NIST ACVP pure external-interface sigVer coverage now includes positive vectors for ML-DSA-44/65/87 and all twelve SLH-DSA parameter sets, negative vectors for all three ML-DSA sets plus SHA2/SHAKE SLH-DSA cases, and explicit context-mismatch rejection. ACVP keyGen is Majik Key-owned; exact ACVP sigGen randomness control is not exposed by the Majik Signature public API. Direct V1/V2 JSON/raw-CBOR generation boundaries and unsupported FN-DSA/KEM/hash/unknown algorithm identifiers are now rejected; additional historical payload/container combinations remain open |
| signature-validator.test.ts | src/core/signature/validator.rs, src/protocol/v1/validator.rs, tests/ts_core.rs, tests/protocol_v2.rs, tests/signature_registry.rs | Primitive coverage checks all 18 registry sizes, malformed/noncanonical Base64, key-versus-signature errors, owned copies, zeroizing private-key copies, typed V1 legacy Base64 hash accessors, and RFC 8032 Ed25519 verification/tamper rejection. Broader malformed canonical-hex/JSON/CBOR matrices remain |
| signroom-session-v2.test.ts | src/protocol/v2/session.rs, src/core/session_context.rs, tests/signroom_v2.rs | Targeted coverage includes multi-participant signing, independent algorithm profiles under issuer policy, distinct and authoritative challenge/session context validation, repeated challenge-ID rejection across participants in one supplied envelope, signed latest revision chains, unsigned latest-revision rejection, pinned signature-scope TSA attestation, and per-participant required/trusted TSA policies. Persistent one-time challenge consumption is service-owned; broader cross-session replay and TSA orchestration combinations remain |
| signroom-session.test.ts | tests/signroom.rs | Substantial V1 coverage: context binding, digest-only checks, TSA pinning, sidecars, challenge data and file-version flows; all TS participant/replay failure combinations still need explicit tests |
| streaming-hash.test.ts | tests/streaming.rs, src/core/hash/streaming | Substantial: SHA-256 reader chunking, 25 MiB and virtual multi-GiB streams, length/max/cancel/progress, errors, batch modes, and interrupted reads have coverage; V2 algorithm-agile reader hashing is additionally exercised by tests/v2_streaming.rs; Blob-specific cases are API-inapplicable |
| streaming-stress.test.ts | tests/streaming.rs | Partial-to-substantial: bounded reader behavior, cancellation, chunk-size checks and large virtual readers exist; reproduce every TS chunk threshold and cancellation-yield boundary where meaningful |
| utils.test.ts | src/utils/migration.rs, tests/migration.rs, tests/migration_latest.rs, tests/ts_v2_cli_interop.rs | `migrate_to_latest` covers typed V1/V2 signatures, envelopes, and MJKSMAP instances (all six typed variants), V1/V2 JSON models, JSON text, and binary MJKSIG/MJKSMAP. Tests preserve V1 `payloadVersion` and nested TSA signature bytes, validate V2 MJKSMAP roots, reject malformed/non-MJKSIG inputs, and check current-container re-encoding. Broader historical V1 fixture combinations remain |
| utils/builders.test.ts | src/utils/mjksmap.rs, tests/mjksmap_hardening.rs, tests/mjksmap_builder_v2.rs | Partial-to-substantial: V2 buffered and reader builders produce the same canonical entry and reject content/MIME/path/signer-hash mismatches plus expected-length, maximum-length, and cancellation failures; remaining snapshot, relocation, and broader TypeScript builder preconditions remain |
| utils/inspection.test.ts | src/utils/inspection.rs, tests/inspection.rs, tests/public_api_v2.rs | Structural inspection covers V1/V2 signature, envelope, and MJKSMAP JSON/binary versions, malformed/truncated inputs, and over-limit declared MJKSIG/MJKSMAP payload lengths without allocating the claimed payload. JSON-text mode covers `Json`, validation-disabled, malformed, and non-object roots; public getters expose record validity/expiry and envelope/map metadata. Remaining inspection result/limit parity remains |
| whitespace-parity.test.ts | tests/collate.rs, tests/whitespace_parity.rs, src/core/text.rs, src/core/session_context.rs, src/protocol/v1/mjksmap.rs | Covered for the suite's current assertions: locale/collation ordering; MJKSMAP paths trim U+FEFF but preserve U+0085; SignRoom session/challenge IDs accept U+0085 but reject U+FEFF at the boundary. Broader Unicode normalization is not part of the TypeScript contract |

## Rust-specific hardening in this branch

- V1 and V2 signing wrap the temporary owned private-key buffers returned by
  MajikKey::get_private_key in Zeroizing immediately. Primitive adapters already
  zeroize their fixed-size temporary secret arrays.
- SignatureValidator returns owned private-key copies in Zeroizing storage for
  both raw-byte and canonical-Base64 inputs; public-key/signature raw-byte inputs
  are copied before use.
- The crate root uses #![forbid(unsafe_code)]. This applies to this crate's
  source, not to unsafe internals in dependencies or the operating system.
- CLI file reads have explicit ceilings: 256 MiB per file, 16 MiB for JSON
  key/metadata files, and 512 MiB for a buffered folder batch. Folder traversal
  also limits file count, visited entries, and nesting depth.
- CLI output uses same-directory staging. No-overwrite is an atomic
  persist_noclobber operation; overwrite stages and syncs before persist.
- ZIP helpers cap compressed input/output at 576 MiB, uncompressed expansion at
  512 MiB, and entry count at 10,000; actual entry reads stop at declared size
  plus one byte, ZIP32 conversions are checked, and large buffers use fallible
  reservations.
- Tests cover parser panic resistance over a deterministic adversarial corpus,
  concurrent immutable registry/hash use, concurrent output contention,
  symlink refusal, ZIP size accounting, and interrupted readers.

## Limits of the security claims

Safe Rust prevents many classes of memory unsafety in this crate, but it does
not guarantee that every operation can recover from allocation failure or
that the process can never run out of memory. Some allocations are owned by
dependencies or standard-library components and do not expose fallible APIs.
The limits above reduce the amount of untrusted data the CLI and archive
helpers buffer; they are not a universal process-wide memory governor.

Path metadata checks reject ordinary symlink inputs, but a hostile process
that can concurrently mutate a directory may still race path inspection and
open. Fully race-resistant handling of attacker-writable directories needs
platform-specific descriptor-relative, no-follow APIs and a clearly defined
filesystem trust boundary. The library does not claim to be a filesystem
sandbox.

Zeroization reduces the lifetime of SDK-owned temporary secret copies. It
cannot guarantee removal of compiler-created register copies, swap, crash
dumps, allocator remnants outside the wrapped allocation, hardware snapshots,
or copies retained inside key-management/dependency implementations.
Applications should still lock or destroy key objects through their key-management
API, protect process memory, and avoid logging secret material.

## Remaining high-priority parity work

The active checklist is [STAGE_1_PARITY_FOLLOW_UP.md](STAGE_1_PARITY_FOLLOW_UP.md). PR #18 has additionally delivered and Rust-tested: all six typed `migrate_to_latest` object inputs; non-MJKSIG rejection at the legacy signature migration boundary; over-limit declared MJKSIG/MJKSMAP inspection rejection; and embedded-envelope tamper rejection for PNG, ODF, MP4, FLAC, and Matroska. It also now contains bidirectional V1 signature-record and envelope JSON/CBOR/canonical-Base64 fixture paths; PR CI compiles those paths, but the generated fixtures are not exercised until the master-only package-interoperability job runs.

The following work remains open:

1. Finish remaining TypeScript convenience/static helper overloads with meaningful Rust equivalents and inspection result/limit parity; preserve JavaScript-only Blob metadata and object-snapshot behavior as explicit API-shape exclusions.
2. Execute the implemented bidirectional V1 signature-record and envelope JSON/CBOR/canonical-Base64 fixture exchange on a master-push interop run, then expand additional V1 migration, historical-container, malformed-field, and parameterized payload fixtures beyond the current supported matrix.
3. Complete still-unrepresented CLI command-specific diagnostics/operation-failure JSON schemas and exit-code comparisons; platform/interop jobs are configured to run on pushes to `master`, while PR events run Rust fmt/Clippy/tests/docs.
4. Expand format-specific malformed/truncated/trailing-data, canonicalization, and legacy-append matrices beyond the current Text/PDF/JPEG/WAV/MP3/Office mutation port and the added PNG/ODF/MP4/FLAC/Matroska tamper checks. MSIX/Appx remains detached-only.
5. Finish remaining TSA nested-token/migration combinations and SignRoom cross-session replay/TSA orchestration. Persistent one-time challenge consumption remains service-owned.
6. Complete remaining migration failure/precondition and utility cases. JavaScript Blob metadata and object snapshot semantics remain API-shape differences.
7. Keep ACVP standards vectors separate from seeded interoperability: keyGen belongs to Majik Key and exact sigGen randomness is not exposed by the Majik Signature public API.

**Latest PR-head validation:** Head `be5828f5f0fe4f29fefef97df6dacb33a0f85cca` passed both interop-script syntax checks, Rust formatting, strict Clippy, all workspace tests, and docs in [CI run #883](https://github.com/Majikah/majik-signature-rs/actions/runs/48731179962). The Windows, macOS, and published-package jobs were skipped for this PR event. The full four-job workflow passed earlier on head `72cf60c6eb039315d0edbbbf5fd72db1e18be8c3` in [run #849](https://github.com/Majikah/majik-signature-rs/actions/runs/48722746565); the three gated jobs also passed individually on head `e82c16f6d6e47376310c66deaffb30238aac4346` in [run #858](https://github.com/Majikah/majik-signature-rs/actions/runs/48725912267), though that run's core `ci` job was cancelled. Those earlier runs predate the newest V1 envelope fixtures. The V1 record/envelope fixture paths compile in PR CI, but their fixture-dependent tests skip without `MAJIK_TS_INTEROP_DIR`; live published-package execution remains pending a master-push run.

## Test commands

~~~bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
~~~
