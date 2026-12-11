# TypeScript ↔ Rust Test Parity Audit

This file tracks the TypeScript SDK and its Rust port:
- TypeScript: https://github.com/Majikah/majik-signature
- Rust: https://github.com/Majikah/majik-signature-rs

**Snapshot:** 11 December 2026. PR #17 is merged as `08616d9ecc2540e058f9a092cc846fa9f260e1b8`; it landed the Stage 1 parity foundation and hardening tranche, not exhaustive parity. The TypeScript workflow pin is the exact merged TypeScript PR #19 commit `0f9a1897bef45db6d11f6d112bfbd61b1af091d6`; TypeScript PR #18 is closed without merging. This audit records suite-by-suite implementation evidence and language-specific exclusions. The active remaining acceptance checklist is [STAGE_1_PARITY_FOLLOW_UP.md](STAGE_1_PARITY_FOLLOW_UP.md); do not treat this table or the merged PR as a claim that every Vitest assertion is ported.

This audit distinguishes seeded cross-language interoperability fixtures from independent standards known-answer tests. The fixture generator is executed against the exact TypeScript 2.0.1 commit pinned by CI; it is not a floating-main test.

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
| cbor.test.ts | tests/cbor.rs, tests/fixtures/ts_cbor.json, tests/protocol_version_wire_boundaries.rs: V1 signature/envelope CBOR conversion, native byte strings, optional fields, malformed shapes, schema validation, TypeScript fixtures, MJKSIG v1/v2 containers, and explicit V1/V2 record/envelope JSON+CBOR cross-generation rejection | Covered for the direct versioned parser boundary; additional historical payload and unsupported logical schema/policy-version fixtures remain open |
| cbor-hardening.test.ts | tests/cbor.rs, src/core/cbor/cbor.rs: malformed/truncated CBOR, duplicate/non-text keys, tags, trailing items, container framing, payload lengths, byte-slice offset parity | Covered for Rust slice semantics; JS ArrayBuffer/view edge cases are not literal Rust APIs |
| envelope-handler.test.ts | src/protocol/envelope_handler.rs, src/protocol/protocol_handler.rs, src/protocol/v1/handler.rs, src/protocol/v2/handler.rs, tests/public_api_v2.rs, tests/envelope_policy_v2.rs | Shared typed file-handler contract, V1/V2 generic and streaming dispatch, and versioned embedded/detached, seal, TSA, and SignRoom facades are covered. Remaining TypeScript convenience overloads and selected malformed-input / policy-negative combinations remain |
| fix/fix_0_4_1.test.ts | tests/embed.rs, tests/ts_interop.rs, tests/text_handler_hardening.rs, format handlers | Partial: byte-exact text round trips, BOM/invalid-UTF-8 preservation, strict line endings, marker planting, and diagnostics are explicitly covered; legacy append and other format-specific regressions remain |
| fix/text-handler.test.ts | src/core/embed/handlers/text.rs, tests/embed.rs, tests/text_handler_hardening.rs | Substantial targeted byte coverage: marker planting, BOM, invalid UTF-8 and U+FFFD distinction, strict LF/CRLF plus trailing-byte rejection, diagnostic behavior, noncanonical Base64, and deterministic arbitrary-byte round trips; remaining whitespace and legacy append cases are open |
| handler.test.ts | tests/embed.rs, tests/ts_interop.rs, tests/handler_matrix.rs, tests/handler_mutation_matrix.rs, tests/handler_signature_matrix.rs | Structural matrix covers built-in handler MIME claims, cross-format unrelated declared-MIME hints for every signature-detectable built-in handler, and format-specific malformed/mutation behavior. Text/markup uses MIME-family routing rather than magic-byte sniffing. A pinned TypeScript 2.0.1 mutation matrix is ported for text, PDF, JPEG, WAV, MP3, and OOXML Word, including detached marker/PDF attacks and a five-byte WAV append. MSIX is detected but explicitly detached-only. The V2 matrix signs each supported family, verifies with a caller-pinned signer, and rejects payload mutations across text, PDF, PNG, JPEG, WAV, MP3, MP4, FLAC, Matroska, OOXML Word/Excel/PowerPoint, and ODF text/spreadsheet/presentation packages. Remaining gaps are exhaustive malformed boundaries, canonicalization, and legacy-append coverage across all remaining formats |
| hash-validator.test.ts | src/core/hash/validator.rs, tests/protocol_v2.rs, tests/ts_core.rs | Partial: registered hash parsing and V1/V2 digest validation are present; every malformed/canonical JSON and CBOR vector needs an explicit matrix |
| input-hardening.test.ts | V1/V2 validators, tests/cbor.rs, tests/mjksmap_hardening.rs | Partial: major byte, collection, nesting, and metadata limits exist; remaining validator fields/builders need table-driven positive and negative tests |
| majik-hash-streaming.test.ts | tests/protocol_v2.rs, tests/streaming.rs, tests/v2_streaming.rs | Substantial for bounded Rust readers and the V2 sign/verify path across SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512, including fragmented reads, tampering, expected/maximum lengths, cancellation, and protocol/root-facade dispatch; remaining TypeScript writer edge cases and shared digest fixtures remain |
| majik-hash.test.ts | tests/hash_value.rs, tests/protocol_v2.rs, tests/cbor.rs | Substantial value-object coverage: SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512 known-answer vectors, canonical JSON and CBOR byte strings, explicit Base64 compatibility, legacy hex normalization, defensive copies, algorithm-sensitive equality, and writer finalization |
| majik-signature-envelope-v2.test.ts | src/protocol/v2/envelope.rs, tests/protocol_v2_runtime.rs, tests/envelope_policy_v2.rs, tests/envelope_v2_parity.rs, tests/protocol_v2.rs | Targeted coverage includes issuer-first policy signing, policy-hash commitment/tamper rejection, all six signer-rule × algorithm-rule append combinations, negative allowlist identity/issuer-profile/algorithm-allowlist cases, exact public-key-set matching, permitted subsets, V1 seal/revision-link preservation across V2 migration, policy-v0 seal-preimage compatibility through JSON/CBOR, revision-chain/seal verification, chain-anchor digest binding, tamper detection, and sealed-envelope append rejection without mutation. Remaining: detached-sidecar direct I/O failure matrix, unsupported policy-version combinations beyond covered deserialization/legacy-v0 cases, and broader shared CBOR fixtures |
| majik-signature-v2-file.test.ts | src/protocol/v2/embed.rs, tests/protocol_v2_runtime.rs, tests/protocol_v2_file.rs, tests/handler_signature_matrix.rs, tests/cli.rs, tests/ts_v2_cli_interop.rs, tests/office_hardening.rs | Substantial targeted coverage: V2 embedded/detached signing, caller-trusted verification, tamper rejection across every built-in embedded-handler family, sidecar overwrite/tamper behavior, and bidirectional CLI interoperability are covered. The detached-only MSIX capability is explicit. Unsupported-MIME/malformed-input edge combinations, complete sidecar I/O failures, and the full multi-signer matrix remain |
| majik-signature-v2-tsa.test.ts | src/protocol/v2/signature.rs, tests/protocol_v2.rs, tests/tsa_payload_matrix_v2.rs, tests/signroom_v2.rs, tests/migration.rs, tests/ts_v2_cli_interop.rs | Expanded structural matrix rejects malformed nested token versions, token/identity bounds, impossible calendar/clock timestamps, malformed and noncanonical 32-byte nonces, malformed digest algorithms/lengths, and nested signature byte errors. Tests cover content/signature scopes, independently selected subject/request/token digests, trusted pinning, authority-preserving trusted-signer serialization round trips, tamper rejection, CBOR round trips, unique nonce generation, single TSA attachment, nesting limits, inclusive `validUntil`, and V1 TSA migration. Remaining: broader nested-token and migration combinations |
| majik-signature-v2.test.ts | tests/protocol_v2.rs, tests/protocol_v2_runtime.rs, tests/protocol_v2_validation_matrix.rs, tests/v2_streaming.rs, tests/ts_v2_cli_interop.rs | Expanded V2 record-shape matrix now rejects invalid record/payload versions, signer/timestamp/hash/validUntil boundaries, empty/incomplete/unsorted key and signature sets, malformed key/signature encodings, unknown/missing JSON fields, and trailing CBOR items; baseline JSON/CBOR round trips are asserted. Existing coverage includes the default hybrid profile, trusted-key verification, tamper rejection, five reader hash choices, Falcon-512/1024 padded Round 3, and seeded bidirectional ML-DSA/SLH-DSA primitive interoperability for all 15 supported parameter sets. Independent standards KATs and broader cross-generation wire/migration fixtures remain |
| majik-signature.test.ts | tests/ts_core.rs, tests/embed.rs, tests/signroom.rs, tests/ts_interop.rs | Partial-to-substantial V1 coverage: basic signing, verification, expiry, TSA, multisig, file embedding, detached envelopes, and some revisions are covered; the full assertion and fixture matrix is not one-to-one |
| mjksig-cli.test.ts | tests/cli.rs, src/cli.rs, src/cli_core/io.rs, src/cli_core/operations.rs, src/cli_core/operations_v2.rs, tests/ts_v2_cli_interop.rs, .github/workflows/ci.yml | CLI contract now has explicit JSON schema tests for `can-sign`, V1/V2 single-file sign/verify/inspect/seal, embedded folder, detached folder, map creation/co-signing, and partial-success failures; it also covers map missing/unexpected paths, V2 detached metadata/custom output/seal round-trip, missing/malformed/directory-path detached sidecars, malformed V1/V2 TSA token input, operation-vs-usage exits, all-command unknown options, conflicting selectors, help/version, Majik Key backup import, exact `--order` normalization and exact TypeScript-compatible usage diagnostics. Filesystem tests cover same-directory staging, sync-before-persist, overwrite/no-clobber, 12-writer contention, output-commit failure, interruption, and Unix/Windows symlink boundaries. Windows and bidirectional pinned-source interoperability are workflow jobs. Remaining: uncovered OS-specific rename/TOCTOU boundaries and any still-unrepresented operation-failure diagnostic family |
| mjksig-detached.test.ts | tests/embed.rs, tests/streaming.rs, tests/cbor.rs | Partial: detached signing, verification, sidecars, maps, expiry/order and revision behavior have representative coverage; the full fixture and failure matrix remains |
| mjksig-file-handler.test.ts | tests/embed.rs, tests/handler_matrix.rs, tests/handler_signature_matrix.rs, tests/ts_interop.rs, tests/ts_v2_cli_interop.rs, tests/office_hardening.rs | Structural format matrix checks all declared MIME claims; malformed PDF/PNG and truncated JPEG/MP4/FLAC handling; metadata replacement and media round trips; OOXML/ODF package detection; Office ZIP adversarial inputs; and V2 trusted-key sign/verify/tamper coverage across all built-in handlers. Cross-format unsupported declared-MIME hints are covered for every signature-detectable built-in format (with TextHandler explicitly MIME-routed); exhaustive canonicalization and remaining legacy append cases remain open |
| mjksmap-hardening.test.ts | tests/mjksmap_hardening.rs, tests/mjksmap_logical_v2.rs | Substantial: path traversal/control/length, normalization collisions, V1 path matching/tampering/relocation/not-found, immutable V1 upsert/removal, digest and metadata validation, count, V2 root-hash tampering, pre-hash JSON normalization, container framing, CBOR and JSON bounds are tested; remaining batch and malformed archive/builder cases remain |
| mjksmap-v2.test.ts | src/protocol/v2/mjksmap.rs, tests/mjksmap_logical_v2.rs, tests/protocol_v2_runtime.rs, tests/migration.rs, tests/migration_latest.rs, tests/inspection.rs, tests/mjksmap_builder_v2.rs, tests/cli.rs | Logical/reader coverage includes typed hashes, normalized lookup, immutable replacement/removal, duplicate normalized JSON paths, algorithm-aware hash lookup, all-candidate duplicate-content lookup, TypeScript-compatible path-exact `resolve`, root commitment tampering/hashless normalization, CBOR framing, V1 migration and inspection. Builder tests compare buffered/reader output and reject content/MIME/path/signer-hash mismatch, expected/max-length failures, cancellation, short input, and source errors. CLI tests cover map fail-fast/continue-on-error creation and co-sign, partial failures, missing/unexpected files, duplicate-content ambiguity, and path-exact V2 behavior |
| mjksmap.test.ts | tests/mjksmap_hardening.rs, tests/embed.rs, tests/cli.rs | Substantial targeted logical coverage: immutable upsert/removal, Windows path normalization, path lookup, content-hash lookup, path_match/path_tampered/relocated/not_found outcomes, batch sign/verify, map creation/co-signing JSON contracts, and missing/unexpected file results; real fixture-corpus parity, require-all-present/authorized-key failures, and map batch continue-on-error cases remain |
| office-hardening.test.ts | src/core/embed/zipio.rs, src/core/embed/handlers/office.rs, tests/embed.rs, tests/office_hardening.rs, tests/handler_matrix.rs | Targeted adversarial Office ZIP coverage includes duplicate names, local/central name disagreement, reused local offsets/overlap, declared-size disagreement, unsupported compression, CRC mismatch, compressed-input/entry-count/expansion limits, a high-ratio DEFLATE expansion bomb, and traversal-named entries remaining virtual during in-memory round trips. OOXML Word/Excel/PowerPoint plus all three ODF MIME families now have package-sniff and round-trip fixtures; the full Office archive/MIME mutation matrix remains open |
| protocol-compatibility-hardening.test.ts | tests/cbor.rs, tests/ts_interop.rs, tests/public_api_v2.rs, tests/protocol_v2_validation_matrix.rs, V1/V2 protocol handlers | Targeted compatibility coverage: selected V1/TypeScript wire fixtures, unknown schema rejection, V1/V2 trust separation, compact/stream verification no-downgrade, direct cross-generation record/envelope JSON and CBOR rejection (`tests/protocol_version_wire_boundaries.rs`), unsupported FN-DSA/KEM/hash/unknown algorithm ID rejection in V2 JSON and CBOR record wire data, legacy V1 MJKSIG import through the V2 loader with payload preservation, malformed logical V2 rejected inside both legacy JSON and current-CBOR MJKSIG containers without V1 fallback, MJKSMAP header/version no-downgrade, migration/inspection rejection, and a 16 MiB UTF-8 JSON facade limit. Broader canonical hex/JSON/CBOR and remaining historical payload fixture combinations remain |
| security-adversarial.test.ts | src/core/security/untrusted_input.rs, tests/cbor.rs, tests/mjksmap_hardening.rs, tests/security_hardening.rs | Partial with language-specific exclusions: malformed JSON/CBOR shape and bounded-parser cases map to Rust; JS getters, proxies, inherited properties, and sparse arrays cannot exist in parsed serde values and must not be imitated |
| signature-algorithms.test.ts | src/core/signature/algorithms.rs, src/core/signature/handler.rs, tests/protocol_v2.rs, tests/signature_registry.rs, tests/falcon_round3.rs, tests/fips_acvp.rs, tests/fixtures/ml_dsa_acvp_fips204.json, tests/fixtures/slh_dsa_acvp_fips205.json, tests/ts_v2_cli_interop.rs, scripts/generate-ts-v2-interop.mjs, scripts/verify-rust-v2-interop.mjs | Substantial registry/primitive coverage: canonical sorted listing, invalid/duplicate selections, exact sizes for all 18 registered algorithms, TypeScript selection limits, FN-DSA and non-signature KEM/hash rejection, padded Falcon Round 3, RFC 8032 Ed25519 KAT, and seeded bidirectional Noble↔Rust interoperability across ML-DSA and all twelve SLH-DSA parameter sets. Independent NIST ACVP pure external-interface sigVer coverage now includes positive vectors for ML-DSA-44/65/87 and all twelve SLH-DSA parameter sets, negative vectors for all three ML-DSA sets plus SHA2/SHAKE SLH-DSA cases, and explicit context-mismatch rejection. ACVP keyGen is Majik Key-owned; exact ACVP sigGen randomness control is not exposed by the Majik Signature public API. Broader cross-version/unsupported-algorithm wire and migration vectors remain open |
| signature-validator.test.ts | src/core/signature/validator.rs, src/protocol/v1/validator.rs, tests/ts_core.rs, tests/protocol_v2.rs, tests/signature_registry.rs | Substantial primitive coverage: all 18 registry sizes are checked for public/private/signature material in raw and canonical-Base64 forms; malformed/noncanonical Base64, key-versus-signature errors, owned raw-byte copies, zeroizing private-key copies, and RFC 8032 Ed25519 verification/tamper rejection are covered; remaining canonical hex, JSON/CBOR, and cross-language serialization vectors remain |
| signroom-session-v2.test.ts | src/protocol/v2/session.rs, src/core/session_context.rs, tests/signroom_v2.rs | Targeted coverage includes multi-participant signing, independent algorithm profiles under issuer policy, distinct and authoritative challenge/session context validation, repeated challenge-ID rejection across participants in one supplied envelope, signed latest revision chains, unsigned latest-revision rejection, pinned signature-scope TSA attestation, and per-participant required/trusted TSA policies. Persistent one-time challenge consumption is service-owned; broader cross-session replay and TSA orchestration combinations remain |
| signroom-session.test.ts | tests/signroom.rs | Substantial V1 coverage: context binding, digest-only checks, TSA pinning, sidecars, challenge data and file-version flows; all TS participant/replay failure combinations still need explicit tests |
| streaming-hash.test.ts | tests/streaming.rs, src/core/hash/streaming | Substantial: SHA-256 reader chunking, 25 MiB and virtual multi-GiB streams, length/max/cancel/progress, errors, batch modes, and interrupted reads have coverage; V2 algorithm-agile reader hashing is additionally exercised by tests/v2_streaming.rs; Blob-specific cases are API-inapplicable |
| streaming-stress.test.ts | tests/streaming.rs | Partial-to-substantial: bounded reader behavior, cancellation, chunk-size checks and large virtual readers exist; reproduce every TS chunk threshold and cancellation-yield boundary where meaningful |
| utils.test.ts | src/utils/migration.rs, tests/migration.rs, tests/migration_latest.rs, tests/ts_v2_cli_interop.rs | Partial-to-substantial: discriminated migrate-to-latest dispatch covers typed V1, V1/V2 JSON, JSON text, binary MJKSIG/MJKSMAP, V1 payloadVersion preservation, legacy V1 TSA canonical-payload/signature-byte preservation and trusted post-CBOR verification, current-container re-encoding, and malformed inputs; exhaustive TypeScript fixture coverage remains |
| utils/builders.test.ts | src/utils/mjksmap.rs, tests/mjksmap_hardening.rs, tests/mjksmap_builder_v2.rs | Partial-to-substantial: V2 buffered and reader builders produce the same canonical entry and reject content/MIME/path/signer-hash mismatches plus expected-length, maximum-length, and cancellation failures; remaining snapshot, relocation, and broader TypeScript builder preconditions remain |
| utils/inspection.test.ts | src/utils/inspection.rs, tests/inspection.rs | Substantial structural coverage: V1/V2 signature, envelope, and MJKSMAP JSON/binary inspection includes separate container/schema versions and unknown, unsupported, malformed, and truncated inputs. The Rust public API also inspects JSON text directly with `Json` encoding, validation-disabled mode, malformed JSON, and non-object-root results. Remaining inspection limits and full TypeScript result parity remain |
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

The TypeScript #19 compatibility dependency is resolved: the Rust workflow pins its exact merge commit and the full bidirectional CLI job passed on run #739. TypeScript #18 remains closed without merging.

1. Complete exhaustive per-command/mode JSON result schemas, remaining TSA CLI token cases, and diagnostic wording/exit-code comparisons for every error family. Help/version, unknown options on all commands, conflicting protocol flags, key backup paths, `--order` normalization, and selected stable result schemas now have dedicated tests. Windows symlink input/traversal and output race/interruption checks passed; filesystem races are still not claimed as a general sandbox.
2. Complete V2 envelope append authorization, detached-sidecar cases, exhaustive policy/version negative vectors, and broader shared JSON/CBOR fixtures. Chain-anchor digest binding, revision/seal commitments, and tamper rejection now have dedicated tests.
3. Complete remaining per-handler unsupported-MIME permutations, malformed embedded payload/trailing-data boundaries, canonicalization, and legacy append cases across formats not yet represented by the TypeScript mutation port. Text/PDF/JPEG/WAV/MP3/OOXML Word mutation cases and MSIX detached-only capability are now covered.
4. Complete TSA payload-time boundaries, malformed token payloads, trusted-signer serialization, and broader nested-token combinations. Unique generated nonces, single-token attachment, nested-depth bounds, and inclusive signature `validUntil` expiry are tested. Extend SignRoom replay/TSA orchestration beyond the duplicate challenge-ID case already covered in one supplied envelope; durable challenge consumption remains service-owned.
5. Complete MJKSMAP folder/batch continue-on-error and missing-file matrices, broader builder preconditions, and remaining inspection/migration failure combinations. JSON-text artifact inspection and cross-generation MJKSIG parser/migration boundaries now have explicit regressions.
6. Expand independent FIPS 204/205 ACVP/published vectors across more parameter sets, key generation/signature generation, and negative-vector families. Representative pure-mode positive vectors for ML-DSA-44 and SLH-DSA-SHA2-128s are now covered in `tests/fips_acvp.rs` and must remain distinct from seeded interop fixtures.
7. Finish parameterized V1/V2 signature, envelope, hash, canonical hex, CBOR, binary-container, migration, and inspection fixtures beyond the current pinned-source interoperability corpus; broader cross-version KAT/negative-vector coverage also remains.
8. The full required workflow passed on code/test head `de73122` in [CI run #739](https://github.com/Majikah/majik-signature-rs/actions/runs/48534080821), including the malformed-V2 legacy-container no-downgrade assertion, Windows symlink/race tests, and both TypeScript interoperability directions. Re-run the complete workflow after any subsequent PR change.

## Test commands

~~~bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
~~~
