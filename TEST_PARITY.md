# TypeScript ↔ Rust Test Parity Audit

This file tracks the TypeScript SDK and its Rust port:
- TypeScript: https://github.com/Majikah/majik-signature
- Rust: https://github.com/Majikah/majik-signature-rs

**Snapshot:** 10 December 2026. Implementation/test commit
`4265d911c447d3cfd712afda36f3fc7c7db78b38` passed all three jobs in
[CI run #700](https://github.com/Majikah/majik-signature-rs/actions/runs/48470075438):
Rust fmt/Clippy/workspace tests/docs, Windows CLI path containment, and
bidirectional TypeScript 2.0.1 ↔ Rust CLI interoperability. The Falcon tests
prove Noble-generated Falcon-512/1024 padded Round 3 signatures verify in Rust
and Rust-generated signatures verify in Noble/TypeScript using TypeScript key
material. Registry limits now match TypeScript (32 algorithms, 64-character
IDs). This is not a claim of complete TypeScript assertion parity. The
workflow is pinned to TypeScript commit
`d1829ee6c0074ace46e56b9d6a65c8d7b4a8005d`, the head of Draft TypeScript
[PR #19](https://github.com/Majikah/majik-signature/pull/19); merge #19 and
repin to its exact merged commit before merging Rust PR #17. TypeScript
[PR #18](https://github.com/Majikah/majik-signature/pull/18) is closed and
superseded by the padded Falcon Round 3 compatibility change.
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
| cbor.test.ts | tests/cbor.rs, tests/fixtures/ts_cbor.json: V1 signature/envelope CBOR conversion, native byte strings, optional fields, malformed shapes, schema validation, TypeScript fixture verification, and MJKSIG v1/v2 containers | Covered for current V1 CBOR contract; expanded V2 envelope CBOR remains open |
| cbor-hardening.test.ts | tests/cbor.rs, src/core/cbor/cbor.rs: malformed/truncated CBOR, duplicate/non-text keys, tags, trailing items, container framing, payload lengths, byte-slice offset parity | Covered for Rust slice semantics; JS ArrayBuffer/view edge cases are not literal Rust APIs |
| envelope-handler.test.ts | src/protocol/envelope_handler.rs, src/protocol/protocol_handler.rs, src/protocol/v1/handler.rs, src/protocol/v2/handler.rs, tests/public_api_v2.rs | Substantial for the shared typed file-handler contract, V1/V2 generic dispatch, streaming dispatch, and versioned embedded/detached, seal, TSA, and SignRoom facades; remaining TypeScript convenience overloads and exhaustive malformed-input/policy vectors remain |
| fix/fix_0_4_1.test.ts | tests/embed.rs, tests/ts_interop.rs, tests/text_handler_hardening.rs, format handlers | Partial: byte-exact text round trips, BOM/invalid-UTF-8 preservation, strict line endings, marker planting, and diagnostics are explicitly covered; legacy append and other format-specific regressions remain |
| fix/text-handler.test.ts | src/core/embed/handlers/text.rs, tests/embed.rs, tests/text_handler_hardening.rs | Substantial targeted byte coverage: marker planting, BOM, invalid UTF-8 and U+FFFD distinction, strict LF/CRLF plus trailing-byte rejection, diagnostic behavior, noncanonical Base64, and deterministic arbitrary-byte round trips; remaining whitespace and legacy append cases are open |
| handler.test.ts | tests/embed.rs, tests/ts_interop.rs | Partial: representative embedded/detached integrity cases exist; the full deterministic mutation matrix is not yet mirrored |
| hash-validator.test.ts | src/core/hash/validator.rs, tests/protocol_v2.rs, tests/ts_core.rs | Partial: registered hash parsing and V1/V2 digest validation are present; every malformed/canonical JSON and CBOR vector needs an explicit matrix |
| input-hardening.test.ts | V1/V2 validators, tests/cbor.rs, tests/mjksmap_hardening.rs | Partial: major byte, collection, nesting, and metadata limits exist; remaining validator fields/builders need table-driven positive and negative tests |
| majik-hash-streaming.test.ts | tests/protocol_v2.rs, tests/streaming.rs, tests/v2_streaming.rs | Substantial for bounded Rust readers and the V2 sign/verify path across SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512, including fragmented reads, tampering, expected/maximum lengths, cancellation, and protocol/root-facade dispatch; remaining TypeScript writer edge cases and shared digest fixtures remain |
| majik-hash.test.ts | tests/hash_value.rs, tests/protocol_v2.rs, tests/cbor.rs | Substantial value-object coverage: SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512 known-answer vectors, canonical JSON and CBOR byte strings, explicit Base64 compatibility, legacy hex normalization, defensive copies, algorithm-sensitive equality, and writer finalization |
| majik-signature-envelope-v2.test.ts | src/protocol/v2/envelope.rs, tests/protocol_v2_runtime.rs, tests/envelope_policy_v2.rs, tests/envelope_v2_parity.rs | Substantial targeted coverage: issuer-first policy signing, policy-hash commitment/tamper rejection, allowlisted participants and algorithm subsets, trusted-key-profile mismatch, V1 seal/revision-link preservation across V2 migration, V2 policy-v0 seal-preimage compatibility through JSON/CBOR, selected hash algorithms for allowlist/revision-entry/revision-chain/seal commitments, and canonical algorithm-union derivation; append authorization, chain anchors, detached sidecars, exhaustive policy/version combinations, and broader shared V2 CBOR fixtures remain |
| majik-signature-v2-file.test.ts | src/protocol/v2/embed.rs, tests/protocol_v2_runtime.rs, tests/cli.rs, tests/ts_v2_cli_interop.rs, tests/office_hardening.rs | Partial-to-substantial: V2 embedded/detached signing and verification, sidecar overwrite/tamper behavior, and bidirectional CLI interoperability are covered; all per-handler MIME/malformed-input cases, complete sidecar failure vectors, and the full multi-signer matrix remain |
| majik-signature-v2-tsa.test.ts | src/protocol/v2/signature.rs, tests/protocol_v2.rs, tests/signroom_v2.rs, tests/migration.rs, tests/ts_v2_cli_interop.rs | Substantial targeted coverage: content/signature scopes, independently selected subject/request/token digest algorithms, trusted pinning, tamper rejection, CBOR round trip, canonical 32-byte nonce validation, malformed/short/noncanonical nonce rejection, timestamp validation, token-ID bounds, TSA identity binding, and V1 TSA migration preserving the original V1 canonical payload/nested signature bytes with trusted verification after CBOR; nonce uniqueness, timestamp boundaries, malformed token payload, and nested-TSA combinations remain |
| majik-signature-v2.test.ts | tests/protocol_v2.rs, tests/protocol_v2_runtime.rs, tests/v2_streaming.rs | Partial: default hybrid profile, trusted-key verification, tamper rejection, and all five V2 reader-sign/verify hash choices are covered; Falcon registry resolution, remaining serialization/migration vectors, and broader algorithm KATs remain |
| majik-signature.test.ts | tests/ts_core.rs, tests/embed.rs, tests/signroom.rs, tests/ts_interop.rs | Partial-to-substantial V1 coverage: basic signing, verification, expiry, TSA, multisig, file embedding, detached envelopes, and some revisions are covered; the full assertion and fixture matrix is not one-to-one |
| mjksig-cli.test.ts | tests/cli.rs, src/cli_core/operations.rs, src/cli_core/operations_v2.rs, tests/ts_v2_cli_interop.rs, .github/workflows/ci.yml | Substantial workflow and targeted parser coverage: V1/V2 and repeated hybrid algorithm selection, hash selection, detached/map signing, allowlisted map creation/co-signing, ZIP bundle contents, `can-sign`, batch continue-on-error with structured `{ path, error }` failures, missing-key and incompatible-option usage errors, nested-output rejection, bidirectional V2 CLI interoperability, and bidirectional Falcon Round 3 padded primitive interoperability; complete per-command JSON schemas, interruption/atomic-output behavior, and remaining TSA/diagnostic combinations remain |
| mjksig-detached.test.ts | tests/embed.rs, tests/streaming.rs, tests/cbor.rs | Partial: detached signing, verification, sidecars, maps, expiry/order and revision behavior have representative coverage; the full fixture and failure matrix remains |
| mjksig-file-handler.test.ts | tests/embed.rs, tests/ts_interop.rs, tests/ts_v2_cli_interop.rs, tests/office_hardening.rs | Partial: PDF, PNG, and DOCX format-specific embedded signing/verification run in both SDK directions and Office ZIP preflight has targeted adversarial tests; per-handler unsupported MIME, malformed input, and capability-specific skip cases still need an explicit matrix |
| mjksmap-hardening.test.ts | tests/mjksmap_hardening.rs, tests/mjksmap_logical_v2.rs | Substantial: path traversal/control/length, normalization collisions, V1 path matching/tampering/relocation/not-found, immutable V1 upsert/removal, digest and metadata validation, count, V2 root-hash tampering, pre-hash JSON normalization, container framing, CBOR and JSON bounds are tested; remaining batch and malformed archive/builder cases remain |
| mjksmap-v2.test.ts | src/protocol/v2/mjksmap.rs, tests/mjksmap_logical_v2.rs, tests/protocol_v2_runtime.rs, tests/migration.rs, tests/migration_latest.rs, tests/inspection.rs, tests/mjksmap_builder_v2.rs | Substantial logical/reader coverage: typed hashes, normalized lookup, immutable replacement/removal, duplicate normalized JSON paths, algorithm-aware hash lookup, content resolution, root commitment tampering and hashless-input normalization, CBOR framing/round trip, V1 logical migration, structural inspection, and buffered/reader builder content/MIME/path/signer/length/cancellation checks; broader TypeScript builder, batch, and failure fixtures remain |
| mjksmap.test.ts | tests/mjksmap_hardening.rs, tests/embed.rs, tests/cli.rs | Substantial targeted logical coverage: immutable upsert/removal, Windows path normalization, path lookup, content-hash lookup, path_match/path_tampered/relocated/not_found outcomes, batch sign/verify, and original-map immutability; real fixture-corpus parity, require-all-present/authorized-key failures, and map batch continue-on-error cases remain |
| office-hardening.test.ts | src/core/embed/zipio.rs, src/core/embed/handlers/office.rs, tests/embed.rs, tests/office_hardening.rs | Partial-to-substantial: ZIP unit tests cover duplicate names with matching headers, local/central name disagreement, reused local offsets, declared-size mismatches, expansion accounting, compressed-input and entry-count limits; Office integration tests cover canonical round trips, generic-ZIP rejection, duplicate package names, oversized entries, and trailing bytes. Path traversal, unsupported compression, CRC mismatch, overlapping data, and realistic expansion-bomb fixtures remain |
| protocol-compatibility-hardening.test.ts | tests/cbor.rs, tests/ts_interop.rs, V1/V2 protocol handlers | Partial: selected V1 and TypeScript wire compatibility is tested; issuer policy, append authorization, and complete cross-generation migrations remain |
| security-adversarial.test.ts | src/core/security/untrusted_input.rs, tests/cbor.rs, tests/mjksmap_hardening.rs, tests/security_hardening.rs | Partial with language-specific exclusions: malformed JSON/CBOR shape and bounded-parser cases map to Rust; JS getters, proxies, inherited properties, and sparse arrays cannot exist in parsed serde values and must not be imitated |
| signature-algorithms.test.ts | src/core/signature/algorithms.rs, src/core/signature/handler.rs, tests/protocol_v2.rs, tests/signature_registry.rs, tests/falcon_round3.rs, tests/ts_v2_cli_interop.rs | Substantial registry/primitive coverage: canonical sorted listing, duplicate/empty/oversized/unknown selections, exact sizes for all 18 registered algorithms, TypeScript-matched 32-algorithm/64-character limits, FN-DSA and non-signature KEM/hash rejection, padded Falcon Round 3 sign/verify/tamper tests for both parameter sets, bidirectional Noble↔Rust signature interoperability, and an RFC 8032 Ed25519 KAT; shared ML-DSA/SLH-DSA KATs remain |
| signature-validator.test.ts | src/core/signature/validator.rs, src/protocol/v1/validator.rs, tests/ts_core.rs, tests/protocol_v2.rs, tests/signature_registry.rs | Substantial primitive coverage: all 16 registry sizes are checked for public/private/signature material in raw and canonical-Base64 forms; malformed/noncanonical Base64, key-versus-signature errors, owned raw-byte copies, zeroizing private-key copies, and RFC 8032 Ed25519 verification/tamper rejection are covered; remaining canonical hex, JSON/CBOR, and cross-language serialization vectors remain |
| signroom-session-v2.test.ts | src/protocol/v2/session.rs, src/core/session_context.rs, tests/signroom_v2.rs | Substantial targeted coverage: multi-participant signing, independent algorithm profiles under issuer policy, distinct challenge IDs, wrong authoritative challenge/context, different-session rejection, signed latest revision chains, unsigned latest-revision rejection, and pinned signature-scope TSA attestation. Persistent one-time challenge consumption is service-owned; exhaustive replay/TSA orchestration combinations remain |
| signroom-session.test.ts | tests/signroom.rs | Substantial V1 coverage: context binding, digest-only checks, TSA pinning, sidecars, challenge data and file-version flows; all TS participant/replay failure combinations still need explicit tests |
| streaming-hash.test.ts | tests/streaming.rs, src/core/hash/streaming | Substantial: SHA-256 reader chunking, 25 MiB and virtual multi-GiB streams, length/max/cancel/progress, errors, batch modes, and interrupted reads have coverage; V2 algorithm-agile reader hashing is additionally exercised by tests/v2_streaming.rs; Blob-specific cases are API-inapplicable |
| streaming-stress.test.ts | tests/streaming.rs | Partial-to-substantial: bounded reader behavior, cancellation, chunk-size checks and large virtual readers exist; reproduce every TS chunk threshold and cancellation-yield boundary where meaningful |
| utils.test.ts | src/utils/migration.rs, tests/migration.rs, tests/migration_latest.rs, tests/ts_v2_cli_interop.rs | Partial-to-substantial: discriminated migrate-to-latest dispatch covers typed V1, V1/V2 JSON, JSON text, binary MJKSIG/MJKSMAP, V1 payloadVersion preservation, legacy V1 TSA canonical-payload/signature-byte preservation and trusted post-CBOR verification, current-container re-encoding, and malformed inputs; exhaustive TypeScript fixture coverage remains |
| utils/builders.test.ts | src/utils/mjksmap.rs, tests/mjksmap_hardening.rs, tests/mjksmap_builder_v2.rs | Partial-to-substantial: V2 buffered and reader builders produce the same canonical entry and reject content/MIME/path/signer-hash mismatches plus expected-length, maximum-length, and cancellation failures; remaining snapshot, relocation, and broader TypeScript builder preconditions remain |
| utils/inspection.test.ts | src/utils/inspection.rs, tests/inspection.rs | Substantial structural coverage: V1/V2 signature, envelope, and MJKSMAP JSON/binary inspection includes separate container/schema versions and unknown, unsupported, malformed, and truncated inputs; inspection limits and full TypeScript result parity remain |
| whitespace-parity.test.ts | tests/collate.rs, text handlers | Partial: locale/collation behavior is tested, but ECMAScript trim code-point and SignRoom identifier matrix must be added explicitly |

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

The current PR adds focused coverage in several of these areas, but the following
suite-level gaps remain:

1. Complete the CLI per-command JSON result schemas, remaining TSA CLI token
   cases, command diagnostics, process interruption, and atomic-output behavior.
2. Complete V2 envelope append-authorization, chain-anchor, detached-sidecar,
   exhaustive policy/version negative vectors, and broader shared CBOR fixtures.
   Targeted V1 seal/revision migration and V2 policy-v0 seal/hash-selection
   compatibility now have dedicated regression coverage.
3. Complete the text/Office/per-format handler matrices and remaining ZIP
   path-traversal, unsupported-compression, CRC, overlapping-data, and realistic
   expansion-bomb fixtures.
4. Complete TSA nonce uniqueness, timestamp-boundary, malformed token payload,
   and nested-token combinations; extend SignRoom replay and TSA orchestration
   cases. The V1 TSA migration path is covered for signature scope, trusted
   verification, and CBOR. Durable challenge consumption remains a stateful
   SignRoom service responsibility.
5. Complete MJKSMAP reader/builder failure preconditions, V2 relocation and
   folder/batch continue-on-error matrices, plus inspection-limit and remaining
   migration vectors.
6. Add the remaining shared V1/V2 JSON, CBOR, binary-container, and cryptographic
   fixtures from the pinned TypeScript 2.0.1 source in both interoperability
   directions.
7. Merge TypeScript PR #19, then update the Rust CI pin to the exact merged
   commit and rerun the interop workflow. TypeScript PR #18 is closed and
   superseded by the padded Falcon Round 3 compatibility fix.

## Test commands

~~~bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
~~~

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
| cbor.test.ts | tests/cbor.rs, tests/fixtures/ts_cbor.json: V1 signature/envelope CBOR conversion, native byte strings, optional fields, malformed shapes, schema validation, TypeScript fixture verification, and MJKSIG v1/v2 containers | Covered for current V1 CBOR contract; expanded V2 envelope CBOR remains open |
| cbor-hardening.test.ts | tests/cbor.rs, src/core/cbor/cbor.rs: malformed/truncated CBOR, duplicate/non-text keys, tags, trailing items, container framing, payload lengths, byte-slice offset parity | Covered for Rust slice semantics; JS ArrayBuffer/view edge cases are not literal Rust APIs |
| envelope-handler.test.ts | src/protocol/envelope_handler.rs, src/protocol/protocol_handler.rs, src/protocol/v1/handler.rs, src/protocol/v2/handler.rs, tests/public_api_v2.rs | Substantial for the shared typed file-handler contract, V1/V2 generic dispatch, streaming dispatch, and versioned embedded/detached, seal, TSA, and SignRoom facades; remaining TypeScript convenience overloads and exhaustive malformed-input/policy vectors remain |
| fix/fix_0_4_1.test.ts | tests/embed.rs, tests/ts_interop.rs, tests/text_handler_hardening.rs, format handlers | Partial: byte-exact text round trips, BOM/invalid-UTF-8 preservation, strict line endings, marker planting, and diagnostics are explicitly covered; legacy append and other format-specific regressions remain |
| fix/text-handler.test.ts | src/core/embed/handlers/text.rs, tests/embed.rs, tests/text_handler_hardening.rs | Substantial targeted byte coverage: marker planting, BOM, invalid UTF-8 and U+FFFD distinction, strict LF/CRLF plus trailing-byte rejection, diagnostic behavior, noncanonical Base64, and deterministic arbitrary-byte round trips; remaining whitespace and legacy append cases are open |
| handler.test.ts | tests/embed.rs, tests/ts_interop.rs | Partial: representative embedded/detached integrity cases exist; the full deterministic mutation matrix is not yet mirrored |
| hash-validator.test.ts | src/core/hash/validator.rs, tests/protocol_v2.rs, tests/ts_core.rs | Partial: registered hash parsing and V1/V2 digest validation are present; every malformed/canonical JSON and CBOR vector needs an explicit matrix |
| input-hardening.test.ts | V1/V2 validators, tests/cbor.rs, tests/mjksmap_hardening.rs | Partial: major byte, collection, nesting, and metadata limits exist; remaining validator fields/builders need table-driven positive and negative tests |
| majik-hash-streaming.test.ts | tests/protocol_v2.rs, tests/streaming.rs, tests/v2_streaming.rs | Substantial for bounded Rust readers and the V2 sign/verify path across SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512, including fragmented reads, tampering, expected/maximum lengths, cancellation, and protocol/root-facade dispatch; remaining TypeScript writer edge cases and shared digest fixtures remain |
| majik-hash.test.ts | tests/hash_value.rs, tests/protocol_v2.rs, tests/cbor.rs | Substantial value-object coverage: SHA-256/SHA-384/SHA-512/SHA3-256/SHA3-512 known-answer vectors, canonical JSON and CBOR byte strings, explicit Base64 compatibility, legacy hex normalization, defensive copies, algorithm-sensitive equality, and writer finalization |
| majik-signature-envelope-v2.test.ts | src/protocol/v2/envelope.rs, tests/protocol_v2_runtime.rs, tests/envelope_policy_v2.rs, tests/envelope_v2_parity.rs | Substantial targeted coverage: issuer-first policy signing, policy-hash commitment/tamper rejection, allowlisted participants and algorithm subsets, trusted-key-profile mismatch, V1 seal/revision-link preservation across V2 migration, V2 policy-v0 seal-preimage compatibility through JSON/CBOR, selected hash algorithms for allowlist/revision-entry/revision-chain/seal commitments, and canonical algorithm-union derivation; append authorization, chain anchors, detached sidecars, exhaustive policy/version combinations, and broader shared V2 CBOR fixtures remain |
| majik-signature-v2-file.test.ts | src/protocol/v2/embed.rs, tests/protocol_v2_runtime.rs, tests/cli.rs, tests/ts_v2_cli_interop.rs, tests/office_hardening.rs | Partial-to-substantial: V2 embedded/detached signing and verification, sidecar overwrite/tamper behavior, and bidirectional CLI interoperability are covered; all per-handler MIME/malformed-input cases, complete sidecar failure vectors, and the full multi-signer matrix remain |
| majik-signature-v2-tsa.test.ts | src/protocol/v2/signature.rs, tests/protocol_v2.rs, tests/signroom_v2.rs, tests/migration.rs, tests/ts_v2_cli_interop.rs | Substantial targeted coverage: content/signature scopes, independently selected subject/request/token digest algorithms, trusted pinning, tamper rejection, CBOR round trip, canonical 32-byte nonce validation, malformed/short/noncanonical nonce rejection, timestamp validation, token-ID bounds, TSA identity binding, and V1 TSA migration preserving the original V1 canonical payload/nested signature bytes with trusted verification after CBOR; nonce uniqueness, timestamp boundaries, malformed token payload, and nested-TSA combinations remain |
| majik-signature-v2.test.ts | tests/protocol_v2.rs, tests/protocol_v2_runtime.rs, tests/v2_streaming.rs | Partial: default hybrid profile, trusted-key verification, tamper rejection, and all five V2 reader-sign/verify hash choices are covered; Falcon registry resolution, remaining serialization/migration vectors, and broader algorithm KATs remain |
| majik-signature.test.ts | tests/ts_core.rs, tests/embed.rs, tests/signroom.rs, tests/ts_interop.rs | Partial-to-substantial V1 coverage: basic signing, verification, expiry, TSA, multisig, file embedding, detached envelopes, and some revisions are covered; the full assertion and fixture matrix is not one-to-one |
| mjksig-cli.test.ts | tests/cli.rs, src/cli_core/operations.rs, src/cli_core/operations_v2.rs, tests/ts_v2_cli_interop.rs, .github/workflows/ci.yml | Substantial workflow and targeted parser coverage: V1/V2 and repeated hybrid algorithm selection, hash selection, detached/map signing, allowlisted map creation/co-signing, ZIP bundle contents, `can-sign`, batch continue-on-error with structured `{ path, error }` failures, missing-key and incompatible-option usage errors, nested-output rejection, and bidirectional interoperability; complete per-command JSON schemas, interruption/atomic-output behavior, and remaining TSA/diagnostic combinations remain |
| mjksig-detached.test.ts | tests/embed.rs, tests/streaming.rs, tests/cbor.rs | Partial: detached signing, verification, sidecars, maps, expiry/order and revision behavior have representative coverage; the full fixture and failure matrix remains |
| mjksig-file-handler.test.ts | tests/embed.rs, tests/ts_interop.rs, tests/ts_v2_cli_interop.rs, tests/office_hardening.rs | Partial: PDF, PNG, and DOCX format-specific embedded signing/verification run in both SDK directions and Office ZIP preflight has targeted adversarial tests; per-handler unsupported MIME, malformed input, and capability-specific skip cases still need an explicit matrix |
| mjksmap-hardening.test.ts | tests/mjksmap_hardening.rs, tests/mjksmap_logical_v2.rs | Substantial: path traversal/control/length, normalization collisions, V1 path matching/tampering/relocation/not-found, immutable V1 upsert/removal, digest and metadata validation, count, V2 root-hash tampering, pre-hash JSON normalization, container framing, CBOR and JSON bounds are tested; remaining batch and malformed archive/builder cases remain |
| mjksmap-v2.test.ts | src/protocol/v2/mjksmap.rs, tests/mjksmap_logical_v2.rs, tests/protocol_v2_runtime.rs, tests/migration.rs, tests/migration_latest.rs, tests/inspection.rs, tests/mjksmap_builder_v2.rs | Substantial logical/reader coverage: typed hashes, normalized lookup, immutable replacement/removal, duplicate normalized JSON paths, algorithm-aware hash lookup, content resolution, root commitment tampering and hashless-input normalization, CBOR framing/round trip, V1 logical migration, structural inspection, and buffered/reader builder content/MIME/path/signer/length/cancellation checks; broader TypeScript builder, batch, and failure fixtures remain |
| mjksmap.test.ts | tests/mjksmap_hardening.rs, tests/embed.rs, tests/cli.rs | Substantial targeted logical coverage: immutable upsert/removal, Windows path normalization, path lookup, content-hash lookup, path_match/path_tampered/relocated/not_found outcomes, batch sign/verify, and original-map immutability; real fixture-corpus parity, require-all-present/authorized-key failures, and map batch continue-on-error cases remain |
| office-hardening.test.ts | src/core/embed/zipio.rs, src/core/embed/handlers/office.rs, tests/embed.rs, tests/office_hardening.rs | Partial-to-substantial: ZIP unit tests cover duplicate names with matching headers, local/central name disagreement, reused local offsets, declared-size mismatches, expansion accounting, compressed-input and entry-count limits; Office integration tests cover canonical round trips, generic-ZIP rejection, duplicate package names, oversized entries, and trailing bytes. Path traversal, unsupported compression, CRC mismatch, overlapping data, and realistic expansion-bomb fixtures remain |
| protocol-compatibility-hardening.test.ts | tests/cbor.rs, tests/ts_interop.rs, V1/V2 protocol handlers | Partial: selected V1 and TypeScript wire compatibility is tested; issuer policy, append authorization, and complete cross-generation migrations remain |
| security-adversarial.test.ts | src/core/security/untrusted_input.rs, tests/cbor.rs, tests/mjksmap_hardening.rs, tests/security_hardening.rs | Partial with language-specific exclusions: malformed JSON/CBOR shape and bounded-parser cases map to Rust; JS getters, proxies, inherited properties, and sparse arrays cannot exist in parsed serde values and must not be imitated |
| signature-algorithms.test.ts | src/core/signature/algorithms.rs, tests/protocol_v2.rs, tests/signature_registry.rs | Substantial registry/validation coverage: canonical sorted listing, reverse-order normalization, duplicate/empty/oversized/unknown selections, reserved Falcon and non-signature KEM/hash rejection, exact public/private/signature sizes for all 16 registered algorithms, and an RFC 8032 Ed25519 KAT; shared ML-DSA/SLH-DSA KAT and cross-language wire fixtures remain |
| signature-validator.test.ts | src/core/signature/validator.rs, src/protocol/v1/validator.rs, tests/ts_core.rs, tests/protocol_v2.rs, tests/signature_registry.rs | Substantial primitive coverage: all 16 registry sizes are checked for public/private/signature material in raw and canonical-Base64 forms; malformed/noncanonical Base64, key-versus-signature errors, owned raw-byte copies, zeroizing private-key copies, and RFC 8032 Ed25519 verification/tamper rejection are covered; remaining canonical hex, JSON/CBOR, and cross-language serialization vectors remain |
| signroom-session-v2.test.ts | src/protocol/v2/session.rs, src/core/session_context.rs, tests/signroom_v2.rs | Substantial targeted coverage: multi-participant signing, independent algorithm profiles under issuer policy, distinct challenge IDs, wrong authoritative challenge/context, different-session rejection, signed latest revision chains, unsigned latest-revision rejection, and pinned signature-scope TSA attestation. Persistent one-time challenge consumption is service-owned; exhaustive replay/TSA orchestration combinations remain |
| signroom-session.test.ts | tests/signroom.rs | Substantial V1 coverage: context binding, digest-only checks, TSA pinning, sidecars, challenge data and file-version flows; all TS participant/replay failure combinations still need explicit tests |
| streaming-hash.test.ts | tests/streaming.rs, src/core/hash/streaming | Substantial: SHA-256 reader chunking, 25 MiB and virtual multi-GiB streams, length/max/cancel/progress, errors, batch modes, and interrupted reads have coverage; V2 algorithm-agile reader hashing is additionally exercised by tests/v2_streaming.rs; Blob-specific cases are API-inapplicable |
| streaming-stress.test.ts | tests/streaming.rs | Partial-to-substantial: bounded reader behavior, cancellation, chunk-size checks and large virtual readers exist; reproduce every TS chunk threshold and cancellation-yield boundary where meaningful |
| utils.test.ts | src/utils/migration.rs, tests/migration.rs, tests/migration_latest.rs, tests/ts_v2_cli_interop.rs | Partial-to-substantial: discriminated migrate-to-latest dispatch covers typed V1, V1/V2 JSON, JSON text, binary MJKSIG/MJKSMAP, V1 payloadVersion preservation, legacy V1 TSA canonical-payload/signature-byte preservation and trusted post-CBOR verification, current-container re-encoding, and malformed inputs; exhaustive TypeScript fixture coverage remains |
| utils/builders.test.ts | src/utils/mjksmap.rs, tests/mjksmap_hardening.rs, tests/mjksmap_builder_v2.rs | Partial-to-substantial: V2 buffered and reader builders produce the same canonical entry and reject content/MIME/path/signer-hash mismatches plus expected-length, maximum-length, and cancellation failures; remaining snapshot, relocation, and broader TypeScript builder preconditions remain |
| utils/inspection.test.ts | src/utils/inspection.rs, tests/inspection.rs | Substantial structural coverage: V1/V2 signature, envelope, and MJKSMAP JSON/binary inspection includes separate container/schema versions and unknown, unsupported, malformed, and truncated inputs; inspection limits and full TypeScript result parity remain |
| whitespace-parity.test.ts | tests/collate.rs, text handlers | Partial: locale/collation behavior is tested, but ECMAScript trim code-point and SignRoom identifier matrix must be added explicitly |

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

The current PR adds focused coverage in several of these areas, but the following
suite-level gaps remain:

1. Complete the CLI per-command JSON result schemas, remaining TSA CLI token
   cases, command diagnostics, process interruption, and atomic-output behavior.
2. Complete V2 envelope append-authorization, chain-anchor, detached-sidecar,
   exhaustive policy/version negative vectors, and broader shared CBOR fixtures.
   Targeted V1 seal/revision migration and V2 policy-v0 seal/hash-selection
   compatibility now have dedicated regression coverage.
3. Complete the text/Office/per-format handler matrices and remaining ZIP
   path-traversal, unsupported-compression, CRC, overlapping-data, and realistic
   expansion-bomb fixtures.
4. Complete TSA nonce uniqueness, timestamp-boundary, malformed token payload,
   and nested-token combinations; extend SignRoom replay and TSA orchestration
   cases. The V1 TSA migration path is covered for signature scope, trusted
   verification, and CBOR. Durable challenge consumption remains a stateful
   SignRoom service responsibility.
5. Complete MJKSMAP reader/builder failure preconditions, V2 relocation and
   folder/batch continue-on-error matrices, plus inspection-limit and remaining
   migration vectors.
6. Add the remaining shared V1/V2 JSON, CBOR, binary-container, and cryptographic
   fixtures from the pinned TypeScript 2.0.1 source in both interoperability
   directions.
7. Merge TypeScript PR #19, then update the Rust CI pin to the exact merged
   commit and rerun the interop workflow. TypeScript PR #18 is closed and
   superseded by the padded Falcon Round 3 compatibility fix.

## Test commands

~~~bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
~~~
