# TypeScript ↔ Rust Test Parity Audit

This file tracks the TypeScript SDK and its Rust port:
- TypeScript: https://github.com/Majikah/majik-signature
- Rust: https://github.com/Majikah/majik-signature-rs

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
| envelope-handler.test.ts | src/protocol/envelope_handler.rs, src/protocol/protocol_handler.rs, tests/protocol_v2.rs | Partial: version dispatch and algorithm selection exist; issuer policy and all TS fallback/compatibility cases need explicit parity vectors |
| fix/fix_0_4_1.test.ts | tests/embed.rs, tests/ts_interop.rs, format handlers | Partial: byte-exact format round trips exist; regression-specific newline, BOM, trailing marker, and legacy append cases are not all individually asserted |
| fix/text-handler.test.ts | src/core/embed/handlers/text.rs, tests/embed.rs | Partial: text embed/extract/strip is exercised; malformed marker, whitespace, BOM, invalid UTF-8, U+FFFD, and fuzz matrix needs parity tests |
| handler.test.ts | tests/embed.rs, tests/ts_interop.rs | Partial: representative embedded/detached integrity cases exist; the full deterministic mutation matrix is not yet mirrored |
| hash-validator.test.ts | src/core/hash/validator.rs, tests/protocol_v2.rs, tests/ts_core.rs | Partial: registered hash parsing and V1/V2 digest validation are present; every malformed/canonical JSON and CBOR vector needs an explicit matrix |
| input-hardening.test.ts | V1/V2 validators, tests/cbor.rs, tests/mjksmap_hardening.rs | Partial: major byte, collection, nesting, and metadata limits exist; remaining validator fields/builders need table-driven positive and negative tests |
| majik-hash-streaming.test.ts | tests/protocol_v2.rs, tests/streaming.rs | Partial: incremental writer and streaming SHA-256 are tested; all TS hash algorithms and finalization/error cases need shared vectors |
| majik-hash.test.ts | tests/protocol_v2.rs, tests/cbor.rs | Partial: registry, canonical hex and JSON hash round trips exist; byte/base64/CBOR output methods and defensive-copy cases need full vectors |
| majik-signature-envelope-v2.test.ts | src/protocol/v2/envelope.rs, tests/protocol_v2_runtime.rs | Partial: typed envelope and signature append/verify basics exist; issuer policy, allowlist enforcement, seal/revision/anchor verification, and full CBOR conversion remain |
| majik-signature-v2-file.test.ts | src/protocol/v2/embed.rs, tests/protocol_v2_runtime.rs | Partial: raw-content detached V2 signature runtime exists; V2 embedded formats, file sidecars, V1 append/migration, and complete multisigner workflows remain |
| majik-signature-v2-tsa.test.ts | No complete V2 TSA runtime/test counterpart yet | Missing: V2 TSA issuance, token encoding, content/signature scopes, trusted TSA pinning, tampering, and V1 migration |
| majik-signature-v2.test.ts | tests/protocol_v2.rs, tests/protocol_v2_runtime.rs | Partial: default hybrid profile, trusted-key verification, algorithm registry, tamper rejection, and unsupported-algorithm fail-closed behavior exist; migration and all cross-format serialization cases remain |
| majik-signature.test.ts | tests/ts_core.rs, tests/embed.rs, tests/signroom.rs, tests/ts_interop.rs | Partial-to-substantial V1 coverage: basic signing, verification, expiry, TSA, multisig, file embedding, detached envelopes, and some revisions are covered; the full assertion and fixture matrix is not one-to-one |
| mjksig-cli.test.ts | tests/cli.rs, src/cli_core/operations.rs | Partial, with a significant gap: only embedded sign/inspect/verify/seal, folder map sign/verify, and usage errors are end-to-end tested; command parser, all flags, detached, TSA, MJKSMAP, overwrite, output JSON, and batch-failure cases need expansion |
| mjksig-detached.test.ts | tests/embed.rs, tests/streaming.rs, tests/cbor.rs | Partial: detached signing, verification, sidecars, maps, expiry/order and revision behavior have representative coverage; the full fixture and failure matrix remains |
| mjksig-file-handler.test.ts | tests/embed.rs, tests/ts_interop.rs | Partial: representative format round trips and TypeScript-produced PDF/PNG/DOCX fixtures exist; per-handler unsupported MIME, malformed input, and capability-specific skip cases need explicit mapping |
| mjksmap-hardening.test.ts | tests/mjksmap_hardening.rs | Substantial: path traversal/control/length, normalization collisions, digest and metadata validation, count, container framing, CBOR and JSON bounds are tested; more malformed archive and builder cases remain |
| mjksmap-v2.test.ts | src/protocol/v2/mjksmap.rs, tests/protocol_v2_runtime.rs | Partial: logical V2 manifest, typed hashes, normalized paths, and root commitment exist; V2 binary CBOR container, V1 logical migration, and full TypeScript fixture coverage remain |
| mjksmap.test.ts | tests/mjksmap_hardening.rs, tests/embed.rs, tests/cli.rs | Partial: map construction, path normalization, lookup, batch sign/verify, and relocation have coverage; full immutable builder, missing/tampered status, and continue-on-error combinations need parity cases |
| office-hardening.test.ts | src/core/embed/zipio.rs, src/core/embed/handlers/office.rs, tests/embed.rs | Partial: Office ZIP round trips and bounded expansion/count/declaration checks exist; malicious ZIP corpus, central/local header inconsistencies, duplicate entries, and actual bomb fixtures need more integration coverage |
| protocol-compatibility-hardening.test.ts | tests/cbor.rs, tests/ts_interop.rs, V1/V2 protocol handlers | Partial: selected V1 and TypeScript wire compatibility is tested; issuer policy, append authorization, and complete cross-generation migrations remain |
| security-adversarial.test.ts | src/core/security/untrusted_input.rs, tests/cbor.rs, tests/mjksmap_hardening.rs, tests/security_hardening.rs | Partial with language-specific exclusions: malformed JSON/CBOR shape and bounded-parser cases map to Rust; JS getters, proxies, inherited properties, and sparse arrays cannot exist in parsed serde values and must not be imitated |
| signature-algorithms.test.ts | tests/protocol_v2.rs, src/core/signature/algorithms.rs | Partial-to-substantial: registered Ed25519, ML-DSA, and SLH-DSA sets, unsupported IDs, and real sign/verify are covered; every TS duplicate/order/length failure case needs dedicated vectors |
| signature-validator.test.ts | src/core/signature/validator.rs, src/protocol/v1/validator.rs, tests/ts_core.rs, tests/protocol_v2.rs | Partial: primitive-level key and signature validation is implemented; exhaustive malformed length/encoding/canonical Base64 cases need a focused suite |
| signroom-session-v2.test.ts | src/protocol/v2/session.rs, src/core/session_context.rs, tests/signroom.rs | Partial: V2 context commitment primitives exist; multi-participant file workflow, one-time challenge lifecycle, independent per-signer profiles, and V2 TSA/revision orchestration remain |
| signroom-session.test.ts | tests/signroom.rs | Substantial V1 coverage: context binding, digest-only checks, TSA pinning, sidecars, challenge data and file-version flows; all TS participant/replay failure combinations still need explicit tests |
| streaming-hash.test.ts | tests/streaming.rs, src/core/hash/streaming | Substantial: chunking, 25 MiB and virtual multi-GiB streams, length/max/cancel/progress, errors, batch modes, and interrupted reads have coverage; Blob-specific cases are API-inapplicable |
| streaming-stress.test.ts | tests/streaming.rs | Partial-to-substantial: bounded reader behavior, cancellation, chunk-size checks and large virtual readers exist; reproduce every TS chunk threshold and cancellation-yield boundary where meaningful |
| utils.test.ts | src/utils/migration.rs, tests/ts_core.rs, tests/cbor.rs | Partial: selected migrations exist; complete V1→V2 signature/envelope/MJKSIG/MJKSMAP migration vectors and reverse interop are not complete |
| utils/builders.test.ts | src/utils/mjksmap.rs, tests/mjksmap_hardening.rs | Partial: manifest builder and validation exist; streaming Blob/AsyncIterable equivalents, snapshotting, and all MIME/path/content/size preconditions need parity cases |
| utils/inspection.test.ts | src/utils/inspection.rs, tests/cbor.rs, tests/mjksmap_hardening.rs | Partial: bounded artifact/container inspection exists; full V2 JSON/container, unknown format/version, and migration inspection corpus remains |
| whitespace-parity.test.ts | tests/collate.rs, text handlers | Partial: locale/collation behavior is tested, but ECMAScript trim code-point and SignRoom identifier matrix must be added explicitly |

## Rust-specific hardening in this branch

- V1 and V2 signing wrap the temporary owned private-key buffers returned by
  MajikKey::get_private_key in Zeroizing immediately. Primitive adapters already
  zeroize their fixed-size temporary secret arrays.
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

1. Complete CLI parser and command execution tests.
2. Complete V2 envelope policy/seal/revision/anchor, file, and TSA implementations
   together with cross-language fixtures and negative tests.
3. Expand text/Office/file-handler and legacy-fix regression matrices.
4. Complete V2 MJKSMAP, utility builders/inspection/migration, and V2 SignRoom
   multi-participant lifecycle tests.
5. Add shared V1/V2 JSON, CBOR, binary-container and cryptographic vectors for
   every Vitest parameterized fixture.

## Test commands

~~~bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo doc --workspace --no-deps
~~~
