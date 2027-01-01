# V3 Core Protocol and Deterministic Serialization Plan

> **For agentic workers:** Execute tasks in order. Keep V1/V2 paths isolated; no V3 helper may rewrite a historical payload.

**Goal:** Implement the TypeScript 3.0.1 V3 signature records, deterministic CBOR, policy envelopes and authenticated seals in Rust.

**Architecture:** Add a dedicated protocol/v3 module. Share only typed neutral primitives; each protocol version owns its schema, canonical payload, validator and wire adapter. Keep transport container version separate from logical protocol version.

**Tech Stack:** Rust 2021, ciborium low-level values, SHA-2/SHA-3, serde, existing core error and hash modules, zeroize.

**Spec:** docs/superpowers/specs/MAJIK_SIGNATURE_RUST_3.0.1_DESIGN.md

## Current implementation status — 2027-01-02

The latest branch now contains V3 policy and immutable envelope implementations, authenticated seals, V3 record/envelope CBOR and MJKSIG adapters, plus the caller-trust and algorithm-lifecycle integrations. Request-bound TSA models and signing/verification, V3 signing-order attestations, revision-chain descriptors, SignRoom session context, MJKSMAP/batch and chain-anchor evidence adapters are also committed. Focused Rust integration suites are present for each of these areas.

**Validation status:** these newer foundations are committed but have not yet been checked as one combined PR head. The previous green run predates these commits. Cross-language TypeScript 3.0.1 vectors, complete record/envelope round-trips and V1/V2 byte-preservation remain separate acceptance gates.

## Global Constraints

- V3 payload and logical bodies use the restrictive RFC 8949 core deterministic-CBOR profile.
- Accept only the explicitly defined null, booleans, safe signed integers, UTF-8 text, byte strings, dense arrays and plain string-keyed maps.
- Reject floating point, indefinite lengths, tags, non-shortest encodings, malformed UTF-8, trailing documents, unsupported values and excessive depth/size.
- V1/V2 serialization and canonical payload builders remain unchanged.
- Every V3 record has version 3, payloadVersion 3 and mandatory algorithm-tagged policyHash.
- No failed V3 parse or verification may fall back to V1/V2.

## Review Focus

- CBOR parser accepts a value but must reject a non-deterministic encoding of that value.
- JSON and CBOR representations must preserve optional-field omission and exact binary byte-string mapping.
- All declared V3 algorithms in a record must verify; removing or reordering a pair must fail.
- Mutating policyHash, issuer algorithm set or a co-signer commitment must invalidate the record or envelope.
- Container version 2 carrying logical V3 must not be mistaken for logical V2.

## Task 1 — Deterministic CBOR profile

**Files:**
- Create: src/core/cbor/deterministic.rs
- Modify: src/core/cbor/mod.rs
- Test: tests/v3_deterministic_cbor.rs
- Fixtures: tests/fixtures/v3/deterministic-cbor/

**Interfaces:**
- Provide typed encode_deterministic_cbor and decode_deterministic_cbor functions over a restricted internal value model.
- Decoder validates one complete top-level item, then canonical re-encodes and byte-compares.
- Expose a dedicated deterministic-CBOR error variant or a specific structured error path.

- [x] Add golden tests for shortest integer/length forms and map key ordering by encoded-key length then bytewise order.
- [x] Add malformed vectors for indefinite items, floats, tags, duplicate map keys, malformed UTF-8, non-shortest integer/length headers and trailing CBOR items.
- [x] Add depth and global array/map node-budget boundary tests, including acceptance at 100,000 total nodes and rejection above that limit.
- [ ] Add dedicated text/byte-string and encoded-total-size ceiling tests.
- [x] Implement the restricted value encoder/decoder without altering existing V1/V2 codec entry points.
- [x] Verify every successful decode re-encodes byte-for-byte to the original input.
- [x] Full workspace verification passed the V3 deterministic-CBOR suite (10/10) and existing CBOR suite (15/15).
- [x] Commit: restricted V3 deterministic-CBOR profile and boundary tests are committed to the PR.

## Task 2 — V3 wire models and signature record

**Files:**
- Create: src/protocol/v3/mod.rs
- Create: src/protocol/v3/types.rs
- Create: src/protocol/v3/signature.rs
- Create: src/protocol/v3/validator.rs
- Create: src/core/payload_v3.rs
- Test: tests/v3_signature_record.rs

**Interfaces:**
- Public record type: MajikSignatureRecordV3.
- Input/output models: MajikSignatureV3JSON, SignOptionsV3, ExpectedSignerV3 and VerificationResultV3.
- Canonical signing payload uses domain majik-signature-v3: and the exact TypeScript V3 model, including sorted KeyIds, matching public-key bytes, timestamp, content hash, mandatory policyHash and optional commitments.
- Include previousSignatureHash in the 3.0.1 canonical payload only when present.

- [ ] Add TypeScript 3.0.1 JSON and deterministic-CBOR positive/negative record fixtures (Rust record CBOR serialization is present; latest-head validation and cross-language vectors remain pending).
- [ ] Test exact canonical preimage bytes and all algorithm entries against TypeScript output.
- [ ] Test canonical Base64, signer fingerprint length, unique/sorted KeyIds, one signature per declared key and policyHash requirements.
- [x] Add separate V3 JSON wire contracts and strict record-shape validation.
- [ ] Validate the committed full-record CBOR-native mapping, nested TSA token mapping and version-aware JSON/CBOR/MJKSIG serialization on the latest head.
- [x] Add initial V3 record signing and caller-trusted verification; the V3 record suite passes (4/4).
- [ ] Add all-profile composite record sign/verify round trips and cross-language record fixtures.
- [ ] Implement raw content and precomputed-hash verification with explicit contentVerified / verificationMode outcomes.
- [ ] Test that deleting a signature or key entry, swapping order, changing label/context or truncating bytes fails.
- [ ] Run cargo test --test v3_signature_record and V1/V2 record compatibility suites.
- [ ] Commit: feat(v3): add V3 signature records and canonical payloads.

## Task 3 — V3 issuer policy and envelope

**Files:**
- Create: src/protocol/v3/envelope.rs
- Create: src/protocol/v3/policy.rs
- Create: src/protocol/v3/errors.rs
- Test: tests/v3_envelope_policy.rs
- Test: tests/v3_envelope_interop.rs

**Interfaces:**
- Public types: MajikSignatureEnvelopeV3, EnvelopePolicyV3, EnvelopePolicyOptionsV3, PolicyEvaluationV3 and EnvelopeVerificationV3.
- Policy commitment domain: majik-envelope-policy-v3:.
- Snapshot domain: majik-envelope-snapshot-v3:.
- Authenticated seal domain: majik-envelope-seal-v3:.
- Policy schema contains issuer identity and algorithm set, signer admission, algorithm admission, optional requiredSigners and optional distinct-signer quorum.

- [ ] Add golden policy and envelope vectors from TypeScript 3.0.1.
- [x] Test issuer-first signing, exact issuer algorithm set, one immutable issuer policy and identical policyHash on every participant record (V3 envelope suite 5/5).
- [x] Test allowlist key-set matching, algorithm rules, required signer membership and quorum bounds (V3 envelope policy suite 8/8).
- [x] Test distinct signer identities rather than signature components or repeated records.
- [x] Implement immutable envelope transitions and structural JSON import validation.
- [x] Implement policy-integrity evaluation separately from cryptographic signature validation.
- [x] Implement required signer/quorum evaluation with separate verified and caller-trusted identity sets.
- [x] Run cargo test --test v3_envelope_policy and the envelope integration tests as part of the full workspace test command.
- [ ] Add TypeScript 3.0.1 policy/envelope known-answer fixtures and full JSON/CBOR interop.
- [ ] Validate the committed authenticated snapshot seals, snapshot serialization and seal-presence verification on the latest head.

## Task 4 — V3 authenticated seals and serialization

**Files:**
- Modify: src/protocol/v3/envelope.rs
- Create: src/protocol/v3/serialization.rs
- Modify: src/core/embed/embedded_envelope_codec.rs only through an additive V3-aware adapter
- Test: tests/v3_authenticated_seals.rs
- Test: tests/v3_serialization.rs

**Interfaces:**
- A V3 seal contains an envelope snapshot digest, timestamp, sealer fingerprint and normal V3 signature record over the seal payload.
- Verification returns cryptographic validity, trust and presence as separate outcomes.
- Add require_sealed and expected_policy_hash to V3 verification options.
- Existing MJKSIG transport header stays distinct from the logical envelope's version 3.

- [ ] Test snapshot hash, seal payload and signature against TypeScript fixtures.
- [ ] Test missing seal under require_sealed, require_trusted_sealer and expected_sealer.
- [ ] Test cryptographically valid but untrusted sealer and invalid sealer signature.
- [ ] Test expected_policy_hash match and mismatch.
- [ ] Test a sealed envelope rejects further co-signing.
- [ ] Implement version-aware JSON, CBOR and MJKSIG readers/writers with strict size limits and no fallback between logical versions.
- [ ] Add V3 embedded envelope adapter while retaining historical V1/V2 parser and serializer behavior.
- [ ] Verify V3 logical envelope round-trip while preserving container-vs-protocol version distinction.
- [ ] Run V3 seal/serialization tests plus all V1/V2 embedded and detached fixture tests.
- [ ] Commit: feat(v3): add authenticated seals and versioned serialization.

## Task 5 — Historical artifact preservation and compatibility

**Files:**
- Create: src/protocol/v3/migration.rs
- Modify: src/utils/migration.rs only as additive V3 entry points
- Test: tests/v3_legacy_artifact_preservation.rs
- Test: tests/v1_v2_wire_immutability.rs

- [ ] Capture pre-upgrade V1/V2 known-answer vectors and fixture digests.
- [ ] Add preservation model containing exact source bytes, source version/encoding, import timestamp and SHA-256 source digest.
- [ ] Test preservation verification checks source-byte integrity only; it does not claim to verify the historical signature or reissue it.
- [ ] Test every historical artifact still routes to the original V1/V2 verifier.
- [ ] Confirm V1/V2 serialized bytes and signing payload fixtures are unchanged.
- [ ] Run the complete test suite and commit: test(protocol): enforce V1/V2 immutability and V3 evidence preservation.

## Completion gate

- [ ] V3 deterministic CBOR golden and adversarial tests pass.
- [ ] Record/envelope/policy/seal bytes match TypeScript 3.0.1 fixtures.
- [ ] No V1/V2 byte or verification regression.
- [ ] Logical protocol and transport version dispatch remain independent and fail closed.
