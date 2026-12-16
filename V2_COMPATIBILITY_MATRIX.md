# V2 Compatibility Matrix — Rust SDK

This matrix describes feature-level parity between the Rust SDK and the TypeScript V2 implementation. The Rust crate aims to preserve protocol behavior, canonical commitments, verification boundaries, and supported workflows; it does **not** promise a one-to-one TypeScript method signature or asynchronous API surface.

## Compatibility verdict

The Rust crate now provides V2-native equivalents for the recent detached-batch, signing-order, revision-chain, archive-assisted revision-verification, envelope-inspection, seal, and chain-anchor workflows.

The crate-root `MajikSignature` facade is V2-first for new signing operations. Explicit V1 types and modules remain available for reading, verifying, and producing legacy V1 artifacts. Use the explicit `protocol::v1` API when an integration must emit V1 wire data.

## Capability matrix

| TypeScript V2 capability | Rust equivalent | Status / notes |
| --- | --- | --- |
| Raw content signing and reader-based signing | `MajikSignature::sign`, `sign_stream`; `MajikSignatureRecordV2::sign_reader` / `sign_stream` | V2-native; default hybrid Ed25519 + ML-DSA-87 profile. |
| Version-aware parsing and verification | Root `from_json_*`, `deserialize`, `from_cbor`, `verify`, and `get_protocol_version`; explicit V1/V2 record types | Dispatches by declared record version; CBOR is decoded once; malformed V2 is never retried as V1. |
| Version-aware commitment verification | Root `verify_commitment` with `CommitmentVerificationOutput` | V1/V2 dispatch with strict trusted-key version matching; does not validate original content bytes. |
| Version-aware digest verification | Root `verify_digest_versioned` with `SignatureDigestInput` and `DigestVerificationOutput`; preserve V2-only `verify_digest` | V1 Base64 SHA-256 and optional session-context checks; V2 tagged MajikHash; V2 result is marked commitment-only. |
| Version-aware MajikKey verification | Root `verify_with_key` | V1 fixed key-pair verification; V2 derives trusted key entries using the algorithms present in the record. |
| Embedded and detached file signing | `sign_file`, `sign_file_detached` | V2-native. |
| Embedded and detached file verification | `verify_file`, `verify_file_detached` | Revision-aware; caller-supplied expected signer descriptors are supported. |
| MajikKey file verification convenience | `verify_file_with_key`, `verify_file_detached_with_key` | V2-native; resolves public keys from the caller-held Majik Key. |
| Multi-signer policy and allowlists | `EnvelopePolicyOptionsV2`, `ExpectedSignerV2`, envelope policy methods | V2-native; issuer-first and algorithm policy checks are enforced. |
| Envelope seal | `seal_file`, `verify_seal`, `get_seal_info`, `is_sealed` | V2-native; stored seal metadata and cryptographic seal verification are distinct operations. |
| SignRoom session binding | `sign_session_file`, `verify_session_file`, session-context digest helpers | V2-native with explicit revision and session commitments. |
| Detached batch signing | `sign_batch_detached` | V2-native; MJKSMAP or separate MJKSIG sidecar output. |
| Streaming detached batch signing | `sign_batch_detached_stream` | V2-native; sequential readers, bounded chunks, progress/cancellation, and per-file failure collection. |
| Buffered MJKSMAP verification | `verify_files_from_mjksmap` | V2-native; path-first matching, tamper detection, and content-hash relocation. |
| Streaming MJKSMAP verification | `verify_files_from_mjksmap_stream` | V2-native; one-pass multi-algorithm digesting for each reader. |
| Signing-order verification | `verify_file_order`, `verify_detached_order` / `verify_file_detached_order` | V2-native; strict unexpected-signer detection, timestamp ties, and explicitly trusted TSA signers. |
| Tier-1 revision-chain verification | `verify_file_chain`, `verify_detached_chain` / `verify_file_detached_chain` | V2-native; latest bytes are verified directly; historical signatures are marked commitment-only. |
| Tier-2 archive-assisted revision verification | `verify_file_revisions`, `verify_detached_revisions` | V2-native; supplied historical bytes are hashed and matched to their revision signatures. |
| Envelope/file inspection | `get_allowlist`, `get_signatories`, `get_issuer`, `get_envelope_info`, `can_sign`, `has_signature`, `is_multi_sig` | V2-native; structural inspection does not establish signer identity. |
| Chain-anchor helper workflow | `can_anchor`, `register_chain_anchor`, `get_chain_anchors`, `build_chain_anchor_memo` | V2-native; the Rust SDK embeds/retrieves an already-confirmed anchor record but does not submit a transaction. |
| Hash/digest helpers | `sign_hash`, V2-only `verify_digest`, version-aware `verify_digest_versioned`, `expected_signer_from_key` | V2-native typed digest support plus explicit V1/V2 dispatch; digest verification is a signed-commitment check, not proof of the original bytes. |
| V2 MJKSMAP inspection | `get_entry`, `has_entry`, `without_entry`, `get_envelope`, `get_all_envelopes`, `find_by_hash`, `find_entry`, `resolve_entry`, `is_valid` | V2-native; hash lookup and path/content resolution are available. |
| Experimental image stamping | `experimental` stamp API | Remains experimental and outside stable V2 parity; no V2 stamp wire format is claimed. |

## Intentional Rust API adaptations

- Rust uses snake_case method and field names and synchronous `Result`-returning APIs instead of TypeScript camelCase and `Promise` values.
- `VerifyFileOrderV2Options` contains a nested `verification: VerifyFileV2Options`, a `strict` flag, and optional `trusted_tsa_signers`. The expected order is supplied as a slice of `ExpectedSignerV2` descriptors.
- Use `MajikSignature::expected_signer_from_key` or `expected_signer_from_key_with_algorithms` to create descriptors. Rust callers resolve trusted identities explicitly rather than passing an asynchronous resolver callback.
- Archive-assisted revision verification takes prior files as `&[&[u8]]` and the final/current file as a separate argument. It normalizes and verifies one archive buffer at a time.
- Streaming APIs consume canonical unsigned bytes through `std::io::Read`. They do not automatically apply a format handler to strip an embedded envelope; use the format-aware file methods when canonical file extraction is required.
- TSA timestamps are treated as trusted for ordering only when the matching TSA public-key descriptor is supplied and the token verifies. Embedded TSA key material alone does not create trust.
- `MajikSignatureMapV2::find_by_hash` takes an algorithm-tagged `MajikHashJSON`; byte-oriented helpers such as `find_entries_by_hash` and `resolve_entry` compute the appropriate digest from the supplied content.

## Verification semantics

Do not conflate these three checks:

1. **Structural parsing/inspection** checks that the envelope or manifest is well formed. It does not authenticate a signer.
2. **Commitment verification** checks a signer's signature over its recorded digest and revision-chain commitment. If the historical bytes are unavailable, this is not proof that those bytes match the digest.
3. **Content verification** hashes the actual supplied bytes with the algorithm recorded for the revision and verifies the matching signer record.

The order and archive result types expose which checks were performed, whether timestamps were attested, and whether keys came from caller-supplied trust or the envelope.

## Regression coverage

The Rust suite covers:

- V1/V2 parsing, verification, and interoperability fixtures.
- V2 buffered and streaming batch workflows, MJKSMAP integrity, duplicate/path normalization, relocation, and tampering.
- Embedded and detached revision chains, historical commitment checks, and archive-assisted verification.
- Expected signing order, strict unexpected-signer rejection, and TSA trust handling.
- Envelope signer/issuer inspection, policy admission, seal integrity, and chain-anchor metadata.
- Rust-specific synchronous reader, memory-bound, and CLI behavior.

A green CI run validates the current Rust source and tests; the matrix describes protocol-level coverage and intentional Rust API adaptations rather than asserting source-level API identity.
