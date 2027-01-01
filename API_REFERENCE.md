## 3.0.1 V3-first release contract

The crate-root `MajikSignature` facade uses logical V3 for new signing, envelope, seal, file, and timestamp workflows. V3 records use deterministic-CBOR signing preimages and mandatory issuer-policy commitments. V3 verification requires caller-sourced signer trust by default. V1 and V2 remain explicit compatibility protocols under `MajikSignatureV2Facade` and `protocol::v1` / `protocol::v2`; parsing and verification never retry under another version.

The TypeScript runtime parity baseline is pinned to [commit `35b17b8a2a92623b2baf76b219979d2adf82f27c`](https://github.com/Majikah/majik-signature/commit/35b17b8a2a92623b2baf76b219979d2adf82f27c). The separate unmerged PR #44 documentation/IETF review is not treated as runtime behavior.

### V3 record and envelope APIs

- `MajikSignature::create_issuer_envelope` creates the issuer policy commitment and first signature.
- `MajikSignature::co_sign` appends a signature committed to the immediately preceding immutable record.
- `MajikSignature::verify_envelope` separates cryptographic validity, content verification, signer trust, policy/quorum, authenticated order, seal, and TSA results.
- `MajikSignature::seal_envelope` and `verify_seal` provide authenticated V3 snapshot sealing.
- `MajikSignature::sign_stream` and `verify_stream` process content through bounded readers.
- V3 MJKSMAP, batch, revision, session, signing-order, timestamp, and chain-anchor APIs are exposed under `protocol::v3`.

### Canonical signature algorithm inventory

| Identifier | Algorithm |
| --- | --- |
| `classic:ed25519` | Ed25519 |
| `pq:composite-ml-dsa-44-ed25519` | RFC 10073 ML-DSA-44 + Ed25519 |
| `pq:composite-ml-dsa-65-ed25519` | RFC 10073 ML-DSA-65 + Ed25519 |
| `pq:composite-ml-dsa-65-ecdsa-p256` | RFC 10073 ML-DSA-65 + ECDSA P-256 |
| `pq:falcon-512`, `pq:falcon-1024` | Falcon Round 3 compatibility |
| `pq:ml-dsa-44`, `pq:ml-dsa-65`, `pq:ml-dsa-87` | FIPS 204 ML-DSA |
| `pq:slh-dsa-sha2-128s`, `pq:slh-dsa-sha2-128f` | FIPS 205 SLH-DSA |
| `pq:slh-dsa-sha2-192s`, `pq:slh-dsa-sha2-192f` | FIPS 205 SLH-DSA |
| `pq:slh-dsa-sha2-256s`, `pq:slh-dsa-sha2-256f` | FIPS 205 SLH-DSA |
| `pq:slh-dsa-shake-128s`, `pq:slh-dsa-shake-128f` | FIPS 205 SLH-DSA |
| `pq:slh-dsa-shake-192s`, `pq:slh-dsa-shake-192f` | FIPS 205 SLH-DSA |
| `pq:slh-dsa-shake-256s`, `pq:slh-dsa-shake-256f` | FIPS 205 SLH-DSA |

The default V3 signing profile is Ed25519 + ML-DSA-87. Registry membership does not claim external certification or independent cryptographic audit.

---

# Majik Signature Rust API Reference

This guide describes the public Rust API, common workflows, protocol boundaries, and security-sensitive inputs. It complements the [README](./README.md), which covers installation and a first signature, and the [CLI guide](./CLI_README.md), which documents mjksig.

For the complete compiler-generated listing of public Rust items, see [docs.rs](https://docs.rs/majik-signature).

## Contents

- [Protocol model](#protocol-model)
- [Crate entry points](#crate-entry-points)
- [Create and verify a signature](#create-and-verify-a-signature)
- [Streaming content](#streaming-content)
- [File signing](#file-signing)
- [Multi-signer policies, seals, and revisions](#multi-signer-policies-seals-and-revisions)
- [SignRoom session binding](#signroom-session-binding)
- [Trusted timestamps](#trusted-timestamps)
- [Algorithm and hash registries](#algorithm-and-hash-registries)
- [MJKSMAP manifests and utilities](#mjksmap-manifests-and-utilities)
- [V1 compatibility and migration](#v1-compatibility-and-migration)
- [Serialization and file formats](#serialization-and-file-formats)
- [Errors](#errors)
- [Security considerations](#security-considerations)
- [Rustdoc and contribution guidance](#rustdoc-and-contribution-guidance)

---

## Protocol model

The crate-root **MajikSignature** facade uses **V3 for new signing operations**. V3 records use deterministic-CBOR signing preimages, mandatory issuer-policy commitments, immutable predecessor links, and caller-sourced signer trust. V1 and V2 retain separate versioned APIs; the previous V2-first dispatcher is available as **MajikSignatureV2Facade**.

The default signature profile is:

- **Ed25519** — classical signature algorithm.
- **ML-DSA-87 (FIPS 204)** — post-quantum signature algorithm.

Both signatures cover the same canonical payload. Verification requires the signatures declared by the record and the caller's expected signer key set to match and verify.

Protocol selection is explicit:

- Unsuffixed signing and envelope workflows on **MajikSignature** use V3 records.
- V1 records remain available through **protocol::v1** and **MajikSignatureV2Facade**.
- Versioned parsing and verification use the declared version and matching trusted-key type.
- A malformed or invalid V2 record is never retried under V1 rules.

A container version, logical record version, and canonical payload version describe different layers. Do not infer one from another.

## Crate entry points

The crate root re-exports common types and operations for application use.

| Entry point | Purpose |
| --- | --- |
| **MajikSignature** | V2-first static facade for signing, verification, files, sessions, timestamps, parsing, and migration. |
| **protocol::v2** | Explicit V2 handler, records, envelopes, file operations, SignRoom workflows, and wire types. |
| **protocol::v1** | Legacy V1 signatures, envelopes, file operations, and compatibility types. |
| **core::hash** | Typed hash values, hash registry, validators, and streaming hash implementation. |
| **core::signature** | Signature algorithm registry, primitive handlers, and structural validation. |
| **core::embed** | Shared file-format handlers, envelope codecs, and embedding contracts. |
| **utils** | Artifact inspection, migration, CBOR re-encoding, and MJKSMAP construction helpers. |
| **experimental** | Opt-in experimental functionality, including image stamping. |

Most facade operations are associated functions on the zero-sized **MajikSignature** type; there is no facade instance to construct.

## Create and verify a signature

### Generate or load a key

The SDK accepts a **MajikKey** from the companion majik-key crate. Applications that import Majik Key types should add majik-key as a direct dependency.

### Sign bytes

    use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
    use majik_signature::MajikSignature;

    fn main() -> Result<(), Box<dyn std::error::Error>> {
        let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default())?;
        let key = MajikKey::create(
            &mnemonic,
            "<your-passphrase>",
            Some("example signer"),
            &MajikKeyCreateOptions::default(),
        )?;

        let content = b"Content to sign";
        let signature = MajikSignature::sign(content, &key, None)?;

        // Resolve expected signer keys from a trusted key source.
        let expected_signer = MajikSignature::expected_signer_from_key(&key)?;
        let result = signature.verify(content, &expected_signer, None)?;

        assert!(result.valid, "{:?}", result.reason);
        Ok(())
    }

**MajikSignature::sign** accepts bytes, a signing key, and optional **SignOptionsV2**. With **None**, the crate uses its default algorithm and hash configuration.

### Common record-level methods

| Method | Description |
| --- | --- |
| **MajikSignature::sign(content, key, options)** | Create a V2 record from an in-memory byte slice. |
| **MajikSignature::sign_stream(reader, key, options, streaming)** | Create a V2 record while reading content incrementally. |
| **MajikSignature::expected_signer_from_key(key)** | Extract the default V2 public-key set and signer fingerprint from a caller-held key. |
| **MajikSignature::expected_signer_from_key_with_algorithms(key, algorithms)** | Extract a V2 signer descriptor for an explicit algorithm subset. |
| **MajikSignature::verify(content, record, expected_signer, now)** | Dispatch verification for a version-tagged record with matching version-tagged trusted signer input. |
| **MajikSignature::verify_stream(reader, record, expected_signer, now, streaming)** | Streaming equivalent of version-dispatched verification. |
| **MajikSignature::verify_commitment(record, expected_signer, now)** | Verify a V1 or V2 signed commitment using version-matched caller-trusted keys, without claiming that original content bytes were checked. |
| **MajikSignature::verify_digest(digest, record, expected_signer, now)** | Existing V2-only algorithm-tagged digest helper retained for source compatibility. |
| **MajikSignature::verify_digest_versioned(digest, record, expected_signer, session_hash, now)** | Verify a V1 Base64 SHA-256 or V2 algorithm-tagged digest using the matching trusted-key model; V2 results are explicitly commitment-only. |
| **MajikSignature::verify_with_key(content, record, key)** | Verify V1 or V2 content using public keys from a caller-held MajikKey; V2 selects the algorithms recorded in the signature. |
| **MajikSignature::get_protocol_version(record)** | Return the declared version of an already parsed root-facade record. |
| **MajikSignature::deserialize(base64)** | Decode canonical Base64-encoded JSON and dispatch to the V1 or V2 record parser. |
| **MajikSignature::from_cbor(bytes)** | Decode a CBOR record once and dispatch its decoded model to the V1 or V2 parser. |
| **MajikSignature::from_json_str(input)** | Parse a versioned signature JSON string into a typed record input. |
| **MajikSignature::from_json_value(value)** | Parse and structurally validate a JSON value by its declared version. |

The facade's version-dispatched **verify**, **verify_commitment**, **verify_digest_versioned**, and **verify_with_key** operations select the matching protocol implementation. The existing **verify_digest** method remains available as a V2-only convenience to preserve Rust source compatibility. Commitment and versioned digest operations require a version-matched trusted signer input; V1 digest verification additionally accepts the optional expected session-context hash. The Rust API uses **SignatureDigestInput**, **CommitmentVerificationOutput**, and **DigestVerificationOutput** to keep the protocol-specific data models explicit. Cross-version record/key or digest/record combinations are rejected.

**deserialize** accepts canonical Base64 JSON, while **from_cbor** decodes a CBOR value once, reads its declared version, and sends that already-decoded value through the matching V1 or V2 wire adapter. Both operations perform structural parsing only. Neither authenticates signer identity. The root **get_protocol_version** helper accepts an already parsed **MajikSignatureRecordInput**.

The facade's version-dispatched **verify** accepts **MajikSignatureRecordInput** and **ExpectedSignerInput**. For a record already known to be V2, the record-level **verify** method accepts **ExpectedSignerV2** directly.

### Verification is not parsing

Parsing checks the structure and supported version of a record. It does not prove that the record was signed by an identity your application trusts. Cryptographic verification must be performed with trusted public keys obtained independently from the signature data.

## Streaming content

Use reader-based methods when input may be too large to hold in memory:

- **MajikSignature::sign_stream**
- **MajikSignature::verify_stream**
- **MajikSignatureRecordV2::sign_stream** and its verification reader methods
- Reader-based MJKSMAP utilities where available

**StreamingHashOptions** controls read chunk size, an optional maximum input size, expected total size, cancellation, and progress reporting.

    use std::fs::File;
    use majik_key::MajikKey;
    use majik_signature::{MajikSignature, StreamingHashOptions};

    fn sign_large_file(key: &MajikKey) -> Result<(), Box<dyn std::error::Error>> {
        let mut input = File::open("large-archive.bin")?;
        let mut streaming = StreamingHashOptions::default();

        let signature = MajikSignature::sign_stream(
            &mut input,
            key,
            None,
            &mut streaming,
        )?;

        let _ = signature;
        Ok(())
    }

The default chunk size is 1 MiB. The supported chunk-size range is bounded by the streaming implementation. No default total-file-size ceiling is imposed; applications can set **max_bytes** to enforce their own resource policy. Cancellation is checked between read operations, and progress callbacks report completed chunks.

A **Read** stream is consumed as it is hashed. Rewind or reopen the source before a later independent verification pass.

## File signing

The V2 file APIs use the same registered file-format handlers as the V1 compatibility implementation, while writing a V2 envelope.

### Embedded signatures

    use majik_key::MajikKey;
    use majik_signature::{MajikSignature, VerifyFileV2Options};

    fn sign_and_verify(
        file: &[u8],
        key: &MajikKey,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let signed = MajikSignature::sign_file(file, key, None)?;
        let expected_signer = MajikSignature::expected_signer_from_key(key)?;

        let options = VerifyFileV2Options {
            expected_signers: Some(vec![expected_signer]),
            ..Default::default()
        };
        let verification = MajikSignature::verify_file(&signed.blob, Some(&options))?;

        assert!(verification.valid, "{:?}", verification.reason);
        Ok(())
    }

### Detached signatures

Detached signing returns the clean file bytes and the envelope separately. It also includes serialized .mjksig sidecar bytes:

    use majik_key::MajikKey;
    use majik_signature::{EnvelopeInputV2, MajikSignature, VerifyFileV2Options};

    fn sign_detached(
        file: &[u8],
        key: &MajikKey,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let signed = MajikSignature::sign_file_detached(file, key, None)?;
        std::fs::write("report.pdf", &signed.blob)?;
        std::fs::write("report.mjksig", &signed.mjksig)?;

        let envelope = EnvelopeInputV2::Json(Box::new(signed.envelope.clone()));
        let expected_signer = MajikSignature::expected_signer_from_key(key)?;
        let verify_options = VerifyFileV2Options {
            expected_signers: Some(vec![expected_signer]),
            ..Default::default()
        };

        let result = MajikSignature::verify_file_detached(
            &signed.blob,
            &envelope,
            Some(&verify_options),
        )?;
        assert!(result.valid, "{:?}", result.reason);
        Ok(())
    }

The same verification method accepts an **EnvelopeInputV2** built from a JSON envelope, a parsed V2 envelope, or complete .mjksig container bytes.

### File facade methods

| Method | Description |
| --- | --- |
| **sign_file(file, key, options)** | Sign and embed a V2 envelope in a supported file. |
| **sign_file_detached(file, key, options)** | Sign a file and return clean bytes plus detached envelope evidence. |
| **verify_file(file, options)** | Extract and verify an embedded V2 envelope. |
| **verify_file_detached(file, envelope, options)** | Verify file bytes against a separately supplied envelope. |
| **extract_envelope(file, mime_type, force_fallback)** | Extract a V2-compatible envelope without treating extraction as verification. |
| **seal_file(file, sealed_by, timestamp, mime_type, force_fallback, hash_algorithm)** | Recompute and write the V2 envelope integrity seal. |
| **verify_file_with_key(file, key, options)** | Verify an embedded file after adding the caller-held Majik Key to the expected signer set. |
| **verify_file_detached_with_key(file, envelope, key, options)** | Detached equivalent using a caller-held Majik Key. |
| **verify_file_order(file, expected_order, options)** | Check expected signer order for an embedded envelope. |
| **verify_detached_order(file, envelope, expected_order, options)** | Check expected signer order for detached evidence. |
| **verify_file_chain(file, options)** / **verify_detached_chain(file, envelope, options)** | Verify latest bytes and historical signed revision commitments. |
| **verify_file_revisions(final_file, revisions, options)** / **verify_detached_revisions(final_file, revisions, envelope, options)** | Verify the current file and caller-supplied archived revision bytes. |
| **get_allowlist**, **get_signatories**, **get_issuer**, **get_envelope_info** | Read signer, policy, and envelope state without asserting signer identity. |
| **has_signature**, **is_signed**, **is_multi_sig**, **is_sealed** | Structural presence/state helpers; these are not verification results. |
| **verify_seal**, **get_seal_info**, **can_sign**, **can_anchor** | Verify seal integrity or preflight signer/anchor eligibility. |
| **register_chain_anchor**, **get_chain_anchors** | Embed or retrieve an already-confirmed anchor record; no transaction is submitted. |

**VerifyFileV2Options** accepts independently trusted **expected_signers**, an optional verification-time override, MIME type information, and the fallback-handler option. **allow_embedded_signers** can permit keys embedded in the envelope to be used as verification inputs; this is not a substitute for identity trust and should remain disabled where independent signer trust is required.

### File verification result

**FileVerificationV2** aggregates overall validity, per-signer cryptographic results, the parsed envelope and selected handler, and policy, revision-chain, and seal integrity results.

A valid structural seal does not replace verification of each signer's cryptographic record.

## Multi-signer policies, seals, and revisions

V2 envelopes can carry signer and algorithm policies, multiple signer records, an integrity seal, file-version entries, and chain-anchor metadata.

Relevant types include **EnvelopePolicyOptionsV2**, **EnvelopeSignerRuleV2**, **EnvelopeAlgorithmRuleV2**, **ExpectedSignerV2**, **SignerKeyEntry**, **MultiSigEnvelopeV2JSON**, **MajikSignatureEnvelopeV2**, **FileVersionV2Input**, **FileVersionV2**, **EnvelopeSealV2**, and **PolicyIntegrityV2**.

When creating a restricted envelope, pass the policy or expected signer allowlist through **SignFileV2Options**. Subsequent signers are checked against the envelope's signer and algorithm rules.

A revision entry is for workflows in which the document bytes change between participants (for example, a participant adds a visual stamp). The next revision must describe the exact document bytes being signed and link to the preceding revision. When the document does not change, do not add a new revision entry merely because another signer signs.

**MajikSignature::seal_file** updates the envelope integrity seal; it does not itself create a new participant signature. Keep the application-level authorization to seal and the identity of the sealer under your own policy.

External chain anchoring is outside this crate's transaction-submission scope. The SDK exposes anchor metadata and registration helpers; your application or anchoring service must submit and confirm transactions independently.

### Revision-aware file verification

A V2 envelope may contain a **fileVersions** chain when the document bytes change between participants. Each version commits to its content digest and its predecessor. A signature is associated with the revision that was current when that participant signed.

Use the tier-1 chain verifier when you have the current file and envelope, but not necessarily the archived historical files:

| Method | Behavior |
| --- | --- |
| **MajikSignature::verify_file_chain(file, options)** | Extract the embedded envelope, verify the latest revision against the supplied file, and verify earlier records against their signed revision commitments. |
| **MajikSignature::verify_detached_chain(file, envelope, options)** | Same verification model for detached evidence. |
| **MajikSignature::verify_file_detached_chain(file, envelope, options)** | Compatibility alias for detached chain verification. |

The returned **FileChainVerificationV2** contains the latest full **VerificationResultV2**, historical **RevisionCommitmentResultV2** entries, chain validity, and policy/version-chain/seal integrity results. Historical entries set **commitment_only** to true. This means their signed digest and chain commitment were checked, not that unavailable historical file bytes were independently re-hashed.

When the earlier document bytes are available, use archive-assisted verification:

```rust
use majik_signature::{
    MajikSignature, VerifyFileRevisionsV2Options, VerifyFileV2Options,
};

let trusted_signers = vec![
    MajikSignature::expected_signer_from_key(&issuer_key)?,
    MajikSignature::expected_signer_from_key(&reviewer_key)?,
];
let verification = VerifyFileV2Options {
    expected_signers: Some(trusted_signers),
    allow_embedded_signers: false,
    ..Default::default()
};

// The revisions slice contains the archived earlier files.
// The current/final file is supplied separately and is included automatically.
let archive = MajikSignature::verify_file_revisions(
    &current_signed_file,
    &[first_revision.as_slice()],
    Some(&VerifyFileRevisionsV2Options { verification }),
)?;

assert!(archive.is_complete_set);
assert!(archive.all_valid, "{:?}", archive.results);
```

For a detached envelope, call **MajikSignature::verify_detached_revisions(final_file, revisions, envelope, options)**. The detached method accepts the same archive slice semantics: provide earlier files in **revisions** and pass the current/final bytes separately.

**RevisionCheckResultV2** reports the version, status (**Verified**, **Unmatched**, **ChainBroken**, or **SignatureInvalid**), matching signer, content digest, reason, and key source (**caller** or **embedded**). **RevisionSetVerificationV2** also reports whether every revision was supplied and whether policy, version-chain, and seal integrity passed. Supplying caller-trusted **expected_signers** with **allow_embedded_signers: false** is recommended for identity-sensitive verification.

### Chronological signing-order verification

Signing-order verification is separate from revision-chain verification. It checks the observed signatures against an expected signer sequence supplied by the application.

```rust
use majik_signature::{
    MajikSignature, VerifyFileOrderV2Options, VerifyFileV2Options,
};

let expected_order = vec![
    MajikSignature::expected_signer_from_key(&issuer_key)?,
    MajikSignature::expected_signer_from_key(&reviewer_key)?,
];
let options = VerifyFileOrderV2Options {
    verification: VerifyFileV2Options {
        expected_signers: Some(expected_order.clone()),
        allow_embedded_signers: false,
        ..Default::default()
    },
    strict: true,
    // Pin TSA signers independently when their timestamps should be trusted.
    trusted_tsa_signers: None,
};

let result = MajikSignature::verify_file_order(
    &signed_file,
    &expected_order,
    Some(&options),
)?;
assert!(result.valid, "{:?}", result.reason);
assert!(result.order_respected);
```

Use **verify_detached_order** (or its **verify_file_detached_order** compatibility alias) with an **EnvelopeInputV2** for detached evidence. **VerifyFileOrderV2Options.strict** rejects signatures from signers outside the supplied expected order. The result distinguishes missing, invalid, unexpected, and out-of-order signers, and reports equal-timestamp pairs as soft-tie warnings.

An embedded TSA token is not trusted merely because it is present. **trusted_tsa_signers** must contain the independently trusted TSA public-key descriptor; otherwise that participant's timestamp remains self-reported and is identified in **untrusted_tsa_signers**. This affects the trust information used for chronological comparison and is visible in **uses_unattested_timestamp** and each signer's **timestamp_source**.

### Envelope and file inspection

The root facade exposes non-mutating helpers for inspecting V2 files:

| Method | Purpose |
| --- | --- |
| **get_allowlist** | Return the envelope's expected signer descriptors. |
| **get_signatories** / **get_all_signatories** | Return expected, signed, and pending signatory state. |
| **get_signed_signatories** / **get_pending_signatories** | Convenience accessors for the same state breakdown. |
| **get_issuer** | Resolve the policy issuer or first observed signer. |
| **get_envelope_info** | Return a combined signer, policy, revision, seal, and integrity snapshot. |
| **can_sign** | Preflight whether a signer satisfies the envelope's signing policy. |
| **has_signature** / **is_signed** / **is_multi_sig** | Report structural signature or multi-signer state. |
| **get_seal_info** / **verify_seal** / **is_sealed** | Read stored seal metadata, verify its integrity, or check seal presence. |
| **can_anchor** / **get_chain_anchors** | Check anchor eligibility and read stored anchor records. |
| **register_chain_anchor** | Embed an anchor record that has already been obtained/confirmed elsewhere. |

These helpers inspect the stored envelope. They do not make embedded public keys trustworthy, prove a signer identity, or query a blockchain. For identity verification, use the cryptographic verification methods with independently trusted keys. The envelope model also exposes **verify_signature_revision_integrity**, **validate**, and **is_valid** for lower-level integrity and structural checks.

## SignRoom session binding

The V2 SignRoom workflow binds a participant signature to an authoritative session context. The context includes the session identifier, challenge identifier, and policy hash; the SDK derives the context commitment rather than accepting a caller-provided precomputed **session_context_hash** in the session-specific signing method.

For detached file workflows, use **SessionFileSignOptionsV2** with the required **session_context**, **MajikSignature::sign_session_file(file, key, options)**, **SessionFileVerifyOptionsV2** with expected context and signer public keys, and **MajikSignature::verify_session_file(file, envelope, options)**.

Verification options carry authoritative session contexts and trusted public keys keyed by signer fingerprint. They can also carry independent trusted TSA public keys and TSA requirements.

The SDK validates the supplied cryptographic and context commitments. It does **not** issue or authorize challenges, enforce server-side single-use consumption, authenticate application users, or replace the SignRoom service's authorization and lifecycle controls.

## Trusted timestamps

V2 TSA support separates the digest request, token issuance, and trust decision:

1. Prepare a **MajikTsaRequestV2** for a content digest or signature-record attestation.
2. Issue a **MajikTimestampV2** with **MajikSignature::sign_tsa** using the TSA-controlled key and **TsaIdentityV2**.
3. Verify the token with **MajikSignature::verify_tsa**, supplying an independently trusted **ExpectedSignerV2** when TSA identity must be established.

The result distinguishes token validity from trust. A token that verifies against the public key embedded in its own data can be internally consistent without proving that it came from an authorized TSA.

Use signature scope when the timestamp must attest to the specific signer record rather than only the content digest. The TSA field itself is excluded from its own signature-scope commitment to avoid a circular digest.

## Algorithm and hash registries

### Signature algorithms

The V2 signature registry includes handler metadata for:

| Family | Registered variants |
| --- | --- |
| Classical | Ed25519 |
| ML-DSA (FIPS 204) | ML-DSA-44, ML-DSA-65, ML-DSA-87 |
| SLH-DSA (FIPS 205) | SHA2 and SHAKE parameter sets at 128, 192, and 256 security levels, each with f and s variants |
| Falcon | Falcon-512 and Falcon-1024, Round 3 compatibility APIs |

The default profile remains Ed25519 + ML-DSA-87. Falcon Round 3 is a distinct pre-standardization algorithm family; it is not FN-DSA (FIPS 206). Algorithms must also have matching key material available through the installed Majik Key implementation. The registry does not silently substitute one algorithm for another.

Use **SignatureHandlerRegistry::list**, **get**, **require**, or **resolve** to inspect and validate algorithm identifiers. Namespaced identifiers are used in V2 records.

### Hash algorithms

The hash registry includes SHA-256, SHA-384, SHA-512, SHA3-256, and SHA3-512. **MajikHash** is an immutable, algorithm-tagged digest value. Its canonical JSON representation uses lowercase hexadecimal; legacy Base64 JSON remains available for compatibility, while the CBOR model carries raw byte strings.

Use **MajikHash::digest** for one-shot hashing or **MajikHashWriter** for incremental hashing. The streaming reader APIs are useful when input size or memory use matters.

## MJKSMAP manifests and utilities

The crate provides V1 and V2 MJKSMAP models and helper functions from the **utils** module and crate root.

Common operations include creating V1 or V2 manifest entries and manifests, creating entries from readers, resolving files by normalized relative path and content digest, inspecting signature artifacts, migrating V1 signature/envelope/MJKSMAP data to the current logical V2 model, and re-encoding supported legacy containers to CBOR.

The MJKSMAP manifest's integrity digest commits to its canonical manifest payload. Path normalization and collision checks are important to preserve portable lookup semantics. See [MJKSMAP_SPEC.md](./MJKSMAP_SPEC.md) for wire-level rules.

V2 maps also expose inspection and relocation helpers directly on **MajikSignatureMapV2**:

| Method | Behavior |
| --- | --- |
| **get_entry(path)** / **has_entry(path)** | Look up a normalized path or test whether it is present. |
| **without_entry(path)** | Return a new immutable map without the selected path. |
| **get_envelope(path)** / **get_all_envelopes()** | Resolve the envelope model for one or all entries. |
| **find_entry(path, bytes)** | Report whether a path exists and whether the supplied bytes match its stored digest. |
| **find_entries_by_hash(bytes)** | Find entries matching the supplied bytes by each entry's own hash algorithm. |
| **resolve_entry(path, bytes)** | Resolve exact path first, then content hash; distinguishes **PathMatch**, **PathTampered**, **Relocated**, and **NotFound**. |
| **validate()** / **is_valid()** | Revalidate entry structure and the canonical root commitment. |
| **is_mjksmap(bytes)** | Check the MJKSMAP magic prefix; this is format detection, not full validation. |

## V2 detached batch signing and verification

The V2 batch orchestrator is available from the crate root through **MajikSignature** and from **protocol::v2::MajikSignatureV2**. It preserves the V1 workflow shape while writing V2 signature envelopes and schema-V2 MJKSMAP manifests.

Buffered input uses **BatchFileInputV2** and returns **BatchSignResultV2**:

```rust
use majik_signature::{
    BatchFileInputV2, BatchSignOptionsV2, BatchSignResultV2,
    MajikSignature,
};

let files = vec![
    BatchFileInputV2 {
        path: "docs/report.txt".into(),
        blob: b"Report contents".to_vec(),
        mime_type: Some("text/plain".into()),
    },
];
let signed = MajikSignature::sign_batch_detached(&files, &key, Some(&BatchSignOptionsV2::default()))?;
let BatchSignResultV2::Map { map, map_blob, failures } = signed else {
    unreachable!("default batch mode produces a map");
};
assert!(failures.is_empty());
```

Set `BatchSignOptionsV2.mode` to **Some(BatchSignModeV2::Separate)** to produce one MJKSIG sidecar per file. When `continue_on_error` is enabled, signing returns successful outputs plus per-file **BatchSignFailureV2** entries; otherwise the first signing error fails the operation.

For bounded-memory operations, use **StreamingBatchFileInputV2** with a mutable **std::io::Read** source and **BatchStreamingOptionsV2**. Reader-based signing and verification consume canonical unsigned file bytes; unlike buffered signing, the reader API does not inspect or strip an embedded envelope.

```rust
use std::fs::File;
use majik_signature::{
    BatchSignOptionsV2, BatchSignResultV2, BatchStreamingOptionsV2,
    StreamingBatchFileInputV2, MajikSignature,
};

let mut reader = File::open("video.mp4")?;
let mut files = [StreamingBatchFileInputV2 {
    path: "media/video.mp4".into(),
    reader: &mut reader,
    total_bytes: None,
    mime_type: Some("video/mp4".into()),
}];
let mut streaming = BatchStreamingOptionsV2::default();
let signed = MajikSignature::sign_batch_detached_stream(
    &mut files, &key, Some(&BatchSignOptionsV2::default()), &mut streaming,
)?;
let BatchSignResultV2::Map { map, .. } = signed else {
    unreachable!("default batch mode produces a map");
};
```

Use **verify_files_from_mjksmap** or **verify_files_from_mjksmap_stream** to verify extracted files. Supply independently trusted **ExpectedSignerV2** values through **BatchVerifyOptionsV2.expected_signers** or **BatchStreamingVerifyOptionsV2.expected_signers**. Verification prefers direct path matches, reports direct-path content changes as **Tampered**, and falls back to algorithm-tagged content-hash lookup when a path has moved. `require_all_present` rejects inputs that match neither a manifest path nor a manifest content digest.

Streaming verification hashes every digest algorithm required by the manifest in one reader pass, allowing one manifest to contain signers that selected different registered hash algorithms. **BatchStreamingOptionsV2** provides per-file byte limits, an atomic cancellation flag, and progress callbacks. Empty manifests return **NotInMap** without consuming reader inputs.

The V2 batch result statuses are **Verified**, **Invalid**, **Tampered**, and **NotInMap**. Use **summarize_batch_verification** for aggregate counts. These methods are exposed by the root facade, the explicit V2 handler, and **MajikSignatureBatchV2**.

## V1 compatibility and migration

Legacy fixed-profile V1 operations remain available through **protocol::v1**, **MajikSignatureV1**, and **MajikSignatureV1Record**.

The root facade exposes explicit compatibility helpers:

| Method | Description |
| --- | --- |
| **sign_v1(content, key, options)** | Create a V1 signature record explicitly. |
| **from_v1_json(json)** | Parse a typed V1 JSON signature. |
| **migrate_v1_to_v2(record)** | Normalize a typed V1 record to the V2 model without re-signing. |
| **migrate_v1_to_v2_json(json)** | Normalize a V1 JSON record to the V2 model without re-signing. |
| **from_compact(compact, trusted_signer)** | Rehydrate a version-tagged compact record using the matching trusted keys. |
| **verify_compact(content, compact, trusted_signer, now)** | Verify a compact record without treating record-carried public keys as trusted. |

Migration is a data-model/container conversion, not a new signature operation. It does not upgrade the original cryptographic algorithm or change the canonical payload that was originally signed. Keep the original evidence when auditability or long-term interoperability matters.

## Serialization and file formats

### Signature containers

- .mjksig is the portable signature-evidence container.
- .mjksmap is the portable batch-manifest container.
- V2 container data uses CBOR encoding, including native CBOR byte strings for binary cryptographic values.
- Legacy V1 JSON representations and compatibility paths remain available.

The logical signature schema, canonical signing-payload version, and binary container version are separate concepts. Use the protocol specifications rather than inferring protocol semantics from the file extension alone.

### Embedded formats

Built-in handlers cover PNG, JPEG, PDF, WAV, MP3, FLAC, MP4, MKV, MSIX, Office/ODF, and text. The generic fallback handler uses a trailing-block strategy for formats without a native metadata implementation. Applications should select MIME types deliberately when file detection is ambiguous and test round trips for the document formats they intend to support.

See the [MJKSIG specification](./MJKSIG_SPEC.md) and [MJKSMAP specification](./MJKSMAP_SPEC.md) for exact schema, serialization, and compatibility requirements.

## Errors

Fallible public methods return **MajikSignatureResult<T>**, an alias for **Result<T, MajikSignatureError>**.

**MajikSignatureError** is a typed enum with these categories:

| Variant | Use |
| --- | --- |
| **Generic** | General failure, optionally retaining an underlying cause. |
| **Validation** | Invalid input or unsupported field/value; may identify the offending field. |
| **Verification** | Unexpected or internal verification failure. |
| **Key** | Key material or public-key handling failure. |
| **Serialization** | JSON, Base64, CBOR, MJKSIG, or MJKSMAP parsing/encoding failure. |
| **Allowlist** | Signer rejected by an envelope allowlist; includes the rejected signer ID. |

A well-formed signature that does not verify is generally represented by a verification result with **valid: false** and an optional **reason**, rather than treating every cryptographic mismatch as a parser error.

## Security considerations

- **Obtain signer trust independently.** Use expected signer public keys from a trusted directory, identity system, application database, or previously authenticated key exchange.
- **Do not trust embedded keys by default.** A record can carry public keys for transport convenience; those bytes do not prove the signer identity.
- **Keep key-handling boundaries clear.** Protect mnemonic phrases, passphrases, and unlocked signing keys with the application's secret-management controls.
- **Pin TSA keys when provenance matters.** Internal token consistency is distinct from trust in the timestamp authority.
- **Treat parsing and inspection as non-verification.** Extracting an envelope, parsing JSON, inspecting a file, or checking a structural seal does not verify every signer.
- **Apply application-level authorization.** Challenge issuance/consumption, access control, signer consent, and external blockchain submission are outside the cryptographic SDK.
- **Bound untrusted inputs.** The crate validates lengths, encodings, algorithms, nesting, and collection sizes. Applications should still enforce request, file, and workload limits appropriate to their deployment.

Read [SECURITY.md](./SECURITY.md) for the security model and vulnerability-reporting process.

## Rustdoc and contribution guidance

Rust uses documentation comments rather than JSDoc syntax:

- **///** documents the item that follows: a module item, type, trait, field, constant, or method.
- **//!** documents the enclosing crate or module.
- Rustdoc comments support Markdown, intra-doc links, and fenced Rust examples.
- Public methods should explain inputs, outputs, trust assumptions, and relevant failure conditions. Use **# Examples**, **# Errors**, **# Panics**, and **# Safety** sections where they apply.

Useful checks when contributing documentation:

    cargo test
    cargo test --doc
    cargo doc --no-deps
    RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" cargo doc --no-deps

For API changes, update the relevant rustdoc comments, this reference, the crate README, and any affected protocol specification or CLI guide. Examples should be compiled where practical and should reflect the versioned API that the crate actually exports.


## V3 envelope verification example

```rust
use majik_signature::{
    CreateEnvelopeV3Options, MajikSignature, VerifyEnvelopeOptionsV3,
};

let envelope = MajikSignature::create_issuer_envelope(
    content,
    &issuer_key,
    &CreateEnvelopeV3Options::default(),
)?;
let expected_signer = MajikSignature::expected_signer_from_key(&issuer_key)?;
let result = MajikSignature::verify_envelope(
    &envelope,
    &VerifyEnvelopeOptionsV3 {
        content: Some(content.to_vec()),
        expected_signers: vec![expected_signer],
        require_trusted_signers: Some(true),
        require_sealed: false,
        ..Default::default()
    },
)?;
assert!(result.valid);
```

For V3 manifests, distinguish content-only `MjksMapV3::verify_files` from issuer-authenticated `verify_authenticated_files`. Supply the root signer descriptor through `VerifyEnvelopeOptionsV3`; the manifest's embedded root key is not an identity trust anchor.

