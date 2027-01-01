# Majik Signature Rust API Reference

This document describes the current Rust 3.0.1 public API and its security-sensitive behavior. Rust uses idiomatic snake_case methods, synchronous results, and owned/borrowed values; it does not promise source-level equivalence with the asynchronous TypeScript API.

## Protocol model

The root `MajikSignature` facade uses **logical protocol V3** for new records, envelopes, file signing, verification, sealing, and TSA operations. V3 uses a deterministic-CBOR signing preimage, an issuer-authenticated policy commitment, and immutable ordered signature records.

Use the compatibility surfaces explicitly:

| Surface | Purpose |
| --- | --- |
| `MajikSignature` | V3-first root facade. |
| `protocol::v3` | V3 records, envelopes, batch/MJKSMAP, SignRoom, revisions, signing order, TSA, and chain-anchor models. |
| `MajikSignatureV2Facade` | Previous V2-first root facade for applications migrating from the old root API. |
| `protocol::v2` | Historical V2 record, envelope, file, MJKSMAP, batch, SignRoom, TSA, revision, order, and anchor APIs. |
| `protocol::v1` | Historical fixed-profile V1 APIs. |

Container encoding, logical record version, and canonical payload version are separate layers. A parser or verifier never retries a failed V3 operation under a different protocol.

The default V3 signature profile is Ed25519 + ML-DSA-87. See [docs/COMPATIBILITY.md](./docs/COMPATIBILITY.md) for the exact Rust algorithm inventory and differences from TypeScript.

## Create and verify an envelope

For an ordinary signing workflow, `create_issuer_envelope` creates the canonical issuer policy and first signature in one operation:

```rust
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_signature::{
    CreateEnvelopeV3Options, MajikSignature, VerifyEnvelopeOptionsV3,
};

fn sign_and_verify() -> Result<(), Box<dyn std::error::Error>> {
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default())?;
    let key = MajikKey::create(
        &mnemonic,
        "<your-passphrase>",
        Some("example signer"),
        &MajikKeyCreateOptions::default(),
    )?;
    let content = b"content to sign";

    let envelope = MajikSignature::create_issuer_envelope(
        content,
        &key,
        &CreateEnvelopeV3Options::default(),
    )?;

    // This descriptor must come from an independently trusted key source.
    let expected_signer = MajikSignature::expected_signer_from_key(&key)?;
    let result = MajikSignature::verify_envelope(
        &envelope,
        &VerifyEnvelopeOptionsV3 {
            content: Some(content.to_vec()),
            expected_signers: vec![expected_signer],
            require_trusted_signers: Some(true),
            ..Default::default()
        },
    )?;

    assert!(result.valid, "{:?}", result.reason);
    Ok(())
}
```

The lower-level `MajikSignature::sign` method creates a single V3 record from `SignOptionsV3`. That type requires a caller-supplied `policy_hash`; use an envelope's canonical `create_policy_hash` method or the higher-level issuer-envelope workflow rather than inventing a policy digest.

Common root facade methods:

| Method | Purpose |
| --- | --- |
| `create_issuer_envelope` | Create the issuer policy and first signature. |
| `co_sign` | Append a signer record linked to the immediately preceding record. |
| `verify_envelope` | Verify signatures, content, trusted identities, policy/quorum, order, seal, and TSA evidence. |
| `seal_envelope` / `verify_seal` | Create or verify an authenticated snapshot seal. |
| `sign` / `verify` | Sign or verify a V3 record. |
| `sign_stream` / `verify_stream` | Hash a reader incrementally and operate on its V3 record. |
| `from_json` / `from_cbor` | Parse a V3 record; parsing alone does not authenticate it. |
| `expected_signer_from_key` | Extract a signer descriptor from a key; it is trusted only if the application trusts its source. |
| `implementation_registry` | Inspect the registered V1/V2/V3 implementation descriptors. |

## Raw-byte primitives

The facade exposes raw signature operations for standards integrations that need to sign a message without creating an MJKSIG record:

- `sign_bytes(message, key, algorithm)`
- `sign_bytes_with_context(message, key, algorithm, context)`
- `public_key_from_majik_key(key, algorithm)`
- `verify_bytes(message, signature, public_key, algorithm)`
- `verify_bytes_with_context(message, signature, public_key, algorithm, context)`

The algorithm must be registered by the Rust build and present in the supplied Majik Key when signing or extracting its public key. Non-empty contexts are supported by ML-DSA, SLH-DSA, and RFC 10073 composite handlers. Public-key extraction does not establish identity trust. The Rust implementation currently exposes fewer standalone algorithms than TypeScript; see the [algorithm matrix](./docs/COMPATIBILITY.md#signature-algorithm-coverage).

## Embedded and detached file signing

The root facade accepts V3 file options. Verification stores the full envelope requirements in `VerifyFileV3Options.verification`:

```rust
use majik_key::MajikKey;
use majik_signature::{MajikSignature, VerifyEnvelopeOptionsV3, VerifyFileV3Options};

fn verify_signed_file(bytes: &[u8], key: &MajikKey) -> Result<(), Box<dyn std::error::Error>> {
    let expected_signer = MajikSignature::expected_signer_from_key(key)?;
    let options = VerifyFileV3Options {
        verification: VerifyEnvelopeOptionsV3 {
            expected_signers: vec![expected_signer],
            require_trusted_signers: Some(true),
            ..Default::default()
        },
        ..Default::default()
    };
    let result = MajikSignature::verify_file(bytes, Some(&options))?;
    assert!(result.verification.valid, "{:?}", result.verification.reason);
    Ok(())
}
```

Use:

- `sign_file` and `verify_file` for an embedded envelope.
- `sign_file_detached` and `verify_file_detached` for an unsigned/original file plus an `.mjksig` sidecar.
- `seal_file` and `verify_seal_file` for an embedded authenticated seal.
- `EnvelopeInputV3::Mjksig`, `EnvelopeInputV3::Envelope`, or `EnvelopeInputV3::Json` to provide detached evidence.

File verification strips the embedded envelope using the selected format handler before hashing the original content. A format handler is not an identity trust source.

## Streaming content

`sign_stream` and `verify_stream` consume a `std::io::Read` input incrementally. `StreamingHashOptions` controls chunk size, optional maximum input size, expected total length, cancellation, and progress reporting.

A reader is consumed as it is hashed. Rewind or reopen it before another independent pass. The default chunk size is 1 MiB; the implementation bounds the permitted chunk-size range.

## Multi-signer policy and trust

V3 separates these outcomes:

1. **Cryptographic validity:** every declared signature verifies under its corresponding public key.
2. **Content verification:** the actual supplied bytes match the signed content digest.
3. **Signer trust:** a caller-sourced trust descriptor or provider authenticates the identity and exact key set.
4. **Policy satisfaction:** issuer signer/algorithm rules, required signers, and quorum are met using distinct trusted identities.
5. **Authenticated order:** predecessor commitments and signed order attestations establish sequence; the signatures array alone is not a trust assertion.
6. **Seal validity and sealer trust:** snapshot hash/signature validity and caller trust in the sealer are distinct.
7. **Trusted time:** a TSA token must match the original request and a caller-trusted TSA.

The default V3 verification path requires caller-trusted signer descriptors. Embedded keys can support explicit compatibility-mode cryptographic checks, but do not become trusted and do not satisfy trusted-signer or trusted-quorum requirements.

## V3 workflow modules

The V3 SDK also exposes dedicated modules for workflows that are more than a single record:

| Module | Capability |
| --- | --- |
| `protocol::v3::mjksmap` | Authenticated manifest root, canonical path entries, and per-file V3 envelopes. |
| `protocol::v3::batch` | Bounded batch creation and verification over V3 manifests. |
| `protocol::v3::session` | SignRoom session and participant-challenge binding. |
| `protocol::v3::revisions` | Revision descriptors and version-chain commitments. |
| `protocol::v3::order` | Issuer-authenticated signing-order attestations. |
| `protocol::v3::tsa` | Nonce-bound TSA requests, token issuance, attachment, and verification. |
| `protocol::v3::anchor` | Chain-anchor request/evidence models and caller-supplied verification. |

The SDK does not contact a TSA, chain, or trust service implicitly. Applications provide transport, trust, persistence, and atomic append controls.

## V1/V2 compatibility

Use `MajikSignatureV2Facade` to retain the earlier root facade, or use the explicit `protocol::v1` and `protocol::v2` handlers and types.

V2 continues to provide the historical algorithm-tagged record/envelope format, file operations, detached/buffered/streaming batch workflows, MJKSMAP, SignRoom, TSA tokens, revision chains, signing-order checks, and chain-anchor metadata. V1 remains the fixed-profile legacy protocol. The migration utilities under `utils` help inspect and re-encode older artifacts; migration does not silently validate a signature or change its historical signing preimage.

See [docs/COMPATIBILITY.md](./docs/COMPATIBILITY.md) for the exact protocol and workflow mapping.

## File formats and errors

The built-in file-format handlers cover PNG, JPEG, PDF, WAV, MP3, FLAC, MP4, MKV, MSIX, Office/ODF documents, and text. The fallback handler embeds a portable envelope trailer when no dedicated handler is selected.

Fallible operations return `MajikSignatureResult<T>`. Parsing/validation errors, key errors, serialization failures, and cryptographic verification failures are distinct error categories. A parsed record is not necessarily valid or trusted.

## Security guidance

- Obtain expected signer public keys from an independently authenticated source.
- Do not treat embedded keys or fingerprint strings as proof of identity.
- Use required trusted signers/quorum when application policy requires them.
- Treat signer timestamps as self-reported unless a trusted TSA token attests the signature record.
- Validate the full chain when the signing order matters.
- A hash-only legacy V2 seal is not an authenticated digital signature.
- Use bounded input and storage policies for untrusted artifacts.

See [SECURITY.md](./SECURITY.md) for the security model and [docs/COMPATIBILITY.md](./docs/COMPATIBILITY.md) for unsupported algorithms and workflows.
