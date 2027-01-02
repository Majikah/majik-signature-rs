# Majik Signature Rust CLI

`mjksig` is the optional Rust command-line interface for signing, verifying, sealing, inspecting, and timestamping Majik Signature artifacts.

## Installation

```bash
cargo install majik-signature --features cli
mjksig --help
```

The command requires Rust 1.89 or newer at installation time. Key input is a Majik Key JSON backup. Set `MAJIK_KEY_PASSPHRASE` for non-interactive operation; otherwise the CLI prompts securely where supported.

## Protocol selection

The CLI defaults to logical **V3** for single-file signing, verification, and sealing. Use explicit selectors for historical artifacts:

| Selector | Behavior |
| --- | --- |
| No selector or `--v3` | V3 single-file operations. |
| `--v2` | Historical V2 behavior, including the CLI's MJKSMAP/folder, batch, map co-sign, signing-order, and legacy TSA-token routes. |
| `--v1` | Legacy fixed-profile V1 operations where supported. |

The selectors are mutually exclusive. V3 CLI currently does not route folder/MJKSMAP/batch, map co-sign, or the V1/V2 `--order` flow. Those workflows remain available through V2 CLI compatibility options and the SDK's versioned modules. The V3 SDK itself has V3 batch/MJKSMAP and order APIs; this limitation is specific to the CLI surface.

## Commands

| Command | Purpose |
| --- | --- |
| `sign` | Sign a file; V3 is the default. |
| `verify` | Verify an embedded envelope, detached `.mjksig`, or supported `.mjksmap` input. |
| `seal` | Seal an embedded envelope or detached evidence where supported by the selected protocol. |
| `can-sign` | Check whether a Majik Key is permitted to sign the selected input. |
| `inspect` | Inspect an embedded envelope or detached `.mjksig`; inspection is not verification. |
| `tsa-request` | Create a nonce-bound V3 timestamp-authority request. |
| `tsa-attach` | Attach a V3 token only when it matches the saved original request. |

## Common usage

### V3 embedded signing

```bash
mjksig sign report.pdf --key signer.json --output report.signed.pdf
```

### V3 detached signing

```bash
mjksig sign report.pdf --key signer.json --detached --output report.mjksig
```

### Choose an explicit registered profile

Repeat `--algorithm` for the algorithms in a signer profile. The selected algorithms must be implemented by this Rust build and present in the Majik Key. For example:

```bash
mjksig sign report.pdf --key signer.json \
  --algorithm classic:ed25519 \
  --algorithm pq:ml-dsa-87
```

### Verify with caller-trusted signer identities

```bash
mjksig verify report.signed.pdf --trusted-signer expected-signer.json --require-trusted
```

Additional V3 verification flags include:

- `--trusted-sealer` and `--require-trusted-sealer`
- `--trusted-tsa` and `--require-trusted-timestamps`
- `--require-sealed` and `--expected-policy-hash`
- `--required-signer` and `--quorum`
- `--allow-embedded-signers` for explicit cryptographic compatibility mode without identity trust

### V3 timestamp request and attachment

```bash
mjksig tsa-request report.signed.pdf --scope signature --output report.tsa-request.json
mjksig tsa-attach report.signed.pdf --request report.tsa-request.json \
  --token report.tsa-token.json --signer <signer-fingerprint> --output report.timestamped.pdf
```

The CLI prepares and validates the request/token relationship. TSA transport and the source of trusted TSA public keys remain application/service responsibilities.

### Historical V2 batch workflow

```bash
mjksig sign ./release-folder --key signer.json --v2 --map --output release.mjksmap
mjksig verify release.mjksmap --v2
```

V2 folder and map options such as `--map`, `--cosign`, `--bundle`, and `--continue-on-error` are not V3 options in the Rust CLI. The verifier rejects incompatible protocol/option combinations instead of silently changing versions.

## Output and exit behavior

Use `--json` for machine-readable command results. The CLI returns:

- `0` when the operation succeeds and verification requirements are met.
- `1` when the operation fails or verification returns an unsuccessful result.
- `2` for invalid usage or mutually incompatible command-line options.

Use `--overwrite` only when replacing an existing destination is intended. The CLI stages file outputs and enforces path-containment and symlink checks in the platform-specific filesystem layer.

## Security notes

- Protect Majik Key JSON backups and passphrases; do not place passphrases in source control.
- Use caller-trusted signer descriptors for identity-sensitive verification.
- Embedded-key verification is not identity trust.
- Inspection and parsing do not verify signatures.
- The CLI does not submit blockchain transactions or contact trust services implicitly.

For V3 record semantics and the complete versioned SDK surface, see [API_REFERENCE.md](./API_REFERENCE.md). For protocol and algorithm differences from TypeScript, see [docs/COMPATIBILITY.md](./docs/COMPATIBILITY.md).
