//! Port of `cli.ts` — the `mjksig` command-line tool (`cargo install majik-signature --features cli`).

/// Strict typed protocol selection helpers for CLI integrations.
pub mod protocol;

use crate::cli_core::*;
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "mjksig",
    version,
    about = "Majik Signature CLI — V3-first signing, verification, sealing, TSA evidence, and explicit V1/V2 compatibility workflows."
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sign a file or folder. Embedded signing is the default.
    Sign(SignArgs),
    /// Verify an embedded signature, detached .mjksig, or .mjksmap.
    Verify(VerifyArgs),
    /// Seal an embedded signature envelope or detached .mjksig.
    Seal(SealArgs),
    /// Check whether a Majik Key is permitted to sign a file.
    #[command(name = "can-sign")]
    CanSign(CanSignArgs),
    /// Inspect an embedded envelope or a detached .mjksig.
    Inspect(InspectArgs),
    /// Create a nonce-bound V3 timestamp-authority request.
    #[command(name = "tsa-request")]
    TsaRequest(TsaRequestArgs),
    /// Attach a V3 timestamp token using its exact original request.
    #[command(name = "tsa-attach")]
    TsaAttach(TsaAttachArgs),
}

#[derive(Args)]
struct SignArgs {
    input: String,
    /// Majik Key JSON backup used for signing.
    #[arg(short, long)]
    key: String,
    /// Output file or output directory.
    #[arg(short, long)]
    output: Option<String>,
    /// Explicitly select historical protocol V2.
    #[arg(long, conflicts_with_all = ["v1", "v3"])]
    v2: bool,
    /// Write a legacy V1 signature or envelope.
    #[arg(long, conflicts_with_all = ["v2", "v3"])]
    v1: bool,
    /// Explicitly select logical protocol V3 (the default).
    #[arg(long, conflicts_with_all = ["v1", "v2"])]
    v3: bool,
    /// Signature algorithm ID; may be repeated for hybrid or multi-algorithm profiles.
    #[arg(long = "algorithm", action = clap::ArgAction::Append)]
    algorithm: Vec<String>,
    /// Namespaced digest algorithm ID, e.g. hash:sha3-512.
    #[arg(long = "hash-algorithm")]
    hash_algorithm: Option<String>,
    #[arg(long)]
    detached: bool,
    #[arg(long, alias = "mjksmap", alias = "as-map")]
    map: bool,
    #[arg(long, alias = "cosign-map")]
    cosign: Option<String>,
    #[arg(long)]
    bundle: bool,
    #[arg(long)]
    seal: bool,
    #[arg(long)]
    content_type: Option<String>,
    #[arg(long)]
    timestamp: Option<String>,
    #[arg(long)]
    valid_until: Option<String>,
    /// Additional Majik Key JSON used for the signing allowlist (repeatable).
    #[arg(long = "allow-key")]
    allow_key: Vec<String>,
    /// Additional signer identities required by the new V3 envelope policy.
    #[arg(long = "required-signer", action = clap::ArgAction::Append)]
    required_signer: Vec<String>,
    /// Minimum number of distinct trusted V3 participants.
    #[arg(long)]
    quorum: Option<usize>,
    #[arg(long)]
    tsa_token: Option<String>,
    #[arg(long)]
    continue_on_error: bool,
    #[arg(long)]
    overwrite: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct VerifyArgs {
    input: String,
    #[arg(short, long)]
    key: Option<String>,
    #[arg(long)]
    detached: Option<String>,
    #[arg(long)]
    map: Option<String>,
    /// Comma-separated signer fingerprints.
    #[arg(long, value_delimiter = ',')]
    order: Vec<String>,
    #[arg(long)]
    strict: bool,
    /// Explicitly select historical protocol V2.
    #[arg(long, conflicts_with_all = ["v1", "v3"])]
    v2: bool,
    /// Verify using the legacy V1 protocol.
    #[arg(long, conflicts_with_all = ["v2", "v3"])]
    v1: bool,
    /// Explicitly select logical protocol V3 (the default).
    #[arg(long, conflicts_with_all = ["v1", "v2"])]
    v3: bool,
    /// Caller-trusted signer descriptor JSON files (repeatable).
    #[arg(long = "trusted-signer", action = clap::ArgAction::Append)]
    trusted_signer: Vec<String>,
    /// Caller-trusted sealer descriptor JSON file.
    #[arg(long = "trusted-sealer")]
    trusted_sealer: Option<String>,
    /// Caller-trusted timestamp authority descriptor JSON file.
    #[arg(long = "trusted-tsa")]
    trusted_tsa: Option<String>,
    /// Permit cryptographic verification using embedded keys without identity trust.
    #[arg(long)]
    allow_embedded_signers: bool,
    /// Require caller-trusted signer identities.
    #[arg(long)]
    require_trusted: bool,
    /// Require fresh trusted signature-scope timestamps for all participants.
    #[arg(long)]
    require_trusted_timestamps: bool,
    /// Maximum TSA token age in milliseconds.
    #[arg(long)]
    max_timestamp_age: Option<u64>,
    /// Maximum TSA token future skew in milliseconds.
    #[arg(long)]
    max_timestamp_future_skew: Option<u64>,
    /// Require an authenticated V3 envelope seal.
    #[arg(long)]
    require_sealed: bool,
    /// JSON file containing the expected V3 policy hash.
    #[arg(long)]
    expected_policy_hash: Option<String>,
    /// Require a caller-trusted sealer.
    #[arg(long)]
    require_trusted_sealer: bool,
    /// Additional signer fingerprints required by the envelope policy.
    #[arg(long = "required-signer", action = clap::ArgAction::Append)]
    required_signer: Vec<String>,
    /// Minimum number of distinct trusted participants.
    #[arg(long)]
    quorum: Option<usize>,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct SealArgs {
    input: String,
    #[arg(short, long)]
    key: String,
    #[arg(short, long)]
    output: Option<String>,
    #[arg(long)]
    timestamp: Option<String>,
    /// Commitment hash algorithm; defaults to SHA3-512 for V2 seals.
    #[arg(long = "hash-algorithm")]
    hash_algorithm: Option<String>,
    /// Explicitly select historical protocol V2.
    #[arg(long, conflicts_with_all = ["v1", "v3"])]
    v2: bool,
    /// Seal a legacy V1 envelope.
    #[arg(long, conflicts_with_all = ["v2", "v3"])]
    v1: bool,
    /// Explicitly select logical protocol V3 (the default).
    #[arg(long, conflicts_with_all = ["v1", "v2"])]
    v3: bool,
    #[arg(long)]
    overwrite: bool,
    #[arg(long)]
    json: bool,
}

/// Create a nonce-bound V3 timestamp request for a signer record.
#[derive(Args)]
struct TsaRequestArgs {
    input: String,
    #[arg(long)]
    detached: Option<String>,
    #[arg(long)]
    signer: Option<String>,
    #[arg(long, default_value = "signature")]
    scope: String,
    #[arg(short, long)]
    output: Option<String>,
    #[arg(long)]
    overwrite: bool,
    #[arg(long)]
    json: bool,
}

/// Attach a V3 timestamp token after it matches the exact saved request.
#[derive(Args)]
struct TsaAttachArgs {
    input: String,
    #[arg(long)]
    detached: Option<String>,
    #[arg(long)]
    token: String,
    #[arg(long)]
    request: String,
    #[arg(long)]
    signer: String,
    #[arg(short, long)]
    output: Option<String>,
    #[arg(long)]
    overwrite: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct CanSignArgs {
    input: String,
    #[arg(short, long)]
    key: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct InspectArgs {
    input: String,
    #[arg(long)]
    json: bool,
}

fn normalize_order(values: Vec<String>) -> Vec<String> {
    values.into_iter().map(|value| value.trim().to_string()).filter(|value| !value.is_empty()).collect()
}

fn selected_schema_version(v1: bool, v2: bool, v3: bool) -> u8 {
    let selected = (v1 as usize) + (v2 as usize) + (v3 as usize);
    if selected > 1 {
        usage_fail("--v1, --v2, and --v3 are mutually exclusive.");
    }
    if v1 {
        1
    } else if v2 {
        2
    } else {
        3
    }
}

fn usage_fail(message: &str) -> ! {
    eprintln!("✘ {message}");
    std::process::exit(2);
}

fn normalize_sign(a: SignArgs) -> SignCliOptions {
    let cosign = a.cosign.clone();
    let schema_version = selected_schema_version(a.v1, a.v2, a.v3);
    if schema_version == 1
        && (!a.algorithm.is_empty()
            || a.hash_algorithm.is_some()
            || !a.required_signer.is_empty()
            || a.quorum.is_some())
    {
        usage_fail("--algorithm, --hash-algorithm, --required-signer, and --quorum require V2 or V3.");
    }
    if schema_version == 3
        && (a.map || a.cosign.is_some() || a.bundle || a.continue_on_error || a.tsa_token.is_some())
    {
        usage_fail("V3 supports single-file signing only; use V2 for MJKSMAP, folder bundles, and legacy TSA-token options.");
    }
    if a.quorum == Some(0) {
        usage_fail("--quorum must be at least 1.");
    }
    let hash_algorithm = a.hash_algorithm.as_deref().map(|value| {
        crate::core::hash::HashAlgorithmId::parse(value)
            .unwrap_or_else(|error| usage_fail(&error.to_string()))
    });
    if a.map && a.detached {
        usage_fail("--map and --detached cannot be combined.");
    }
    if a.map && cosign.is_some() {
        usage_fail("--map and --cosign cannot be combined.");
    }
    if a.detached && cosign.is_some() {
        usage_fail("--detached and --cosign cannot be combined.");
    }
    if a.bundle && !a.map && cosign.is_none() {
        usage_fail("--bundle requires --map or --cosign.");
    }
    if schema_version == 2 && a.tsa_token.is_some() && !a.detached && !(a.v1 && cosign.is_some()) {
        usage_fail(
            "--tsa-token requires single-file --detached signing for v2; legacy v1 cosign may still use it with --v1.",
        );
    }
    if !a.allow_key.is_empty() && cosign.is_some() {
        usage_fail("--allow-key cannot be used with --cosign.");
    }
    let mode = if cosign.is_some() {
        SignMode::CosignMap
    } else if a.map {
        SignMode::Map
    } else if a.detached {
        SignMode::Detached
    } else {
        SignMode::Embedded
    };
    SignCliOptions {
        schema_version,
        algorithms: (!a.algorithm.is_empty()).then_some(a.algorithm),
        hash_algorithm,
        input: a.input,
        key_path: a.key,
        mode,
        output: a.output,
        content_type: a.content_type,
        timestamp: a.timestamp,
        valid_until: a.valid_until,
        allow_key_paths: a.allow_key,
        continue_on_error: a.continue_on_error,
        bundle: a.bundle,
        seal: a.seal,
        tsa_token_path: a.tsa_token,
        overwrite: a.overwrite,
        json: a.json,
        cosign_map_path: cosign,
        required_signer_ids: a.required_signer,
        quorum_size: a.quorum,
    }
}

fn finish(outcome: Result<CliResult, Box<dyn std::error::Error + Send + Sync>>, json: bool) -> i32 {
    match outcome {
        Ok(r) => {
            if json {
                print_json_result(&r);
            } else {
                print_result(&r);
            }
            if r.ok {
                0
            } else {
                1
            }
        }
        Err(e) => {
            print_failure(e.as_ref());
            1
        }
    }
}

fn with_schema_version(
    outcome: crate::cli_core::io::CliOutcome<CliResult>,
    schema_version: u8,
) -> crate::cli_core::io::CliOutcome<CliResult> {
    outcome.map(|mut result| {
        result.data.insert("schemaVersion".to_string(), serde_json::Value::from(schema_version));
        result
    })
}

/// Run the `mjksig` command-line interface using the current process arguments.
pub fn run() {
    let cli = Cli::parse();
    let code = match cli.command {
        Cmd::Sign(a) => {
            let o = normalize_sign(a);
            let json = o.json;
            let outcome = match o.schema_version {
                1 => run_sign(&o),
                2 => crate::cli_core::operations_v2::run_sign(&o),
                _ => crate::cli_core::operations_v3::run_sign(&o),
            };
            finish(with_schema_version(outcome, o.schema_version), json)
        }
        Cmd::Verify(a) => {
            if a.map.is_some() && a.detached.is_some() {
                usage_fail("--map and --detached cannot be combined.");
            }
            if a.strict && a.order.is_empty() {
                usage_fail("--strict requires --order.");
            }
            let schema_version = selected_schema_version(a.v1, a.v2, a.v3);
            if schema_version == 3 && (a.map.is_some() || !a.order.is_empty() || a.strict) {
                usage_fail("V3 verification is single-file; --map, --order, and --strict are V1/V2 options.");
            }
            if a.quorum == Some(0) {
                usage_fail("--quorum must be at least 1.");
            }
            if schema_version == 1
                && (!a.trusted_signer.is_empty()
                    || a.trusted_sealer.is_some()
                    || a.trusted_tsa.is_some()
                    || a.require_sealed
                    || a.expected_policy_hash.is_some())
            {
                usage_fail("V3 trust, seal, and TSA options require V2 or V3.");
            }
            let o = VerifyCliOptions {
                schema_version,
                input: a.input,
                key_path: a.key,
                detached_path: a.detached,
                map_path: a.map,
                order: normalize_order(a.order),
                strict: a.strict,
                trusted_signer_paths: a.trusted_signer,
                trusted_sealer_path: a.trusted_sealer,
                trusted_tsa_path: a.trusted_tsa,
                allow_embedded_signers: a.allow_embedded_signers,
                require_trusted: a.require_trusted,
                require_trusted_timestamps: a.require_trusted_timestamps,
                max_timestamp_age_ms: a.max_timestamp_age,
                max_timestamp_future_skew_ms: a.max_timestamp_future_skew,
                require_sealed: a.require_sealed,
                expected_policy_hash_path: a.expected_policy_hash,
                require_trusted_sealer: a.require_trusted_sealer,
                required_signer_ids: a.required_signer,
                quorum_size: a.quorum,
                json: a.json,
            };
            let json = o.json;
            let outcome = match o.schema_version {
                1 => run_verify(&o),
                2 => crate::cli_core::operations_v2::run_verify(&o),
                _ => crate::cli_core::operations_v3::run_verify(&o),
            };
            finish(with_schema_version(outcome, o.schema_version), json)
        }
        Cmd::Seal(a) => {
            let schema_version = selected_schema_version(a.v1, a.v2, a.v3);
            if schema_version == 1 && a.hash_algorithm.is_some() {
                usage_fail("--hash-algorithm requires V2 or V3.");
            }
            let hash_algorithm = a.hash_algorithm.as_deref().map(|value| {
                crate::core::hash::HashAlgorithmId::parse(value)
                    .unwrap_or_else(|error| usage_fail(&error.to_string()))
            });
            let o = SealCliOptions {
                schema_version,
                hash_algorithm,
                input: a.input,
                key_path: a.key,
                output: a.output,
                timestamp: a.timestamp,
                overwrite: a.overwrite,
                json: a.json,
            };
            let json = o.json;
            let outcome = match o.schema_version {
                1 => run_seal(&o),
                2 => crate::cli_core::operations_v2::run_seal(&o),
                _ => crate::cli_core::operations_v3::run_seal(&o),
            };
            finish(with_schema_version(outcome, o.schema_version), json)
        }
        Cmd::CanSign(a) => {
            let o = CanSignCliOptions { input: a.input, key_path: a.key, json: a.json };
            let json = o.json;
            let v3 = crate::cli_core::operations_v3::run_can_sign_if_v3(&o);
            let outcome = match v3 {
                Ok(Some(value)) => Ok(value),
                Ok(None) => crate::cli_core::operations_v2::run_can_sign(&o),
                Err(error) => Err(error),
            };
            finish(outcome, json)
        }
        Cmd::Inspect(a) => {
            let o = InspectCliOptions { input: a.input, json: a.json };
            let json = o.json;
            let v3 = crate::cli_core::operations_v3::run_inspect_if_v3(&o);
            let outcome = match v3 {
                Ok(Some(value)) => Ok(value),
                Ok(None) => crate::cli_core::operations_v2::run_inspect(&o),
                Err(error) => Err(error),
            };
            finish(outcome, json)
        }
        Cmd::TsaRequest(args) => {
            let scope = match args.scope.as_str() {
                "content" => crate::protocol::v3::types::TSADigestScopeV3::Content,
                "signature" => crate::protocol::v3::types::TSADigestScopeV3::Signature,
                _ => usage_fail("--scope must be either content or signature."),
            };
            let output = args.output.unwrap_or_else(|| format!("{}.tsa-request.json", args.input));
            let o = TsaRequestCliOptions {
                input: args.input,
                detached_path: args.detached,
                signer_id: args.signer,
                scope,
                output,
                overwrite: args.overwrite,
                json: args.json,
            };
            let json = o.json;
            finish(crate::cli_core::operations_v3::run_tsa_request(&o), json)
        }
        Cmd::TsaAttach(args) => {
            let o = TsaAttachCliOptions {
                input: args.input,
                detached_path: args.detached,
                token_path: args.token,
                request_path: args.request,
                signer_id: args.signer,
                output: args.output,
                overwrite: args.overwrite,
                json: args.json,
            };
            let json = o.json;
            finish(crate::cli_core::operations_v3::run_tsa_attach(&o), json)
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod parser_tests {
    #[test]
    fn cli_protocol_selectors_default_to_v3_and_keep_v1_v2_explicit() {
        let default = Cli::try_parse_from(["mjksig", "sign", "input.txt", "-k", "key.json"]).unwrap();
        match default.command {
            Cmd::Sign(args) => assert_eq!(selected_schema_version(args.v1, args.v2, args.v3), 3),
            _ => panic!("expected sign command"),
        }
        let v2 = Cli::try_parse_from(["mjksig", "sign", "input.txt", "-k", "key.json", "--v2"]).unwrap();
        match v2.command {
            Cmd::Sign(args) => assert_eq!(selected_schema_version(args.v1, args.v2, args.v3), 2),
            _ => panic!("expected sign command"),
        }
        let v1 = Cli::try_parse_from(["mjksig", "verify", "input.txt", "--v1"]).unwrap();
        match v1.command {
            Cmd::Verify(args) => assert_eq!(selected_schema_version(args.v1, args.v2, args.v3), 1),
            _ => panic!("expected verify command"),
        }
    }

    use super::*;

    #[test]
    fn verify_order_splits_trims_and_discards_empty_fingerprints() {
        let parsed =
            Cli::try_parse_from(["mjksig", "verify", "input.txt", "--order", "alice, bob,,carol, "]).unwrap();

        match parsed.command {
            Cmd::Verify(args) => {
                assert_eq!(normalize_order(args.order), ["alice", "bob", "carol"]);
            }
            _ => panic!("expected verify command"),
        }
    }

    #[test]
    fn verify_order_repeated_flags_append_in_order() {
        let parsed = Cli::try_parse_from([
            "mjksig",
            "verify",
            "input.txt",
            "--order",
            "alice, bob",
            "--order",
            "carol",
        ])
        .unwrap();

        match parsed.command {
            Cmd::Verify(args) => {
                assert_eq!(normalize_order(args.order), ["alice", "bob", "carol"]);
            }
            _ => panic!("expected verify command"),
        }
    }
}
