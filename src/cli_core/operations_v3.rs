//! V3-first CLI workflows for single-file signing, verification and TSA operations.

use std::collections::BTreeMap;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use majik_key::MajikKey;
use serde_json::{json, Map, Value};

use crate::cli_core::io::{
    err, get_path_kind, mime_type_for_path, output_path_for_detached_file, read_bytes, read_json_file,
    resolve_cli_path, write_bytes, CliOutcome, PathKind,
};
use crate::cli_core::key::{load_majik_key, load_signing_key_for_algorithms, lock_key};
use crate::cli_core::types::*;
use crate::core::cbor::deterministic::{decode_deterministic_cbor, DeterministicCborValue};
use crate::core::embed::embedded_envelope_codec::EMBEDDED_CBOR_PREFIX;
use crate::core::embed::types::FormatHandler;
use crate::core::hash::{HashAlgorithmId, MajikHashJSON};
use crate::core::signature::DEFAULT_SIGNATURE_ALGORITHMS;
use crate::protocol::v1::embed::MajikSignatureEmbed as MajikSignatureEmbedV1;
use crate::protocol::v3::embed::{
    EnvelopeInputV3, MajikSignatureEmbedV3, SignFileV3Options, VerifyFileV3Options,
};
use crate::protocol::v3::envelope::MajikSignatureEnvelopeV3;
use crate::protocol::v3::handler::MajikSignatureV3;
use crate::protocol::v3::types::{
    EnvelopeAlgorithmRuleV3, EnvelopePolicyOptionsV3, EnvelopeQuorumV3, EnvelopeSignerRuleV3,
    ExpectedSignerV3, MajikTSARequestV3, MajikTimestampV3, TSAVerificationOptionsV3,
};

type R<T> = CliOutcome<T>;

fn result(command: &str, data: Value, ok: bool, message: &str) -> CliResult {
    let data = match data {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    CliResult { ok, command: command.to_string(), message: message.to_string(), data }
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn embedded_payload_declares_v3(payload: &str) -> bool {
    let Some(encoded) = payload.strip_prefix(EMBEDDED_CBOR_PREFIX) else {
        return false;
    };
    if encoded.is_empty() || encoded.len() % 4 != 0 {
        return false;
    }
    let Ok(bytes) = B64.decode(encoded) else {
        return false;
    };
    if B64.encode(&bytes) != encoded {
        return false;
    }
    let Ok(DeterministicCborValue::Map(fields)) = decode_deterministic_cbor(&bytes) else {
        return false;
    };
    fields.iter().any(|(key, value)| key == "version" && matches!(value, DeterministicCborValue::Integer(3)))
}

fn algorithms(options: &SignCliOptions) -> Vec<String> {
    options
        .algorithms
        .clone()
        .unwrap_or_else(|| DEFAULT_SIGNATURE_ALGORITHMS.iter().map(|value| (*value).to_string()).collect())
}

fn load_expected_signer(path: &str) -> R<ExpectedSignerV3> {
    read_json_file(&resolve_cli_path(path))
        .map_err(|error| err(format!("Invalid trusted V3 signer descriptor {path:?}: {error}")))
}

fn merge_expected_signers(entries: Vec<ExpectedSignerV3>) -> R<Vec<ExpectedSignerV3>> {
    let mut by_id = BTreeMap::<String, ExpectedSignerV3>::new();
    for entry in entries {
        if let Some(previous) = by_id.get(&entry.signer_id) {
            if previous != &entry {
                return Err(err(format!(
                    "Conflicting trusted public-key descriptors for signer {}",
                    entry.signer_id
                )));
            }
        } else {
            by_id.insert(entry.signer_id.clone(), entry);
        }
    }
    Ok(by_id.into_values().collect())
}

fn key_signer_descriptors(key: &MajikKey, envelope: &MajikSignatureEnvelopeV3) -> R<Vec<ExpectedSignerV3>> {
    let mut descriptors = Vec::new();
    for record in envelope.signatures() {
        if record.signer_id() == key.fingerprint() {
            descriptors.push(MajikSignatureV3::expected_signer_from_key(key, &record.algorithms())?);
        }
    }
    if descriptors.is_empty() {
        return Err(err("The supplied Majik Key does not identify a signer in the V3 envelope."));
    }
    merge_expected_signers(descriptors)
}

fn build_new_policy(
    primary_key: &MajikKey,
    selected_algorithms: &[String],
    additional_key_paths: &[String],
    required_signers: &[String],
    quorum_size: Option<usize>,
) -> R<Option<EnvelopePolicyOptionsV3>> {
    if additional_key_paths.is_empty() && required_signers.is_empty() && quorum_size.is_none() {
        return Ok(None);
    }
    let mut allowlist = vec![MajikSignatureV3::expected_signer_from_key(primary_key, selected_algorithms)?];
    for path in additional_key_paths {
        let key = load_majik_key(path)?;
        allowlist.push(MajikSignatureV3::expected_signer_from_key(&key, selected_algorithms)?);
    }
    let signers = merge_expected_signers(allowlist)?;
    Ok(Some(EnvelopePolicyOptionsV3 {
        signers: EnvelopeSignerRuleV3::Allowlist { allowed_signers: signers },
        algorithms: EnvelopeAlgorithmRuleV3::Issuer,
        required_signers: (!required_signers.is_empty()).then(|| required_signers.to_vec()),
        quorum: quorum_size.map(|minimum_signers| EnvelopeQuorumV3 { minimum_signers }),
    }))
}

fn verify_options(
    options: &VerifyCliOptions,
    envelope: &MajikSignatureEnvelopeV3,
) -> R<crate::protocol::v3::types::VerifyEnvelopeOptionsV3> {
    let mut trusted = Vec::new();
    for path in &options.trusted_signer_paths {
        trusted.push(load_expected_signer(path)?);
    }
    if let Some(key_path) = options.key_path.as_deref() {
        let key = load_majik_key(key_path)?;
        trusted.extend(key_signer_descriptors(&key, envelope)?);
    }
    let expected_sealer = options.trusted_sealer_path.as_deref().map(load_expected_signer).transpose()?;
    let expected_tsa = options.trusted_tsa_path.as_deref().map(load_expected_signer).transpose()?;
    let expected_policy_hash = options
        .expected_policy_hash_path
        .as_deref()
        .map(|path| read_json_file::<MajikHashJSON>(&resolve_cli_path(path)))
        .transpose()?;
    Ok(crate::protocol::v3::types::VerifyEnvelopeOptionsV3 {
        content: None,
        expected_signers: merge_expected_signers(trusted)?,
        expected_sealer,
        expected_tsa,
        allow_embedded_signers: options.allow_embedded_signers,
        require_trusted_signers: Some(options.require_trusted || !options.allow_embedded_signers),
        require_trusted_timestamps: options.require_trusted_timestamps,
        max_timestamp_age_ms: options.max_timestamp_age_ms,
        max_timestamp_future_skew_ms: options.max_timestamp_future_skew_ms,
        require_sealed: options.require_sealed,
        expected_policy_hash,
        require_trusted_sealer: options.require_trusted_sealer,
        required_signers: options.required_signer_ids.clone(),
        quorum: options.quorum_size.map(|minimum_signers| EnvelopeQuorumV3 { minimum_signers }),
        ..Default::default()
    })
}

/// Sign one V3 file using embedded or detached single-file output.
pub fn run_sign(options: &SignCliOptions) -> R<CliResult> {
    if !matches!(options.mode, SignMode::Embedded | SignMode::Detached) {
        return Err(err("V3 CLI supports only embedded or detached single-file operations."));
    }
    if options.bundle
        || options.continue_on_error
        || options.cosign_map_path.is_some()
        || options.tsa_token_path.is_some()
    {
        return Err(err("V3 CLI supports one file per operation; MJKSMAP, folder bundles and legacy TSA-token flags are not V3 options."));
    }
    let input_path = resolve_cli_path(&options.input);
    if get_path_kind(&input_path)? != PathKind::File {
        return Err(err("V3 signing requires one regular input file."));
    }
    let content = read_bytes(&input_path)?;
    let mime_type = mime_type_for_path(&input_path);
    let selected_algorithms = algorithms(options);
    let mut key = load_signing_key_for_algorithms(&options.key_path, &selected_algorithms)?;
    let outcome = (|| {
        let policy = build_new_policy(
            &key,
            &selected_algorithms,
            &options.allow_key_paths,
            &options.required_signer_ids,
            options.quorum_size,
        )?;
        let sign_options = SignFileV3Options {
            algorithms: Some(selected_algorithms.clone()),
            issuer_algorithms: Some(selected_algorithms.clone()),
            hash_algorithm: options.hash_algorithm,
            content_type: options.content_type.clone(),
            timestamp: options.timestamp.clone(),
            valid_until: options.valid_until.clone(),
            policy,
            mime_type: Some(mime_type.clone()),
            ..Default::default()
        };
        if options.mode == SignMode::Embedded {
            let signed = MajikSignatureEmbedV3::sign_file(&content, &key, Some(&sign_options))?;
            let (blob, envelope_json) = if options.seal {
                let (sealed_blob, sealed_json, _, _) = MajikSignatureEmbedV3::seal_file(
                    &signed.blob,
                    &key,
                    Some(&crate::protocol::v3::types::SealOptionsV3 {
                        timestamp: options.timestamp.clone(),
                        hash_algorithm: options.hash_algorithm,
                        ..Default::default()
                    }),
                    Some(&mime_type),
                    false,
                )?;
                (sealed_blob, sealed_json)
            } else {
                (signed.blob, signed.envelope)
            };
            let output =
                options.output.as_deref().map(resolve_cli_path).unwrap_or_else(|| input_path.clone());
            write_bytes(&output, &blob, options.overwrite || output == input_path)?;
            Ok(result(
                "sign",
                json!({
                    "schemaVersion":3,
                    "mode":"embedded",
                    "input":path_string(&input_path),
                    "output":path_string(&output),
                    "signerId":signed.signature.signer_id,
                    "algorithms":signed.signature.signatures.iter().map(|entry|entry.alg.clone()).collect::<Vec<_>>(),
                    "contentHash":signed.signature.content_hash,
                    "policyHash":signed.signature.policy_hash,
                    "sealed":envelope_json.seal.is_some(),
                    "seal":envelope_json.seal,
                }),
                true,
                "V3 embedded signature created successfully.",
            ))
        } else {
            let signed = MajikSignatureEmbedV3::sign_file_detached(&content, &key, Some(&sign_options))?;
            let envelope = if options.seal {
                MajikSignatureEnvelopeV3::from_json(signed.envelope.clone())?.with_seal(
                    &key,
                    &crate::protocol::v3::types::SealOptionsV3 {
                        timestamp: options.timestamp.clone(),
                        hash_algorithm: options.hash_algorithm,
                        ..Default::default()
                    },
                )?
            } else {
                MajikSignatureEnvelopeV3::from_json(signed.envelope.clone())?
            };
            let output = options
                .output
                .as_deref()
                .map(resolve_cli_path)
                .unwrap_or_else(|| output_path_for_detached_file(&input_path));
            write_bytes(&output, &envelope.to_mjksig_bytes()?, options.overwrite)?;
            let json = envelope.to_json();
            Ok(result(
                "sign",
                json!({
                    "schemaVersion":3,
                    "mode":"detached",
                    "input":path_string(&input_path),
                    "output":path_string(&output),
                    "signerId":signed.signature.signer_id,
                    "algorithms":signed.signature.signatures.iter().map(|entry|entry.alg.clone()).collect::<Vec<_>>(),
                    "contentHash":signed.signature.content_hash,
                    "policyHash":signed.signature.policy_hash,
                    "sealed":json.seal.is_some(),
                    "seal":json.seal,
                }),
                true,
                "V3 detached signature created successfully.",
            ))
        }
    })();
    lock_key(&mut key);
    outcome
}

/// Verify one embedded or detached V3 file using caller-sourced signer descriptors.
pub fn run_verify(options: &VerifyCliOptions) -> R<CliResult> {
    if options.map_path.is_some() || !options.order.is_empty() || options.strict {
        return Err(err("V3 CLI supports single-file signature verification; --map, --order and --strict are historical V1/V2 workflows."));
    }
    let input_path = resolve_cli_path(&options.input);
    if get_path_kind(&input_path)? != PathKind::File {
        return Err(err("V3 verification requires one regular input file."));
    }
    let content = read_bytes(&input_path)?;
    let mime_type = mime_type_for_path(&input_path);
    let detached = options.detached_path.as_deref().map(resolve_cli_path);
    let envelope = if let Some(sidecar) = detached.as_ref() {
        MajikSignatureEnvelopeV3::from_mjksig_bytes(&read_bytes(sidecar)?)?
    } else {
        match MajikSignatureEmbedV3::extract_envelope(&content, Some(&mime_type), false)?.0 {
            Some(value) => value,
            None => {
                return Ok(result(
                    "verify",
                    json!({
                        "schemaVersion":3,"input":path_string(&input_path),
                        "verdict":"unsigned","valid":false,"signatures":[],"reason":"No embedded V3 envelope was found."
                    }),
                    false,
                    "File is unsigned.",
                ));
            }
        }
    };
    let mut verification = verify_options(options, &envelope)?;
    verification.content = Some(content.clone());
    let verification_result = if detached.is_some() {
        let input = EnvelopeInputV3::Envelope(Box::new(envelope.clone()));
        MajikSignatureEmbedV3::verify_file_detached(
            &content,
            &input,
            Some(&VerifyFileV3Options {
                verification,
                mime_type: Some(mime_type.clone()),
                force_fallback: false,
            }),
        )?
    } else {
        MajikSignatureEmbedV3::verify_file(
            &content,
            Some(&VerifyFileV3Options {
                verification,
                mime_type: Some(mime_type.clone()),
                force_fallback: false,
            }),
        )?
    };
    let value = serde_json::to_value(&verification_result.verification)
        .map_err(|error| err(format!("Unable to serialize V3 verification result: {error}")))?;
    Ok(result(
        "verify",
        json!({
            "schemaVersion":3,
            "input":path_string(&input_path),
            "detached":detached.as_ref().map(|path| path_string(path.as_path())),
            "verdict":if verification_result.verification.valid {"valid"} else {"invalid"},
            "valid":verification_result.verification.valid,
            "cryptographicallyValid":verification_result.verification.cryptographically_valid,
            "trusted":verification_result.verification.trusted,
            "contentVerified":verification_result.verification.content_verified,
            "verification":value,
            "envelope":verification_result.envelope,
            "handler":verification_result.handler,
            "mimeType":verification_result.mime_type,
            "reason":verification_result.verification.reason,
        }),
        verification_result.verification.valid,
        if verification_result.verification.valid {
            "V3 verification passed."
        } else {
            "V3 verification failed."
        },
    ))
}

/// Apply an authenticated V3 snapshot seal to an embedded file or detached MJKSIG file.
pub fn run_seal(options: &SealCliOptions) -> R<CliResult> {
    let input_path = resolve_cli_path(&options.input);
    if get_path_kind(&input_path)? != PathKind::File {
        return Err(err("V3 sealing requires one regular input file."));
    }
    let input_bytes = read_bytes(&input_path)?;
    let mime_type = mime_type_for_path(&input_path);
    let is_detached = input_path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("mjksig"));
    let envelope = if is_detached {
        MajikSignatureEnvelopeV3::from_mjksig_bytes(&input_bytes)?
    } else {
        MajikSignatureEmbedV3::extract_envelope(&input_bytes, Some(&mime_type), false)?
            .0
            .ok_or_else(|| err("Cannot seal a file without an embedded V3 envelope."))?
    };
    let required_algorithms = envelope.policy().issuer_algorithms.clone();
    let mut key = load_signing_key_for_algorithms(&options.key_path, &required_algorithms)?;
    let outcome = (|| {
        let seal_options = crate::protocol::v3::types::SealOptionsV3 {
            timestamp: options.timestamp.clone(),
            hash_algorithm: options.hash_algorithm,
            ..Default::default()
        };
        let (output_bytes, seal_value) = if is_detached {
            let sealed = envelope.with_seal(&key, &seal_options)?;
            (sealed.to_mjksig_bytes()?, sealed.to_json().seal)
        } else {
            let (blob, envelope_json, _, _) = MajikSignatureEmbedV3::seal_file(
                &input_bytes,
                &key,
                Some(&seal_options),
                Some(&mime_type),
                false,
            )?;
            (blob, envelope_json.seal)
        };
        let output = options.output.as_deref().map(resolve_cli_path).unwrap_or_else(|| input_path.clone());
        write_bytes(&output, &output_bytes, options.overwrite || output == input_path)?;
        Ok(result(
            "seal",
            json!({
                "schemaVersion":3,
                "input":path_string(&input_path),
                "output":path_string(&output),
                "seal":seal_value
            }),
            true,
            "V3 authenticated envelope seal created successfully.",
        ))
    })();
    lock_key(&mut key);
    outcome
}

/// Return a V3 can-sign result when the input contains a V3 envelope.
pub fn run_can_sign_if_v3(options: &CanSignCliOptions) -> R<Option<CliResult>> {
    let input_path = resolve_cli_path(&options.input);
    if get_path_kind(&input_path)? != PathKind::File {
        return Err(err("Can-sign requires one regular input file."));
    }
    let bytes = read_bytes(&input_path)?;
    let mime_type = mime_type_for_path(&input_path);
    let envelope = match MajikSignatureEmbedV3::extract_envelope(&bytes, Some(&mime_type), false) {
        Ok((Some(envelope), _, _)) => envelope,
        Ok((None, _, _)) | Err(_) => return Ok(None),
    };
    let key = load_majik_key(&options.key_path)?;
    let algorithms = envelope.policy().issuer_algorithms.clone();
    let expected = MajikSignatureV3::expected_signer_from_key(&key, &algorithms)?;
    let permitted = !envelope.is_sealed() && envelope.assert_can_sign(&expected, &algorithms).is_ok();
    Ok(Some(result(
        "can-sign",
        json!({
            "schemaVersion":3,
            "input":path_string(&input_path),
            "permitted":permitted,
            "sealed":envelope.is_sealed(),
            "signerId":key.fingerprint().to_string(),
        }),
        permitted,
        if permitted {
            "This key is permitted to sign the V3 envelope."
        } else {
            "This key is not permitted to sign the V3 envelope."
        },
    )))
}

/// Return a V3 inspection result when the input contains a V3 envelope.
pub fn run_inspect_if_v3(options: &InspectCliOptions) -> R<Option<CliResult>> {
    let input_path = resolve_cli_path(&options.input);
    if get_path_kind(&input_path)? != PathKind::File {
        return Err(err("Inspect requires one regular input file."));
    }
    let bytes = read_bytes(&input_path)?;
    let mime_type = mime_type_for_path(&input_path);
    let detached = input_path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("mjksig"));
    let envelope = if detached {
        MajikSignatureEnvelopeV3::from_mjksig_bytes(&bytes).ok()
    } else {
        let handler = MajikSignatureEmbedV1::registry().resolve(&bytes, Some(&mime_type));
        let Some(payload) = handler.extract(&bytes)?.filter(|payload| !payload.is_empty()) else {
            return Ok(None);
        };
        if !embedded_payload_declares_v3(&payload) {
            return Ok(None);
        }
        Some(crate::core::embed::embedded_envelope_codec_v3::parse_embedded_envelope_v3(&payload)?)
    };
    let Some(envelope) = envelope else {
        return Ok(None);
    };
    let json = envelope.to_json();
    Ok(Some(result(
        "inspect",
        json!({
            "schemaVersion":3,
            "input":path_string(&input_path),
            "signed":!json.signatures.is_empty(),
            "algorithms":json.alg,
            "signatures":json.signatures,
            "seal":json.seal,
            "sealed":json.seal.is_some(),
            "handler":if detached {"detached"} else {"embedded"},
            "mimeType":mime_type,
        }),
        true,
        "V3 signature envelope inspected successfully.",
    )))
}

/// Create a nonce-bound TSA request for one existing V3 envelope signer.
pub fn run_tsa_request(options: &TsaRequestCliOptions) -> R<CliResult> {
    let input_path = resolve_cli_path(&options.input);
    let bytes = read_bytes(&input_path)?;
    let mime_type = mime_type_for_path(&input_path);
    let envelope = if let Some(sidecar) = options.detached_path.as_deref() {
        MajikSignatureEnvelopeV3::from_mjksig_bytes(&read_bytes(&resolve_cli_path(sidecar))?)?
    } else {
        MajikSignatureEmbedV3::extract_envelope(&bytes, Some(&mime_type), false)?
            .0
            .ok_or_else(|| err("No embedded V3 envelope was found."))?
    };
    let record = match options.signer_id.as_deref() {
        Some(signer_id) => envelope.signatures().iter().find(|record| record.signer_id() == signer_id),
        None if envelope.signatures().len() == 1 => envelope.signatures().first(),
        None => None,
    }
    .ok_or_else(|| err("Specify --signer when the V3 envelope has multiple signers."))?;
    let request: MajikTSARequestV3 = record.build_tsa_request(options.scope, HashAlgorithmId::Sha256)?;
    let output = resolve_cli_path(&options.output);
    let json_bytes = serde_json::to_vec_pretty(&request)
        .map_err(|error| err(format!("Unable to serialize TSA request: {error}")))?;
    write_bytes(&output, &json_bytes, options.overwrite)?;
    Ok(result(
        "tsa-request",
        json!({
            "schemaVersion":3,"input":path_string(&input_path),"output":path_string(&output),
            "signerId":record.signer_id(),"request":request,
        }),
        true,
        "V3 timestamp request created. Retain this exact request for token verification.",
    ))
}

/// Attach a V3 TSA token only after it matches the exact saved request.
pub fn run_tsa_attach(options: &TsaAttachCliOptions) -> R<CliResult> {
    let input_path = resolve_cli_path(&options.input);
    let bytes = read_bytes(&input_path)?;
    let mime_type = mime_type_for_path(&input_path);
    let token: MajikTimestampV3 = read_json_file(&resolve_cli_path(&options.token_path))?;
    let request: MajikTSARequestV3 = read_json_file(&resolve_cli_path(&options.request_path))?;
    let verify_options = TSAVerificationOptionsV3 { expected_request: Some(request), ..Default::default() };
    let (output_bytes, sidecar) = if let Some(detached_path) = options.detached_path.as_deref() {
        let sidecar_path = resolve_cli_path(detached_path);
        let envelope = MajikSignatureEnvelopeV3::from_mjksig_bytes(&read_bytes(&sidecar_path)?)?;
        if envelope.is_sealed() {
            return Err(err("Cannot attach a TSA token after the V3 envelope has been sealed."));
        }
        let updated = MajikSignatureV3::attach_tsa(&envelope, &options.signer_id, token, &verify_options)?;
        (updated.to_mjksig_bytes()?, true)
    } else {
        if let Some(envelope) = MajikSignatureEmbedV3::extract_envelope(&bytes, Some(&mime_type), false)?.0 {
            if envelope.is_sealed() {
                return Err(err("Cannot attach a TSA token after the V3 envelope has been sealed."));
            }
        }
        let (blob, _, _, _) = MajikSignatureEmbedV3::attach_tsa_file(
            &bytes,
            &options.signer_id,
            token,
            &verify_options,
            Some(&mime_type),
            false,
        )?;
        (blob, false)
    };
    let default_output = if let Some(detached_path) = options.detached_path.as_deref() {
        resolve_cli_path(detached_path)
    } else {
        input_path.clone()
    };
    let output = options.output.as_deref().map(resolve_cli_path).unwrap_or(default_output);
    let overwrite = options.overwrite
        || output == input_path
        || options.detached_path.as_deref().is_some_and(|value| output == resolve_cli_path(value));
    write_bytes(&output, &output_bytes, overwrite)?;
    Ok(result(
        "tsa-attach",
        json!({
            "schemaVersion":3,"input":path_string(&input_path),"output":path_string(&output),
            "signerId":options.signer_id,"detached":sidecar,
        }),
        true,
        "V3 timestamp token attached successfully.",
    ))
}
