//! Immutable V3 file revision-chain descriptors.

use std::collections::BTreeSet;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::core::cbor::deterministic::{encode_deterministic_cbor, DeterministicCborValue as CborValue};
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use crate::core::hash::{HashAlgorithmId, MajikHash, MajikHashJSON};
use crate::protocol::v3::signature::MajikSignatureRecordV3;
use crate::protocol::v3::types::MajikSignatureV3JSON;

type R<T> = MajikSignatureResult<T>;

/// Domain separator for V3 revision descriptor commitments.
pub const MAJIK_REVISION_V3_DOMAIN: &str = "majikah-revision-chain-v3:";

/// One immutable revision descriptor for a logical file identity.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevisionDescriptorV3 {
    /// Stable logical file identifier shared by every revision.
    pub file_id: String,
    /// One-based contiguous revision number.
    pub revision_number: u64,
    /// Hash of the immediately preceding immutable revision descriptor.
    pub previous_revision_hash: Option<MajikHashJSON>,
    /// Digest of the exact original content bytes for this revision.
    pub content_hash: MajikHashJSON,
    /// Signer fingerprint authenticated by the V3 signature record.
    pub signer_id: String,
    /// Signed timestamp copied from the V3 record.
    pub timestamp: String,
    /// Complete immutable V3 signature record.
    pub signature: MajikSignatureV3JSON,
    /// Digest algorithm used for the descriptor commitment.
    pub commitment_algorithm: String,
}

/// Validated ordered revision chain for one logical file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevisionChainV3 {
    /// Logical protocol version, fixed to 3.
    pub version: u8,
    /// Stable file identity.
    pub file_id: String,
    /// Immutable revision descriptors in contiguous order.
    pub revisions: Vec<RevisionDescriptorV3>,
}

/// Create the deterministic-CBOR descriptor preimage for one V3 file revision.
pub fn build_revision_descriptor_payload_v3(
    file_id: &str,
    revision_number: u64,
    previous_revision_hash: Option<&MajikHash>,
    content_hash: &MajikHash,
    signer_id: &str,
    timestamp: &str,
) -> R<Vec<u8>> {
    validate_file_id(file_id)?;
    if revision_number == 0 {
        return Err(MajikSignatureError::validation(
            "Revision numbers are one-based",
            Some("revisionNumber"),
        ));
    }
    validate_fingerprint(signer_id)?;
    if timestamp.is_empty() || timestamp.len() > 64 {
        return Err(MajikSignatureError::validation("Revision timestamp must be bounded", Some("timestamp")));
    }
    let content = content_hash.to_cbor();
    let mut fields = vec![
        ("version".into(), CborValue::Integer(3)),
        ("fileId".into(), CborValue::Text(file_id.into())),
        (
            "revisionNumber".into(),
            CborValue::Integer(i64::try_from(revision_number).map_err(|error| {
                MajikSignatureError::with_cause("Revision number exceeds supported CBOR integer range", error)
            })?),
        ),
        (
            "contentHash".into(),
            CborValue::Map(vec![
                ("alg".into(), CborValue::Text(content.alg)),
                ("hash".into(), CborValue::Bytes(content.hash)),
            ]),
        ),
        (
            "signerId".into(),
            CborValue::Bytes(B64.decode(signer_id).map_err(|error| {
                MajikSignatureError::with_cause("Invalid signer fingerprint Base64", error)
            })?),
        ),
        ("timestamp".into(), CborValue::Text(timestamp.into())),
    ];
    if let Some(previous) = previous_revision_hash {
        let previous = previous.to_cbor();
        fields.push((
            "previousRevisionHash".into(),
            CborValue::Map(vec![
                ("alg".into(), CborValue::Text(previous.alg)),
                ("hash".into(), CborValue::Bytes(previous.hash)),
            ]),
        ));
    }
    let body = encode_deterministic_cbor(&CborValue::Map(fields)).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 revision descriptor", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_REVISION_V3_DOMAIN.len() + body.len());
    output.extend_from_slice(MAJIK_REVISION_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

fn validate_file_id(value: &str) -> R<()> {
    if value.is_empty() || value.len() > 256 || value.trim() != value || value.bytes().any(|b| b == 0) {
        return Err(MajikSignatureError::validation(
            "V3 revision fileId must be a bounded stable identifier",
            Some("fileId"),
        ));
    }
    Ok(())
}
fn validate_fingerprint(value: &str) -> R<()> {
    let decoded = B64.decode(value).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "V3 signerId must be canonical Base64 for 32 bytes",
            Some("signerId"),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if decoded.len() != 32 || B64.encode(&decoded) != value {
        return Err(MajikSignatureError::validation(
            "V3 signerId must be canonical Base64 for 32 bytes",
            Some("signerId"),
        ));
    }
    Ok(())
}
fn hash_json(value: &MajikHashJSON) -> R<MajikHash> {
    MajikHash::from_json(value)
}

impl RevisionDescriptorV3 {
    /// Create a descriptor from a V3 record and the file identity/revision position.
    ///
    /// The V3 record must already sign the matching versionChainHash commitment.
    pub fn from_record(
        file_id: String,
        revision_number: u64,
        previous_revision_hash: Option<MajikHash>,
        record: &MajikSignatureRecordV3,
        commitment_algorithm: HashAlgorithmId,
    ) -> R<Self> {
        let json = record.to_json();
        let content_hash = record.content_hash()?;
        let descriptor_payload = build_revision_descriptor_payload_v3(
            &file_id,
            revision_number,
            previous_revision_hash.as_ref(),
            &content_hash,
            &json.signer_id,
            &json.timestamp,
        )?;
        let expected = MajikHash::digest(&descriptor_payload, commitment_algorithm);
        let signed =
            json.version_chain_hash.as_ref().map(MajikHash::from_json).transpose()?.ok_or_else(|| {
                MajikSignatureError::verification("V3 revision record is missing versionChainHash")
            })?;
        if !expected.equals(&signed) {
            return Err(MajikSignatureError::verification(
                "V3 versionChainHash does not match the immutable revision descriptor",
            ));
        }
        Ok(Self {
            file_id,
            revision_number,
            previous_revision_hash: previous_revision_hash.map(|value| value.to_json()),
            content_hash: content_hash.to_json(),
            signer_id: json.signer_id.clone(),
            timestamp: json.timestamp.clone(),
            signature: json,
            commitment_algorithm: commitment_algorithm.as_str().to_string(),
        })
    }

    /// Hash this descriptor for the next revision's predecessor commitment.
    pub fn hash_for_chain(&self) -> R<MajikHash> {
        let previous = self.previous_revision_hash.as_ref().map(hash_json).transpose()?;
        let payload = build_revision_descriptor_payload_v3(
            &self.file_id,
            self.revision_number,
            previous.as_ref(),
            &hash_json(&self.content_hash)?,
            &self.signer_id,
            &self.timestamp,
        )?;
        let algorithm = HashAlgorithmId::parse(&self.commitment_algorithm)?;
        Ok(MajikHash::digest(&payload, algorithm))
    }
}

impl RevisionChainV3 {
    /// Create a validated chain from a complete ordered descriptor list.
    pub fn new(file_id: String, revisions: Vec<RevisionDescriptorV3>) -> R<Self> {
        validate_file_id(&file_id)?;
        if revisions.is_empty() || revisions.len() > 100_000 {
            return Err(MajikSignatureError::validation(
                "V3 revision chain must contain 1..100000 descriptors",
                Some("revisions"),
            ));
        }
        let mut seen = BTreeSet::new();
        for (index, revision) in revisions.iter().enumerate() {
            if revision.file_id != file_id || revision.revision_number != index as u64 + 1 {
                return Err(MajikSignatureError::validation(
                    "V3 revision chain must have stable fileId and contiguous 1..N numbering",
                    Some("revisions"),
                ));
            }
            if revision.signature.signer_id != revision.signer_id
                || revision.signature.timestamp != revision.timestamp
            {
                return Err(MajikSignatureError::validation(
                    "V3 revision descriptor signer/timestamp do not match its signature record",
                    Some("revisions"),
                ));
            }
            if !seen.insert((
                revision.signer_id.clone(),
                revision.timestamp.clone(),
                revision.revision_number,
            )) {
                return Err(MajikSignatureError::validation(
                    "Duplicate V3 revision descriptor identity",
                    Some("revisions"),
                ));
            }
            if index == 0 {
                if revision.previous_revision_hash.is_some() {
                    return Err(MajikSignatureError::validation(
                        "First V3 revision cannot have previousRevisionHash",
                        Some("previousRevisionHash"),
                    ));
                }
            } else {
                let previous = revisions[index - 1].hash_for_chain()?;
                let actual =
                    revision.previous_revision_hash.as_ref().map(MajikHash::from_json).transpose()?;
                if !actual.as_ref().is_some_and(|value| value.equals(&previous)) {
                    return Err(MajikSignatureError::verification("V3 revision predecessor hash does not match the immediately preceding immutable descriptor"));
                }
            }
            let stored_content = MajikHash::from_json(&revision.content_hash)?;
            let record_content = MajikHash::from_json(&revision.signature.content_hash)?;
            if !stored_content.equals(&record_content) {
                return Err(MajikSignatureError::verification(
                    "V3 revision descriptor content hash does not match its signature record",
                ));
            }
            let previous_hash =
                revision.previous_revision_hash.as_ref().map(MajikHash::from_json).transpose()?;
            let payload = build_revision_descriptor_payload_v3(
                &revision.file_id,
                revision.revision_number,
                previous_hash.as_ref(),
                &stored_content,
                &revision.signer_id,
                &revision.timestamp,
            )?;
            let algorithm = HashAlgorithmId::parse(&revision.commitment_algorithm)?;
            let expected = MajikHash::digest(&payload, algorithm);
            let signed_hash = revision
                .signature
                .version_chain_hash
                .as_ref()
                .map(MajikHash::from_json)
                .transpose()?
                .ok_or_else(|| {
                    MajikSignatureError::verification("V3 revision record is missing versionChainHash")
                })?;
            if !expected.equals(&signed_hash) {
                return Err(MajikSignatureError::verification(
                    "V3 versionChainHash does not match the immutable revision descriptor",
                ));
            }
        }
        Ok(Self { version: 3, file_id, revisions })
    }

    /// Append one immutable revision descriptor; stale predecessor commits are rejected.
    pub fn append(&self, revision: RevisionDescriptorV3) -> R<Self> {
        let mut revisions = self.revisions.clone();
        if revision.file_id != self.file_id || revision.revision_number != revisions.len() as u64 + 1 {
            return Err(MajikSignatureError::validation(
                "Appended V3 revision has wrong fileId or revision number",
                Some("revision"),
            ));
        }
        let previous = revisions
            .last()
            .ok_or_else(|| {
                MajikSignatureError::validation("Cannot append to an empty revision chain", Some("revisions"))
            })?
            .hash_for_chain()?;
        let actual = revision.previous_revision_hash.as_ref().map(MajikHash::from_json).transpose()?;
        if !actual.as_ref().is_some_and(|value| value.equals(&previous)) {
            return Err(MajikSignatureError::verification(
                "Stale V3 revision descriptor does not reference the current chain head",
            ));
        }
        revisions.push(revision);
        Self::new(self.file_id.clone(), revisions)
    }
}
