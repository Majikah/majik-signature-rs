//! V3 SignRoom session and participant-challenge commitments.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::core::cbor::deterministic::{encode_deterministic_cbor, DeterministicCborValue as CborValue};
use crate::core::constants::MAX_ALLOWLIST_ENTRIES;
use crate::core::errors::{MajikSignatureError, MajikSignatureResult};
use majik_key::MajikKey;

use crate::core::hash::{HashAlgorithmId, MajikHash, MajikHashJSON};
use crate::protocol::v3::signature::MajikSignatureRecordV3;
use crate::protocol::v3::types::SignOptionsV3;

type R<T> = MajikSignatureResult<T>;

/// Domain separator for a participant's immutable V3 SignRoom context commitment.
pub const MAJIK_SIGNROOM_SESSION_V3_DOMAIN: &str = "majikah-signroom-session-v3:";

/// Immutable context bound into one SignRoom participant's V3 signature.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignRoomParticipantContextV3 {
    /// Stable participant signer fingerprint.
    pub signer_id: String,
    /// Session identifier shared by all participants.
    pub session_id: String,
    /// Unique one-time challenge identifier for this participant.
    pub challenge_id: String,
    /// Canonical Base64 encoding of the participant challenge bytes.
    pub challenge: String,
    /// Hash of the immutable session policy.
    pub policy_hash: MajikHashJSON,
    /// Digest of the canonical context preimage signed by this participant.
    pub context_hash: MajikHashJSON,
}

/// Immutable V3 SignRoom session context map.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignRoomSessionV3 {
    /// Logical schema version, fixed to 3.
    pub version: u8,
    /// Shared session identifier.
    pub session_id: String,
    /// Immutable policy digest shared by all participants.
    pub policy_hash: MajikHashJSON,
    /// Exactly one context per authorized participant.
    pub participants: Vec<SignRoomParticipantContextV3>,
}

/// Build the canonical deterministic-CBOR preimage for one participant session context.
pub fn build_signroom_context_payload_v3(
    session_id: &str,
    signer_id: &str,
    challenge_id: &str,
    challenge: &str,
    policy_hash: &MajikHash,
) -> R<Vec<u8>> {
    bounded_identifier(session_id, "sessionId")?;
    bounded_identifier(challenge_id, "challengeId")?;
    let signer = B64.decode(signer_id).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "SignRoom signerId must be canonical Base64 for 32 bytes",
            Some("signerId"),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if signer.len() != 32 || B64.encode(&signer) != signer_id {
        return Err(MajikSignatureError::validation(
            "SignRoom signerId must be canonical Base64 for 32 bytes",
            Some("signerId"),
        ));
    }
    let challenge_bytes = B64.decode(challenge).map_err(|error| {
        MajikSignatureError::validation_with_cause(
            "SignRoom challenge must be canonical Base64 for 32 bytes",
            Some("challenge"),
            MajikSignatureError::with_cause("Base64 decoding failed", error),
        )
    })?;
    if challenge_bytes.len() != 32 || B64.encode(&challenge_bytes) != challenge {
        return Err(MajikSignatureError::validation(
            "SignRoom challenge must be canonical Base64 for 32 bytes",
            Some("challenge"),
        ));
    }
    let policy = policy_hash.to_cbor();
    let model = CborValue::Map(vec![
        ("version".into(), CborValue::Integer(3)),
        ("sessionId".into(), CborValue::Text(session_id.to_string())),
        ("signerId".into(), CborValue::Bytes(signer)),
        ("challengeId".into(), CborValue::Text(challenge_id.to_string())),
        ("challenge".into(), CborValue::Bytes(challenge_bytes)),
        (
            "policyHash".into(),
            CborValue::Map(vec![
                ("alg".into(), CborValue::Text(policy.alg)),
                ("hash".into(), CborValue::Bytes(policy.hash)),
            ]),
        ),
    ]);
    let body = encode_deterministic_cbor(&model).map_err(|error| {
        MajikSignatureError::serialization_with_cause("Unable to encode V3 SignRoom context", error)
    })?;
    let mut output = Vec::with_capacity(MAJIK_SIGNROOM_SESSION_V3_DOMAIN.len() + body.len());
    output.extend_from_slice(MAJIK_SIGNROOM_SESSION_V3_DOMAIN.as_bytes());
    output.extend_from_slice(&body);
    Ok(output)
}

/// Compute the immutable participant context digest to place in the V3 signature record.
pub fn hash_signroom_context_v3(
    session_id: &str,
    signer_id: &str,
    challenge_id: &str,
    challenge: &str,
    policy_hash: &MajikHash,
    algorithm: HashAlgorithmId,
) -> R<MajikHash> {
    let payload =
        build_signroom_context_payload_v3(session_id, signer_id, challenge_id, challenge, policy_hash)?;
    Ok(MajikHash::digest(&payload, algorithm))
}

fn bounded_identifier(value: &str, field: &str) -> R<()> {
    if value.is_empty() || value.len() > 256 || value.trim() != value || value.bytes().any(|byte| byte == 0) {
        return Err(MajikSignatureError::validation(
            format!("SignRoom {field} must be a non-empty bounded identifier"),
            Some(field),
        ));
    }
    Ok(())
}

impl SignRoomSessionV3 {
    /// Parse, normalize and validate a complete session context map.
    pub fn validate(&self, expected_signer_ids: &[String]) -> R<()> {
        if self.version != 3 {
            return Err(MajikSignatureError::validation(
                "SignRoom session version must be 3",
                Some("version"),
            ));
        }
        bounded_identifier(&self.session_id, "sessionId")?;
        let policy = MajikHash::from_json(&self.policy_hash)?;
        if expected_signer_ids.is_empty()
            || expected_signer_ids.len() > MAX_ALLOWLIST_ENTRIES
            || self.participants.len() != expected_signer_ids.len()
        {
            return Err(MajikSignatureError::validation(
                "SignRoom context map must contain exactly one participant entry per authorized signer",
                Some("participants"),
            ));
        }
        let expected = expected_signer_ids.iter().cloned().collect::<BTreeSet<_>>();
        if expected.len() != expected_signer_ids.len() {
            return Err(MajikSignatureError::validation(
                "SignRoom expected signer identities must be unique",
                Some("expectedSigners"),
            ));
        }
        let mut signers = BTreeSet::new();
        let mut challenges = BTreeSet::new();
        let mut challenge_ids = BTreeSet::new();
        for participant in &self.participants {
            bounded_identifier(&participant.session_id, "participant.sessionId")?;
            bounded_identifier(&participant.challenge_id, "participant.challengeId")?;
            if participant.session_id != self.session_id {
                return Err(MajikSignatureError::validation(
                    "SignRoom participants must share one sessionId",
                    Some("sessionId"),
                ));
            }
            if !expected.contains(&participant.signer_id) || !signers.insert(participant.signer_id.clone()) {
                return Err(MajikSignatureError::validation(
                    "SignRoom participants must exactly match unique authorized signers",
                    Some("signerId"),
                ));
            }
            if !challenge_ids.insert(participant.challenge_id.clone()) {
                return Err(MajikSignatureError::validation(
                    "SignRoom challenge IDs must be unique per participant",
                    Some("challengeId"),
                ));
            }
            let challenge = B64.decode(&participant.challenge).map_err(|error| {
                MajikSignatureError::validation_with_cause(
                    "SignRoom challenge must be canonical Base64 for 32 bytes",
                    Some("challenge"),
                    MajikSignatureError::with_cause("Base64 decoding failed", error),
                )
            })?;
            if challenge.len() != 32
                || B64.encode(&challenge) != participant.challenge
                || !challenges.insert(challenge)
            {
                return Err(MajikSignatureError::validation(
                    "SignRoom challenge bytes must be unique canonical 32-byte values",
                    Some("challenge"),
                ));
            }
            let participant_policy = MajikHash::from_json(&participant.policy_hash)?;
            if !participant_policy.equals(&policy) {
                return Err(MajikSignatureError::validation(
                    "All SignRoom participants must share the immutable policy hash",
                    Some("policyHash"),
                ));
            }
            let expected_hash = hash_signroom_context_v3(
                &self.session_id,
                &participant.signer_id,
                &participant.challenge_id,
                &participant.challenge,
                &policy,
                MajikHash::from_json(&participant.context_hash)?.alg(),
            )?;
            if !expected_hash.equals(&MajikHash::from_json(&participant.context_hash)?) {
                return Err(MajikSignatureError::verification(
                    "SignRoom participant context hash does not match its immutable context",
                ));
            }
        }
        if signers != expected {
            return Err(MajikSignatureError::validation(
                "SignRoom context map is missing one or more authorized signers",
                Some("participants"),
            ));
        }
        Ok(())
    }

    /// Sign one session participant's content after binding its unique challenge and policy context.
    ///
    /// The supplied options must commit to this session's immutable policy hash.
    /// The method fills sessionContextHash from the caller-provided authoritative
    /// participant map before creating the V3 signature record.
    pub fn sign_participant(
        &self,
        content: &[u8],
        key: &MajikKey,
        options: &SignOptionsV3,
    ) -> R<MajikSignatureRecordV3> {
        let expected_signers =
            self.participants.iter().map(|participant| participant.signer_id.clone()).collect::<Vec<_>>();
        self.validate(&expected_signers)?;
        let signer_id = key.fingerprint().to_string();
        let participant = self.participant(&signer_id).ok_or_else(|| {
            MajikSignatureError::validation(
                "Signer is not an authorized participant in the V3 SignRoom context map",
                Some("signerId"),
            )
        })?;
        let policy_hash = self.policy_hash()?;
        if !options.policy_hash.equals(&policy_hash) {
            return Err(MajikSignatureError::validation(
                "SignRoom signature policyHash does not match the immutable session policy",
                Some("policyHash"),
            ));
        }
        let context_hash = MajikHash::from_json(&participant.context_hash)?;
        let mut bound = options.clone();
        bound.session_context_hash = Some(context_hash);
        MajikSignatureRecordV3::sign(content, key, &bound)
    }

    /// Check that one V3 signature record is bound to this exact participant/session context.
    ///
    /// This validates the context commitment only; cryptographic signature and
    /// caller-trust verification remain separate operations.
    pub fn verify_record_context(&self, record: &MajikSignatureRecordV3) -> R<()> {
        let expected_signers =
            self.participants.iter().map(|participant| participant.signer_id.clone()).collect::<Vec<_>>();
        self.validate(&expected_signers)?;
        let participant = self.participant(record.signer_id()).ok_or_else(|| {
            MajikSignatureError::verification("V3 signature signer is not an authorized SignRoom participant")
        })?;
        let expected_context = MajikHash::from_json(&participant.context_hash)?;
        let actual_context = record.session_context_hash()?.ok_or_else(|| {
            MajikSignatureError::verification("V3 SignRoom signature is missing sessionContextHash")
        })?;
        if !actual_context.equals(&expected_context) {
            return Err(MajikSignatureError::verification(
                "V3 SignRoom signature context does not match the authoritative participant map",
            ));
        }
        if !record.policy_hash()?.equals(&self.policy_hash()?) {
            return Err(MajikSignatureError::verification(
                "V3 SignRoom signature policyHash does not match the immutable session policy",
            ));
        }
        Ok(())
    }

    /// Look up the immutable context for one participant signer identity.
    pub fn participant(&self, signer_id: &str) -> Option<&SignRoomParticipantContextV3> {
        self.participants.iter().find(|participant| participant.signer_id == signer_id)
    }

    /// Return the policy commitment shared by all session participants.
    pub fn policy_hash(&self) -> R<MajikHash> {
        MajikHash::from_json(&self.policy_hash)
    }

    /// Build a map of participant-specific context digests for SignRoom signing.
    pub fn context_hashes(&self) -> R<BTreeMap<String, MajikHash>> {
        self.participants
            .iter()
            .map(|participant| {
                Ok((participant.signer_id.clone(), MajikHash::from_json(&participant.context_hash)?))
            })
            .collect()
    }
}
