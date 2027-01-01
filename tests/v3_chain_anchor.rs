use majik_signature::core::errors::MajikSignatureResult;
use majik_signature::core::hash::{HashAlgorithmId, MajikHash};
use majik_signature::protocol::v3::anchor::{
    build_chain_anchor_request_payload_v3, verify_chain_anchor_evidence_v3, ChainAnchorEvidenceV3,
    ChainAnchorRequestV3, ChainEvidenceResultV3, ChainEvidenceVerifier,
};

#[derive(Debug)]
struct ValidEvidence;
impl ChainEvidenceVerifier for ValidEvidence {
    fn verify_evidence(
        &self,
        _: &ChainAnchorRequestV3,
        evidence: &ChainAnchorEvidenceV3,
    ) -> MajikSignatureResult<ChainEvidenceResultV3> {
        Ok(ChainEvidenceResultV3 {
            valid: true,
            included: true,
            confirmations: evidence.confirmations,
            finalized: true,
            reason: None,
        })
    }
}
fn request() -> ChainAnchorRequestV3 {
    ChainAnchorRequestV3 {
        version: 3,
        request_id: "request-01".into(),
        chain_id: "chain-A".into(),
        network_id: "testnet".into(),
        snapshot_hash: MajikHash::digest(b"sealed snapshot", HashAlgorithmId::Sha3_512).to_json(),
        nonce: majik_signature::bytes_to_base64(&[0x11; 32]),
        requested_at: "2027-01-02T00:00:00.000Z".into(),
    }
}
fn evidence(req: &ChainAnchorRequestV3) -> ChainAnchorEvidenceV3 {
    ChainAnchorEvidenceV3 {
        request_id: req.request_id.clone(),
        chain_id: req.chain_id.clone(),
        network_id: req.network_id.clone(),
        snapshot_hash: req.snapshot_hash.clone(),
        transaction_id: "tx-01".into(),
        block_hash: "block-01".into(),
        confirmations: 12,
        finalized: true,
        inclusion_proof: None,
    }
}
#[test]
fn chain_anchor_requires_exact_request_snapshot_chain_and_finality() {
    let req = request();
    let ev = evidence(&req);
    let request_payload = build_chain_anchor_request_payload_v3(&req).unwrap();
    assert!(request_payload.starts_with(b"majikah-chain-anchor-request-v3:"));
    let result =
        verify_chain_anchor_evidence_v3(&req, &ev, 10, "chain-A", "testnet", &ValidEvidence).unwrap();
    assert!(result.valid && result.included && result.finalized && result.confirmations_satisfied);
    let low = verify_chain_anchor_evidence_v3(&req, &ev, 20, "chain-A", "testnet", &ValidEvidence).unwrap();
    assert!(!low.valid && !low.confirmations_satisfied);
}
#[test]
fn chain_anchor_rejects_wrong_request_chain_network_and_snapshot() {
    let req = request();
    let mut ev = evidence(&req);
    ev.snapshot_hash = MajikHash::digest(b"other snapshot", HashAlgorithmId::Sha3_512).to_json();
    assert!(
        !verify_chain_anchor_evidence_v3(&req, &ev, 1, "chain-A", "testnet", &ValidEvidence).unwrap().valid
    );
    ev = evidence(&req);
    ev.network_id = "mainnet".into();
    assert!(
        !verify_chain_anchor_evidence_v3(&req, &ev, 1, "chain-A", "testnet", &ValidEvidence).unwrap().valid
    );
}
