//! V2 protocol handler, matching protocol/v2/handler.ts.

use jiff::Timestamp;
use majik_key::MajikKey;

use crate::core::errors::MajikSignatureResult;
use crate::protocol::v2::signature::MajikSignatureRecordV2;
use crate::protocol::v2::types::{
    ExpectedSignerV2, MajikSignatureV2JSON, SignOptionsV2, VerificationResultV2,
};

/// Explicit V2 protocol handler. Record operations delegate to the V2 value object.
#[derive(Debug, Clone, Copy, Default)]
pub struct MajikSignatureV2;

impl MajikSignatureV2 {
    /// Serialized protocol version handled by this facade.
    pub const VERSION: u8 = 2;

    pub fn version(&self) -> u8 {
        Self::VERSION
    }

    /// Sign content using V2 and the selected algorithm set.
    pub fn sign(
        &self,
        content: &[u8],
        key: &MajikKey,
        options: Option<&SignOptionsV2>,
    ) -> MajikSignatureResult<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::sign(content, key, options)
    }

    /// Parse and structurally validate a V2 JSON record.
    pub fn from_json(
        &self,
        input: MajikSignatureV2JSON,
    ) -> MajikSignatureResult<MajikSignatureRecordV2> {
        MajikSignatureRecordV2::from_json(input)
    }

    /// Verify a record against the caller-supplied trusted signer descriptor.
    pub fn verify(
        &self,
        content: &[u8],
        signature: &MajikSignatureRecordV2,
        signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> MajikSignatureResult<VerificationResultV2> {
        signature.verify(content, signer, now)
    }
}
