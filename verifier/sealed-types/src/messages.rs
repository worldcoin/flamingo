//! The attested statement a passing request produces, and the claims it must carry.
//!
//! The request itself is `world_id_flamingo::Request`; this module does not interpret its
//! payload; the enclave validates it and its interim adapter maps the pipeline's inputs.

use serde::{Deserialize, Serialize};
use world_id_flamingo::{FlamingoClaims, Payload, ReleaseManifest, Request, RequestError};
use world_id_primitives::FieldElement;

use crate::{DebugReport, FailureReason};

/// The claims a Flamingo Token for `request` with the decoded `payload` must carry when `release`
/// ran it at the Verifier's time `now`, in Unix seconds (WIP-201 §4.6). Verifies the AAT at `now`.
///
/// `billing_nullifier` is `0`; the Verifier sets it after its billing check (WIP-107 §4.7).
///
/// # Errors
/// [`FailureReason::UnsupportedMatchStrictness`] if the payload's pipeline does not list its
/// `strictness`, [`FailureReason::UnsupportedPipeline`] if `release` does not define the pipeline
/// or the entries do not fit its inputs, and [`FailureReason::AatRejected`] if the AAT does not
/// verify.
pub fn expected_claims(
    request: &Request,
    payload: &Payload,
    release: &ReleaseManifest,
    now: u32,
) -> Result<FlamingoClaims, FailureReason> {
    let commitments = payload.fit(release).map_err(|error| match error {
        RequestError::OutOfBounds("strictness") => FailureReason::UnsupportedMatchStrictness,
        _ => FailureReason::UnsupportedPipeline,
    })?;
    Ok(FlamingoClaims {
        now,
        entry_hashes: commitments.entry_hashes,
        aud: request.aud,
        nonce: request.nonce,
        aat: request.verify_aat(now)?,
        engine_config_hash: commitments.engine_config_hash,
        pipeline_type: commitments.pipeline_type,
        strictness: commitments.strictness,
        billing_nullifier: FieldElement::ZERO,
    })
}

/// A Flamingo Token with the attestation of the key that signed it, carried together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedStatement {
    /// The signed Flamingo Token, as its CWT encoding.
    #[serde(with = "serde_bytes")]
    pub token: Vec<u8>,
    /// NSM document attesting the token's signing key.
    #[serde(with = "serde_bytes")]
    pub signing_key_attestation: Vec<u8>,
}

/// The sealed response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MatchResult {
    /// The Engine passed and the Verifier signed a Flamingo Token.
    Success {
        /// Token and signing-key attestation.
        statement: AttestedStatement,
        /// Engine diagnostics outside the token.
        debug_report: DebugReport,
    },
    /// No token was issued.
    Failed {
        /// Why the request failed.
        reason: FailureReason,
        /// Engine diagnostics, if produced.
        debug_report: DebugReport,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use sha2::{Digest as _, Sha256};
    use world_id_flamingo::{engine_config_hash, pipeline_type_hash};

    const NOW: u32 = 1_783_446_000;

    fn release() -> ReleaseManifest {
        ReleaseManifest::from_jws(&testing::manifest(testing::TEST_ENGINE_HASH, 1)).unwrap()
    }

    fn request(pipeline_id: u16, strictness: u8, entries: Vec<Option<&[u8]>>) -> Request {
        let payload = Payload {
            pipeline_id,
            strictness,
            entries: entries.into_iter().map(|e| e.map(<[u8]>::to_vec)).collect(),
        };
        Request::new(
            7u64.into(),
            42u64.into(),
            u64::from(NOW) + 300,
            FieldElement::ZERO,
            &payload,
            None,
        )
        .unwrap()
    }

    fn hash(data: &[u8]) -> FieldElement {
        FieldElement::from_digest(&Sha256::digest(data).into())
    }

    #[test]
    fn claims_commit_to_the_entries_by_role() {
        // Pipeline 1's inputs: thumbnail, live frame, challenge.
        let request = request(
            1,
            2,
            vec![Some(b"thumb"), Some(b"live"), Some(b"challenge")],
        );
        let payload = request.payload().unwrap();
        let release = release();
        let claims = expected_claims(&request, &payload, &release, NOW).unwrap();
        assert_eq!(
            claims.entry_hashes,
            [
                hash(b"thumb"),
                hash(b"live"),
                hash(b"challenge"),
                FieldElement::ZERO
            ]
        );
        assert_eq!(claims.now, NOW);
        assert_eq!(claims.aud, request.aud);
        assert_eq!(claims.nonce, request.nonce);
        assert_eq!(claims.aat, None);
        assert_eq!(
            claims.pipeline_type,
            pipeline_type_hash(testing::WIP202_TYPE)
        );
        assert_eq!(claims.strictness, 2);
        assert_eq!(claims.billing_nullifier, FieldElement::ZERO);
        assert_eq!(
            claims.engine_config_hash,
            engine_config_hash(&release.release_hash(), 1)
        );
    }

    #[test]
    fn an_absent_challenge_commits_zero() {
        let request = request(1, 1, vec![Some(b"thumb"), Some(b"live"), None]);
        let payload = request.payload().unwrap();
        let claims = expected_claims(&request, &payload, &release(), NOW).unwrap();
        assert_eq!(claims.entry_hashes[2], FieldElement::ZERO);
    }

    #[test]
    fn a_pipeline_the_release_lacks_or_does_not_fit_is_unsupported() {
        let release = release();
        let unsupported = |request: Request| {
            let payload = request.payload().unwrap();
            expected_claims(&request, &payload, &release, NOW)
        };
        assert_eq!(
            unsupported(request(9, 2, vec![Some(b"a"), Some(b"b"), Some(b"c")])),
            Err(FailureReason::UnsupportedPipeline)
        );
        // Pipeline 2 has four inputs.
        assert_eq!(
            unsupported(request(2, 2, vec![Some(b"a"), Some(b"b"), Some(b"c")])),
            Err(FailureReason::UnsupportedPipeline)
        );
        // The thumbnail is not optional.
        assert_eq!(
            unsupported(request(1, 2, vec![None, Some(b"b"), Some(b"c")])),
            Err(FailureReason::UnsupportedPipeline)
        );
        assert_eq!(
            unsupported(request(1, 4, vec![Some(b"a"), Some(b"b"), Some(b"c")])),
            Err(FailureReason::UnsupportedMatchStrictness)
        );
    }

    #[test]
    fn every_outcome_has_identical_envelope_size() {
        use crate::MATCH_RESPONSE_ENVELOPE_LEN;
        let success = MatchResult::Success {
            statement: AttestedStatement {
                token: vec![1; 512],
                signing_key_attestation: vec![2; 5000],
            },
            debug_report: DebugReport::NotProduced,
        };
        let failure = MatchResult::Failed {
            reason: FailureReason::MalformedInputs,
            debug_report: DebugReport::NotProduced,
        };
        for result in [success, failure] {
            let encoded = result.to_padded_cbor().unwrap();
            assert_eq!(encoded.len(), MATCH_RESPONSE_ENVELOPE_LEN);
            assert_eq!(MatchResult::from_padded_cbor(&encoded), Ok(result));
        }
    }
}
