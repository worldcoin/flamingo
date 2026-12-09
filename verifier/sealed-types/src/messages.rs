//! The claims a Flamingo Token for a request must carry.
//!
//! The request is `world_id_flamingo::Request` and the response `world_id_flamingo::Response`;
//! this module does not interpret the payload's entries.

use world_id_flamingo::{FlamingoClaims, Payload, PayloadCommitments, ReleaseManifest, Request};
use world_id_primitives::FieldElement;

use crate::ClaimsError;

/// The claims a Flamingo Token for `request` with the decoded `payload` must carry when `release`
/// ran it at the Verifier's time `now`, in Unix seconds (WIP-201 §4.6). Verifies the AAT at `now`.
///
/// `billing_nullifier` is `0`; the Verifier sets it after its billing check (WIP-107 §4.7).
///
/// # Errors
/// [`ClaimsError::Fit`] if the payload does not fit `release`, [`ClaimsError::Aat`] if the AAT
/// does not verify.
pub fn expected_claims(
    request: &Request,
    payload: &Payload,
    release: &ReleaseManifest,
    now: u32,
) -> Result<FlamingoClaims, ClaimsError> {
    let commitments = payload.fit(release).map_err(ClaimsError::Fit)?;
    claims(request, commitments, now)
}

/// The claims for `request` whose payload fit its release with `commitments`; verifies the AAT
/// at `now`, as [`expected_claims`] does.
///
/// # Errors
/// [`ClaimsError::Aat`] if the AAT does not verify.
pub fn claims(
    request: &Request,
    commitments: PayloadCommitments,
    now: u32,
) -> Result<FlamingoClaims, ClaimsError> {
    Ok(FlamingoClaims {
        now,
        entry_hashes: commitments.entry_hashes,
        aud: request.aud,
        nonce: request.nonce,
        aat: request.verify_aat(now).map_err(ClaimsError::Aat)?,
        engine_config_hash: commitments.engine_config_hash,
        pipeline_type: commitments.pipeline_type,
        strictness: commitments.strictness,
        billing_nullifier: FieldElement::ZERO,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use sha2::{Digest as _, Sha256};
    use world_id_flamingo::{RequestError, engine_config_hash, pipeline_type_hash};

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
    fn a_payload_that_does_not_fit_the_release_is_a_fit_error() {
        let release = release();
        let fit = |request: Request| {
            let payload = request.payload().unwrap();
            expected_claims(&request, &payload, &release, NOW)
        };
        for (request, field) in [
            (
                request(9, 2, vec![Some(b"a"), Some(b"b"), Some(b"c")]),
                "pipeline_id",
            ),
            // Pipeline 2 has four inputs.
            (
                request(2, 2, vec![Some(b"a"), Some(b"b"), Some(b"c")]),
                "entries",
            ),
            (
                request(1, 4, vec![Some(b"a"), Some(b"b"), Some(b"c")]),
                "strictness",
            ),
        ] {
            assert_eq!(
                fit(request),
                Err(ClaimsError::Fit(RequestError::OutOfBounds(field)))
            );
        }
        // The thumbnail is not optional.
        assert!(matches!(
            fit(request(1, 2, vec![None, Some(b"b"), Some(b"c")])),
            Err(ClaimsError::Fit(_))
        ));
    }
}
