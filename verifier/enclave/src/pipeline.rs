//! Interim adapter from a WIP-202 Engine request onto the DeepFace-specific engine operations.
//!
//! The current engine returns similarity scores instead of a verdict, so this module maps a
//! pipeline's inputs to engine images by role and label, and strictness levels to thresholds.
//! Both move into the Engine once it implements the generic WIP-201 interface.

use flamingo_verifier_sealed_types::{ComparisonRole, FailureReason, Payload};
use world_id_flamingo::release_manifest::Pipeline;

use crate::biometric_engine::{LightGuardMatchingFrame, LiveCapture};

/// The only type this adapter runs (WIP-202 §4.3).
pub const WIP202_TYPE: &str = "WORLD-ID/WIP-202/FLAMINGO-TYPE/V1<3>(credential_thumbnail#,live_capture#,challenge#?,live_capture_evidence*)";

const ROLE_CREDENTIAL_THUMBNAIL: &str = "credential_thumbnail";
const ROLE_LIVE_CAPTURE: &str = "live_capture";
const ROLE_CHALLENGE: &str = "challenge";
const ROLE_LIVE_CAPTURE_EVIDENCE: &str = "live_capture_evidence";

/// Label of a single live frame.
pub const LABEL_LIVE_FRAME: &str = "live_frame";
/// Labels of the two frames of a `LightGuard` capture.
pub const LABEL_ILLUMINATED_FRAME: &str = "illuminated_frame";
/// See [`LABEL_ILLUMINATED_FRAME`].
pub const LABEL_UNILLUMINATED_FRAME: &str = "unilluminated_frame";

/// Strictness levels and the minimum normalized similarity of every compared pair.
const MATCH_THRESHOLDS: [(u8, f64); 3] = [(1, 0.7295), (2, 0.9), (3, 0.95)];

/// One engine call with its inputs in role order.
pub enum Operation {
    /// Matches the Credential image, the live capture and the challenge pairwise.
    DeepFace {
        /// The Credential image.
        credential: Vec<u8>,
        /// The live capture.
        live: LiveCapture,
        /// The challenge image.
        challenge: Vec<u8>,
    },
    /// Matches the Credential image and the live capture, for a request without a challenge.
    CredentialLive {
        /// The Credential image.
        credential: Vec<u8>,
        /// The live capture.
        live: LiveCapture,
    },
}

/// The minimum similarity every compared pair must reach.
///
/// # Errors
/// Returns [`FailureReason::UnsupportedMatchStrictness`] for an undefined level.
pub fn threshold(strictness: u8) -> Result<f64, FailureReason> {
    MATCH_THRESHOLDS
        .iter()
        .find(|(level, _)| *level == strictness)
        .map(|(_, threshold)| *threshold)
        .ok_or(FailureReason::UnsupportedMatchStrictness)
}

/// Fails a comparison below `threshold`; a score outside `0..=1` is an engine fault.
///
/// # Errors
/// Returns [`FailureReason::MatchBelowThreshold`] or [`FailureReason::Internal`].
pub fn check_score(
    score: f64,
    threshold: f64,
    comparison: ComparisonRole,
) -> Result<(), FailureReason> {
    if !score.is_finite() || !(0.0..=1.0).contains(&score) {
        return Err(FailureReason::Internal);
    }
    if score < threshold {
        return Err(FailureReason::MatchBelowThreshold(comparison));
    }
    Ok(())
}

/// Maps a payload that fits `pipeline` (`Payload::fit`) onto an engine operation.
///
/// The pipeline must be of [`WIP202_TYPE`]. Its `live_capture` input is either a single
/// [`LABEL_LIVE_FRAME`], or one frame of a `LightGuard` capture whose other frame is the one
/// `live_capture_evidence` input; the `live_capture` label names the frame that is compared.
///
/// # Errors
/// Returns [`FailureReason::UnsupportedPipeline`] for another type or input layout.
pub fn operation(pipeline: &Pipeline, payload: Payload) -> Result<Operation, FailureReason> {
    if pipeline.type_string != WIP202_TYPE || payload.entries.len() != pipeline.inputs.len() {
        return Err(FailureReason::UnsupportedPipeline);
    }
    let mut credential = None;
    let mut live = None;
    let mut challenge = None;
    let mut evidence = Vec::new();
    for (input, entry) in pipeline.inputs.iter().zip(payload.entries) {
        let slot = match input.role.as_str() {
            ROLE_CREDENTIAL_THUMBNAIL => &mut credential,
            ROLE_LIVE_CAPTURE => &mut live,
            ROLE_CHALLENGE => &mut challenge,
            ROLE_LIVE_CAPTURE_EVIDENCE => {
                let data = entry.ok_or(FailureReason::UnsupportedPipeline)?;
                evidence.push((input.label.as_str(), data));
                continue;
            }
            _ => return Err(FailureReason::UnsupportedPipeline),
        };
        if slot.is_some() {
            return Err(FailureReason::UnsupportedPipeline);
        }
        *slot = entry.map(|data| (input.label.as_str(), data));
    }
    let (_, credential) = credential.ok_or(FailureReason::UnsupportedPipeline)?;
    let live = live
        .ok_or(FailureReason::UnsupportedPipeline)
        .and_then(|live| live_capture(live, evidence))?;
    Ok(match challenge {
        Some((_, challenge)) => Operation::DeepFace {
            credential,
            live,
            challenge,
        },
        None => Operation::CredentialLive { credential, live },
    })
}

fn live_capture(
    (label, data): (&str, Vec<u8>),
    mut evidence: Vec<(&str, Vec<u8>)>,
) -> Result<LiveCapture, FailureReason> {
    let partner = evidence.pop();
    if !evidence.is_empty() {
        return Err(FailureReason::UnsupportedPipeline);
    }
    match (label, partner) {
        (LABEL_LIVE_FRAME, None) => Ok(LiveCapture::Vanilla(data)),
        (LABEL_ILLUMINATED_FRAME, Some((LABEL_UNILLUMINATED_FRAME, partner))) => {
            Ok(LiveCapture::LightGuard {
                illuminated: data,
                unilluminated: partner,
                matching_frame: LightGuardMatchingFrame::Illuminated,
            })
        }
        (LABEL_UNILLUMINATED_FRAME, Some((LABEL_ILLUMINATED_FRAME, partner))) => {
            Ok(LiveCapture::LightGuard {
                illuminated: partner,
                unilluminated: data,
                matching_frame: LightGuardMatchingFrame::Unilluminated,
            })
        }
        _ => Err(FailureReason::UnsupportedPipeline),
    }
}

#[cfg(test)]
mod tests {
    use flamingo_verifier_sealed_types::testing;
    use world_id_flamingo::ReleaseManifest;

    use super::*;

    fn release() -> ReleaseManifest {
        ReleaseManifest::from_jws(&testing::manifest(testing::TEST_ENGINE_HASH, 1)).unwrap()
    }

    fn payload(pipeline_id: u16, entries: &[Option<&[u8]>]) -> Payload {
        Payload {
            pipeline_id,
            strictness: 2,
            entries: entries
                .iter()
                .map(|entry| entry.map(<[u8]>::to_vec))
                .collect(),
        }
    }

    fn run(pipeline_id: u16, entries: &[Option<&[u8]>]) -> Result<Operation, FailureReason> {
        let release = release();
        operation(
            release.pipeline(pipeline_id).unwrap(),
            payload(pipeline_id, entries),
        )
    }

    #[test]
    fn the_wip202_type_matches_the_test_manifest() {
        assert_eq!(WIP202_TYPE, testing::WIP202_TYPE);
    }

    #[test]
    fn deep_face_reads_images_by_role() {
        let Ok(Operation::DeepFace {
            credential,
            live: LiveCapture::Vanilla(live),
            challenge,
        }) = run(1, &[Some(b"credential"), Some(b"live"), Some(b"challenge")])
        else {
            panic!("expected a vanilla DeepFace operation")
        };
        assert_eq!(credential, b"credential");
        assert_eq!(&live[..], b"live");
        assert_eq!(challenge, b"challenge");
    }

    #[test]
    fn without_a_challenge_the_credential_is_matched_with_the_live_capture() {
        let Ok(Operation::CredentialLive {
            credential,
            live: LiveCapture::Vanilla(live),
        }) = run(1, &[Some(b"credential"), Some(b"live"), None])
        else {
            panic!("expected a credential-live operation")
        };
        assert_eq!(credential, b"credential");
        assert_eq!(&live[..], b"live");
    }

    #[test]
    fn light_guard_compares_the_frame_its_live_capture_label_names() {
        for (pipeline_id, expected) in [
            (2, LightGuardMatchingFrame::Illuminated),
            (3, LightGuardMatchingFrame::Unilluminated),
        ] {
            let Ok(Operation::DeepFace {
                live:
                    LiveCapture::LightGuard {
                        illuminated,
                        unilluminated,
                        matching_frame,
                    },
                ..
            }) = run(
                pipeline_id,
                &[
                    Some(b"credential"),
                    Some(b"live"),
                    Some(b"partner"),
                    Some(b"challenge"),
                ],
            )
            else {
                panic!("expected a LightGuard DeepFace operation")
            };
            assert_eq!(matching_frame, expected);
            let (lit, dark): (&[u8], &[u8]) = match expected {
                LightGuardMatchingFrame::Illuminated => (b"live", b"partner"),
                LightGuardMatchingFrame::Unilluminated => (b"partner", b"live"),
            };
            assert_eq!(&illuminated[..], lit);
            assert_eq!(&unilluminated[..], dark);
        }
    }

    #[test]
    fn other_types_and_layouts_are_unsupported() {
        let release = release();
        let single = release.pipeline(1).unwrap();
        let five: [Option<&[u8]>; 5] = [Some(b"a"), Some(b"b"), Some(b"c"), Some(b"d"), Some(b"e")];
        let entries = &five[..3];

        let mut other_type = single.clone();
        other_type.type_string = "OTHER<1>(credential_thumbnail#,live_capture#)".into();
        let mut unknown_label = single.clone();
        unknown_label.inputs[1].label = "front_frame".into();
        let mut extra_evidence = release.pipeline(2).unwrap().clone();
        extra_evidence
            .inputs
            .insert(2, extra_evidence.inputs[2].clone());
        let mut same_frames = release.pipeline(2).unwrap().clone();
        same_frames.inputs[2].label = LABEL_ILLUMINATED_FRAME.into();

        for (pipeline, entries) in [
            (&other_type, entries),
            (&unknown_label, entries),
            (&extra_evidence, &five[..]),
            (&same_frames, &five[..4]),
            // One entry short of the pipeline's inputs.
            (single, &entries[..2]),
        ] {
            assert!(matches!(
                operation(pipeline, payload(pipeline.pipeline_id, entries)),
                Err(FailureReason::UnsupportedPipeline)
            ));
        }
    }

    #[test]
    fn strictness_levels_map_to_increasing_thresholds() {
        assert_eq!(threshold(0), Err(FailureReason::UnsupportedMatchStrictness));
        assert_eq!(threshold(4), Err(FailureReason::UnsupportedMatchStrictness));
        assert!(threshold(1).unwrap() < threshold(2).unwrap());
        assert!(threshold(2).unwrap() < threshold(3).unwrap());
    }

    #[test]
    fn scores_must_be_valid_and_reach_the_threshold() {
        let role = ComparisonRole::SelfieChallenge;
        for score in [f64::NAN, f64::INFINITY, -0.01, 1.01] {
            assert_eq!(check_score(score, 0.8, role), Err(FailureReason::Internal));
        }
        assert_eq!(
            check_score(0.7, 0.8, role),
            Err(FailureReason::MatchBelowThreshold(role))
        );
        assert_eq!(check_score(0.8, 0.8, role), Ok(()));
    }
}
