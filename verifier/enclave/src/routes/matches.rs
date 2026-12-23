use std::{sync::Arc, time::Duration};

use flamingo_verifier_api_types::MAX_MATCH_PLAINTEXT_BYTES;
use flamingo_verifier_enclave_types::{self as enclave_types, MatchRequest, MatchResponse};
use flamingo_verifier_sealed_types::{
    ENGINE_TIMEOUT, FlamingoClaims, MAX_DEBUG_REPORT, MAX_MATCH_BODY_BYTES, Request, Response,
    ResponseError, UNLISTED_ERROR, VerifierErrorCode, claims,
};
use pontifex::ResponseSealer;
use tokio::time::{Instant, sleep_until};
use world_id_flamingo::{PayloadCommitments, ReleaseManifest, ResponseSlots};
use world_id_primitives::{FieldElement, rp::RpId};

use crate::{
    billing::{self, BillingRejection},
    biometric_engine::{BiometricError, Outcome, Verdict},
    blocking,
    replay::ReplayRejection,
    state::EnclaveState,
};

/// Opens one request, checks it in the WIP-201 §4.5.3 order and forwards its payload to the
/// Engine. A `VerifierError` leaves at once; an Engine outcome leaves at the pipeline's next
/// response slot (§4.5.4).
pub async fn handler(
    state: Arc<EnclaveState>,
    request: MatchRequest,
) -> Result<MatchResponse, enclave_types::Error> {
    let arrival = Instant::now();
    if state.release().is_none() || !state.billing().is_ready() {
        return Err(enclave_types::Error::NotReady);
    }
    // Rejected before opening: the Verifier's size limit holds whatever the host relays.
    if request.body.len() > MAX_MATCH_BODY_BYTES {
        return Err(enclave_types::Error::RequestTooLarge);
    }

    let opening_state = Arc::clone(&state);
    let (sealer, prepared) = blocking(move || {
        let (plaintext, sealer) = opening_state
            .channel()
            .open(&request.body)
            .map_err(|_| enclave_types::Error::RequestNotOpened)?;
        let release = opening_state
            .release()
            .ok_or(enclave_types::Error::Internal)?;
        let prepared = prepare(&opening_state, release, &plaintext);
        drop(plaintext);
        Ok::<_, enclave_types::Error>((sealer, prepared))
    })
    .await??;
    let Prepared {
        claims,
        expires_at,
        payload,
        slots,
    } = match prepared {
        Ok(prepared) => prepared,
        Err(Rejection::Verifier(code)) => {
            return seal(sealer, Response::VerifierError(code)).await;
        }
        Err(Rejection::Unsealed(error)) => return Err(error),
    };

    // Loaded manifests have at least one slot.
    let last = slots.last().unwrap_or_default();
    let (outcome, hold) = state
        .engine()
        .run(payload, arrival + Duration::from_millis(last))
        .await;
    let outcome = match outcome {
        // The Engine never saw the request, so a later copy may run it (WIP-201 §4.5.4).
        Err(error @ (BiometricError::Busy | BiometricError::Unavailable)) => {
            state.replay().release(claims.aud, claims.nonce, expires_at);
            return Err(if error == BiometricError::Busy {
                enclave_types::Error::NotReady
            } else {
                enclave_types::Error::Internal
            });
        }
        outcome => outcome,
    };
    let response = match respond(&state, claims, outcome).await {
        Ok(response) => seal(sealer, response).await,
        Err(error) => Err(error),
    };

    let elapsed = u64::try_from(arrival.elapsed().as_millis()).unwrap_or(u64::MAX);
    let slot = slots.release_at(elapsed).unwrap_or(last);
    sleep_until(arrival + Duration::from_millis(slot)).await;
    // A request queued behind this one starts only at this slot.
    drop(hold);
    response
}

/// A request that passed every check before the Engine call.
struct Prepared {
    claims: Box<FlamingoClaims>,
    /// The request's `expires_at`, which its replay admission holds.
    expires_at: u64,
    /// The canonical payload bytes, forwarded unchanged.
    payload: Vec<u8>,
    slots: ResponseSlots,
}

/// Why a request never reached the Engine.
enum Rejection {
    /// Sealed to the Authenticator.
    Verifier(VerifierErrorCode),
    /// Returned to the host, for a failure of this Verifier rather than of the request.
    Unsealed(enclave_types::Error),
}

const MALFORMED: Rejection = Rejection::Verifier(VerifierErrorCode::MalformedRequest);

/// Decodes the request and checks that it fits the release, rejects an expired or replayed one
/// and records its (`aud`, `nonce`), then verifies its AAT and checks billing (WIP-201 §4.5.3).
/// A check after the replay check releases the pair, so a rejected request holds no capacity.
fn prepare(
    state: &EnclaveState,
    release: &ReleaseManifest,
    plaintext: &[u8],
) -> Result<Prepared, Rejection> {
    let max_bytes = u64::try_from(MAX_MATCH_PLAINTEXT_BYTES).unwrap_or(u64::MAX);
    let mut request = Request::decode(plaintext, max_bytes).map_err(|_| MALFORMED)?;
    let payload = request.payload().map_err(|_| MALFORMED)?;
    let commitments = payload.fit(release).map_err(|_| MALFORMED)?;
    let pipeline = release.pipeline(payload.pipeline_id).ok_or(MALFORMED)?;
    let slots = pipeline.response_slots.clone();
    let billed = billing::bills(&pipeline.type_string);
    drop(payload);
    let aud = u64::try_from(request.aud)
        .map(RpId::new)
        .map_err(|_| MALFORMED)?;
    // Expiry and replay at one time read under the replay lock.
    let now =
        state
            .replay()
            .admit(&request, || state.now())
            .map_err(|rejection| match rejection {
                ReplayRejection::Expired => Rejection::Verifier(VerifierErrorCode::Expired),
                ReplayRejection::Replayed => Rejection::Verifier(VerifierErrorCode::Replay),
                ReplayRejection::Full => Rejection::Unsealed(enclave_types::Error::NotReady),
            })?;
    let claims = admitted_claims(state, &request, commitments, aud, billed, now);
    if claims.is_err() {
        state
            .replay()
            .release(request.aud, request.nonce, request.expires_at);
    }
    Ok(Prepared {
        claims: Box::new(claims?),
        expires_at: request.expires_at,
        payload: std::mem::take(&mut request.payload),
        slots,
    })
}

/// The claims to sign at the Verifier's time `now`: verifies the AAT, so every WIP-106 check
/// holds before the Engine sees the request, then checks billing once, so the billing state
/// cannot change a run's outcome. A request of a pipeline that is not `billed` signs
/// `billing_nullifier = 0`, whatever it carries.
fn admitted_claims(
    state: &EnclaveState,
    request: &Request,
    commitments: PayloadCommitments,
    aud: RpId,
    billed: bool,
    now: u64,
) -> Result<FlamingoClaims, Rejection> {
    let now =
        u32::try_from(now).map_err(|_| Rejection::Unsealed(enclave_types::Error::Internal))?;
    let mut claims = claims(request, commitments, now).map_err(|_| MALFORMED)?;
    if !billed {
        claims.billing_nullifier = FieldElement::ZERO;
        return Ok(claims);
    }
    claims.billing_nullifier = state
        .billing()
        .check(aud, request.billing_nullifier, u64::from(now))
        .map_err(|rejection| match rejection {
            BillingRejection::NullifierRequired => {
                Rejection::Verifier(VerifierErrorCode::BillingNullifierRequired)
            }
            BillingRejection::Unregistered => {
                Rejection::Verifier(VerifierErrorCode::BillingUnregistered)
            }
            BillingRejection::NotCaughtUp => Rejection::Unsealed(enclave_types::Error::NotReady),
        })?;
    Ok(claims)
}

/// The response for the Engine's outcome: a Flamingo Token for `Pass`, an `EngineError` for
/// anything else. A code the release does not list, a fault and a failed worker become
/// `UNLISTED_ERROR` (WIP-201 §4.5.1).
async fn respond(
    state: &Arc<EnclaveState>,
    claims: Box<FlamingoClaims>,
    outcome: Result<Outcome, BiometricError>,
) -> Result<Response, enclave_types::Error> {
    let Outcome {
        verdict,
        debug_report,
    } = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            return Ok(Response::EngineError {
                code: if error == BiometricError::Timeout {
                    ENGINE_TIMEOUT
                } else {
                    UNLISTED_ERROR
                },
                debug_report: None,
            });
        }
    };
    let debug_report = debug_report.filter(|report| report.len() <= MAX_DEBUG_REPORT);
    match verdict {
        Verdict::Pass => sign(Arc::clone(state), claims, debug_report).await,
        Verdict::Error(code) => {
            let listed = state
                .release()
                .is_some_and(|release| release.payload().lists_error(code.get()));
            Ok(Response::EngineError {
                code: if listed { code.get() } else { UNLISTED_ERROR },
                debug_report,
            })
        }
    }
}

async fn sign(
    state: Arc<EnclaveState>,
    claims: Box<FlamingoClaims>,
    debug_report: Option<Vec<u8>>,
) -> Result<Response, enclave_types::Error> {
    // `now` stays the time the expiry and the AAT were checked at, so the token never claims an
    // AAT verified at a later time (WIP-201 §6 item 14).
    let signing_key_attestation = state.signing_key_attestation();
    blocking(move || {
        // Sealed like any Engine outcome, so a Pass never shows as an unsealed error.
        let Ok(token) = state.signing_key().sign_claims(*claims) else {
            tracing::error!("signing a Flamingo Token failed");
            return Response::EngineError {
                code: UNLISTED_ERROR,
                debug_report: None,
            };
        };
        Response::Success {
            token: Box::new(token),
            signing_key_attestation,
            debug_report,
        }
    })
    .await
}

async fn seal(
    sealer: ResponseSealer,
    response: Response,
) -> Result<MatchResponse, enclave_types::Error> {
    blocking(move || {
        let padded = padded(response)?;
        Ok(MatchResponse {
            ciphertext: sealer
                .seal(&padded)
                .map_err(|_| enclave_types::Error::Internal)?,
        })
    })
    .await?
}

/// Pads `response`, without its report if the report fits its own cap but not the padded size.
fn padded(mut response: Response) -> Result<Vec<u8>, enclave_types::Error> {
    match response.encode_padded() {
        Err(ResponseError::OutOfBounds(_)) if take_report(&mut response) => response
            .encode_padded()
            .map_err(|_| enclave_types::Error::Internal),
        padded => padded.map_err(|_| enclave_types::Error::Internal),
    }
}

fn take_report(response: &mut Response) -> bool {
    match response {
        Response::Success { debug_report, .. } | Response::EngineError { debug_report, .. } => {
            debug_report.take().is_some()
        }
        Response::VerifierError(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        billing::BillingConfig,
        biometric_engine::{BiometricEngine, EngineHold, ErrorCode},
        test_support::{
            TEST_NOW, UnusedBiometricEngine, loaded_billing_state, loaded_state,
            loaded_state_with_slots,
        },
    };
    use eddsa_babyjubjub::EdDSAPrivateKey;
    use flamingo_verifier_billing_state::{BillingOp, Registration};
    use flamingo_verifier_enclave_types::BillingUpdateRequest;
    use flamingo_verifier_sealed_types::{
        AatInputs, CHANNEL_DOMAIN, PADDED_RESPONSE_BYTES, Payload, expected_claims,
        testing::{TEST_ERROR_CODE, WIP202_FACE_TYPE, WIP202_TYPE},
    };
    use pontifex::ChannelConsumer;
    use rand::rngs::OsRng;
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use world_id_flamingo::{engine_config_hash, pipeline_type_hash};
    use world_id_primitives::{
        FieldElement,
        authenticator_assertion::{
            AatClaims, AuthenticatorAssertionToken, AuthenticatorMeta, Platform, SecFlags,
            SecLevel, TaktClaims, TrustAnchorKeyToken, UserPresence,
        },
    };

    const AUD: u64 = 1_928_118;
    const NOW: u32 = TEST_NOW;
    const EXPIRES_AT: u64 = TEST_NOW as u64 + 300;
    const REPORT: &[u8] = b"{\"engine\":\"test\"}";

    /// Answers every request with `outcome` after `delay`, one request at a time.
    struct Engine {
        outcome: Result<Outcome, BiometricError>,
        delay: Duration,
        calls: Arc<AtomicUsize>,
        payloads: Arc<Mutex<Vec<Vec<u8>>>>,
        busy: AtomicBool,
        queue: tokio::sync::Mutex<()>,
    }

    fn engine(outcome: Result<Outcome, BiometricError>) -> Engine {
        Engine {
            outcome,
            delay: Duration::ZERO,
            calls: Arc::default(),
            payloads: Arc::default(),
            busy: AtomicBool::new(false),
            queue: tokio::sync::Mutex::new(()),
        }
    }

    fn verdict(verdict: Verdict) -> Engine {
        engine(Ok(Outcome {
            verdict,
            debug_report: Some(REPORT.to_vec()),
        }))
    }

    fn passing() -> Engine {
        verdict(Verdict::Pass)
    }

    #[async_trait::async_trait]
    impl BiometricEngine for Engine {
        async fn evaluate(
            &self,
            payload: Vec<u8>,
            deadline: Instant,
        ) -> Result<Outcome, BiometricError> {
            if self.busy.swap(false, Ordering::SeqCst) {
                return Err(BiometricError::Busy);
            }
            let _guard = tokio::time::timeout_at(deadline, self.queue.lock())
                .await
                .map_err(|_| BiometricError::Busy)?;
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.payloads.lock().unwrap().push(payload);
            tokio::time::timeout_at(deadline, tokio::time::sleep(self.delay))
                .await
                .map_err(|_| BiometricError::Timeout)?;
            self.outcome.clone()
        }
    }

    fn deep_face() -> Payload {
        Payload {
            pipeline_id: 1,
            strictness: 2,
            entries: vec![
                Some(b"orb".to_vec()),
                Some(b"live".to_vec()),
                Some(b"challenge".to_vec()),
            ],
        }
    }

    /// A `LightGuard` capture matched with the Credential image, without a challenge.
    fn credential_live() -> Payload {
        Payload {
            pipeline_id: 2,
            strictness: 2,
            entries: vec![
                Some(b"orb".to_vec()),
                Some(b"lit".to_vec()),
                Some(b"dark".to_vec()),
                None,
            ],
        }
    }

    fn request_for(aud: u64, payload: &Payload, nonce: FieldElement, expires_at: u64) -> Request {
        Request::new(
            aud.into(),
            nonce,
            expires_at,
            FieldElement::ZERO,
            payload,
            None,
        )
        .unwrap()
    }

    /// A request with a fresh nonce; a replay reuses the same request.
    fn request(payload: &Payload) -> Request {
        request_for(AUD, payload, fresh_nonce(), EXPIRES_AT)
    }

    fn fresh_nonce() -> FieldElement {
        FieldElement::random(&mut OsRng)
    }

    /// A TAKT and an AAT over `request`'s exact payload.
    fn with_aat(mut request: Request) -> Request {
        let trust_anchor_key = EdDSAPrivateKey::from_bytes([0x07; 32]);
        let assertion_key = p256::ecdsa::SigningKey::from_bytes(&[0x09; 32].into()).unwrap();
        let sec_flags =
            SecFlags::new(Platform::Ios.into(), SecLevel::HardwareKey.into(), 2006, 3).unwrap();
        let exp = NOW + 3600;
        let takt_claims =
            TaktClaims::new(NOW, exp, exp, *assertion_key.verifying_key(), sec_flags).unwrap();
        let takt = TrustAnchorKeyToken::sign(takt_claims, &trust_anchor_key)
            .unwrap()
            .to_cwt()
            .unwrap();
        let meta = AuthenticatorMeta::new(UserPresence::PresentVerified, 0b01).unwrap();
        let aat_claims =
            AatClaims::new(NOW, AUD, NOW + 300, request.nonce, request.cdh(), meta).unwrap();
        let aat = AuthenticatorAssertionToken::sign(aat_claims, &assertion_key)
            .to_cwt()
            .unwrap();
        request.aat_inputs = Some(AatInputs {
            trust_anchor_key: trust_anchor_key.public().to_compressed_bytes().unwrap(),
            takt,
            aat,
            min_build_version: 2006,
        });
        request
    }

    fn sealed(state: &EnclaveState, plaintext: &[u8]) -> (MatchRequest, pontifex::ResponseOpener) {
        let consumer = ChannelConsumer::from_unverified_public_key(
            CHANNEL_DOMAIN,
            &state.channel().public_key(),
        )
        .unwrap();
        let (sealed, opener) = consumer.seal_to_enclave(plaintext).unwrap();
        (
            MatchRequest {
                body: sealed.into(),
            },
            opener,
        )
    }

    async fn exchange_bytes(state: Arc<EnclaveState>, plaintext: &[u8]) -> Response {
        let (request, opener) = sealed(&state, plaintext);
        let response = handler(state, request).await.unwrap();
        let padded = opener.open_from_enclave(&response.ciphertext).unwrap();
        assert_eq!(padded.len(), PADDED_RESPONSE_BYTES);
        Response::decode_padded(&padded).unwrap()
    }

    async fn exchange(state: Arc<EnclaveState>, request: &Request) -> Response {
        exchange_bytes(state, &request.encode()).await
    }

    const fn refused(code: VerifierErrorCode) -> Response {
        Response::VerifierError(code)
    }

    fn engine_error(code: u16, debug_report: Option<&[u8]>) -> Response {
        Response::EngineError {
            code,
            debug_report: debug_report.map(<[u8]>::to_vec),
        }
    }

    fn verify(state: &EnclaveState, response: Response) -> FlamingoClaims {
        let Response::Success {
            token,
            signing_key_attestation,
            debug_report,
        } = response
        else {
            panic!("expected a signed result, got {response:?}")
        };
        assert_eq!(debug_report.as_deref(), Some(REPORT));
        assert_eq!(signing_key_attestation, state.signing_key_attestation());
        *token.verify(state.signing_public_key()).unwrap()
    }

    #[tokio::test]
    async fn forwards_the_payload_byte_for_byte() {
        let engine = passing();
        let payloads = Arc::clone(&engine.payloads);
        let state = loaded_state(engine);
        let request = request(&deep_face());
        verify(&state, exchange(Arc::clone(&state), &request).await);
        assert_eq!(*payloads.lock().unwrap(), [request.payload]);
    }

    #[tokio::test]
    async fn busy_request_can_retry_without_consuming_its_nonce() {
        let engine = passing();
        engine.busy.store(true, Ordering::SeqCst);
        let calls = Arc::clone(&engine.calls);
        let state = loaded_state(engine);
        let request = request(&deep_face());
        let (sealed, _) = sealed(&state, &request.encode());
        assert_eq!(
            handler(Arc::clone(&state), sealed).await,
            Err(enclave_types::Error::NotReady)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        verify(&state, exchange(Arc::clone(&state), &request).await);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            exchange(state, &request).await,
            refused(VerifierErrorCode::Replay)
        );
    }

    #[tokio::test]
    async fn an_unavailable_engine_is_unsealed_and_releases_the_nonce() {
        let state = loaded_state(engine(Err(BiometricError::Unavailable)));
        let request = request(&deep_face());
        for _ in 0..2 {
            let (sealed, _) = sealed(&state, &request.encode());
            assert_eq!(
                handler(Arc::clone(&state), sealed).await,
                Err(enclave_types::Error::Internal)
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_fresh_duplicates_run_once() {
        let engine = passing();
        let calls = Arc::clone(&engine.calls);
        let state = loaded_state(engine);
        let request = request(&deep_face());
        let (a, b) = tokio::join!(
            exchange(Arc::clone(&state), &request),
            exchange(Arc::clone(&state), &request)
        );
        let results: [_; 2] = (a, b).into();
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == refused(VerifierErrorCode::Replay))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Response::Success { .. }))
                .count(),
            1
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn signs_claims_bound_to_the_request() {
        let state = loaded_state(passing());
        let release = state.release().unwrap().clone();
        for payload in [deep_face(), credential_live()] {
            let request = request(&payload);
            let claims = verify(&state, exchange(Arc::clone(&state), &request).await);
            assert_eq!(
                claims,
                expected_claims(&request, &payload, &release, NOW).unwrap()
            );
            assert_eq!(
                claims.engine_config_hash,
                engine_config_hash(&release.release_hash(), payload.pipeline_id)
            );
            assert_eq!(claims.pipeline_type, pipeline_type_hash(WIP202_TYPE));
            assert_eq!(claims.strictness, 2);
            assert_eq!(claims.billing_nullifier, FieldElement::ZERO);
            assert_eq!(claims.entry_hashes[3], FieldElement::ZERO);
        }
    }

    #[tokio::test]
    async fn a_listed_engine_error_keeps_its_code_and_report() {
        let code = ErrorCode::new(TEST_ERROR_CODE).unwrap();
        let state = loaded_state(verdict(Verdict::Error(code)));
        assert_eq!(
            exchange(state, &request(&deep_face())).await,
            engine_error(TEST_ERROR_CODE, Some(REPORT))
        );
    }

    #[tokio::test]
    async fn an_unlisted_engine_error_becomes_unlisted_error() {
        let code = ErrorCode::new(0x0102).unwrap();
        let state = loaded_state(verdict(Verdict::Error(code)));
        assert_eq!(
            exchange(state, &request(&deep_face())).await,
            engine_error(UNLISTED_ERROR, Some(REPORT))
        );
    }

    #[tokio::test]
    async fn a_terminal_engine_failure_is_an_unlisted_error_without_a_report() {
        let state = loaded_state(engine(Err(BiometricError::Terminal)));
        assert_eq!(
            exchange(Arc::clone(&state), &request(&deep_face())).await,
            engine_error(UNLISTED_ERROR, None)
        );
        // The enclave keeps serving; the pool replaced the worker.
        assert_eq!(
            exchange(state, &request(&deep_face())).await,
            engine_error(UNLISTED_ERROR, None)
        );
    }

    #[tokio::test]
    async fn a_report_up_to_the_cap_is_delivered() {
        let state = loaded_state(engine(Ok(Outcome {
            verdict: Verdict::Pass,
            debug_report: Some(vec![b'x'; MAX_DEBUG_REPORT]),
        })));
        let Response::Success { debug_report, .. } = exchange(state, &request(&deep_face())).await
        else {
            panic!("expected a signed result")
        };
        assert_eq!(
            debug_report.map(|report| report.len()),
            Some(MAX_DEBUG_REPORT)
        );
    }

    #[test]
    fn a_report_that_does_not_fit_the_padded_response_is_dropped() {
        let mut response = Response::EngineError {
            code: 1,
            debug_report: Some(vec![b'x'; MAX_DEBUG_REPORT + 1]),
        };
        assert!(response.encode_padded().is_err());
        let padded = padded(response.clone()).unwrap();
        assert!(take_report(&mut response));
        assert_eq!(Response::decode_padded(&padded), Ok(response));
    }

    #[tokio::test]
    async fn a_success_that_does_not_fit_the_padded_response_drops_its_report() {
        let state = loaded_state(UnusedBiometricEngine);
        let request = request(&deep_face());
        let claims = expected_claims(
            &request,
            &deep_face(),
            &state.release().unwrap().clone(),
            NOW,
        )
        .unwrap();
        let mut response = Response::Success {
            token: Box::new(state.signing_key().sign_claims(claims).unwrap()),
            signing_key_attestation: vec![0; PADDED_RESPONSE_BYTES - MAX_DEBUG_REPORT],
            debug_report: Some(vec![b'x'; MAX_DEBUG_REPORT]),
        };
        assert!(response.encode_padded().is_err());
        let padded = padded(response.clone()).unwrap();
        assert!(take_report(&mut response));
        assert_eq!(Response::decode_padded(&padded), Ok(response));
    }

    #[tokio::test]
    async fn signs_the_billing_nullifier_zero_whatever_the_request_carries() {
        let state = loaded_state(passing());
        let request = Request::new(
            AUD.into(),
            1u64.into(),
            EXPIRES_AT,
            11u64.into(),
            &deep_face(),
            None,
        )
        .unwrap();
        let claims = verify(&state, exchange(Arc::clone(&state), &request).await);
        assert_eq!(claims.billing_nullifier, FieldElement::ZERO);
    }

    /// A state for `engine` that bills RP [`AUD`], with `registered` registered for it in the
    /// current period.
    fn billing_state(engine: Engine, registered: &[u64]) -> Arc<EnclaveState> {
        let state = loaded_billing_state(
            engine,
            BillingConfig {
                max_registrations: 8,
            },
        );
        let mut ops = vec![BillingOp::SetBilledRp {
            rp_id: RpId::new(AUD),
            billed: true,
        }];
        ops.extend(registered.iter().map(|&nullifier| add(nullifier)));
        state
            .billing()
            .apply(
                &BillingUpdateRequest {
                    seq: 0,
                    ops,
                    backfill_done: true,
                },
                state.now(),
            )
            .unwrap();
        state
    }

    fn add(nullifier: u64) -> BillingOp {
        BillingOp::AddRegistration {
            nullifier: nullifier.into(),
            registration: Registration {
                rp_id: RpId::new(AUD),
                period_start: u64::from(NOW) - 1,
                period_end: u64::from(NOW) + 3600,
            },
        }
    }

    fn billed_request(nonce: u64, billing_nullifier: u64) -> Request {
        Request::new(
            AUD.into(),
            nonce.into(),
            EXPIRES_AT,
            billing_nullifier.into(),
            &deep_face(),
            None,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn signs_the_registered_billing_nullifier_of_a_billed_rp() {
        let state = billing_state(passing(), &[11]);
        let result = exchange(Arc::clone(&state), &billed_request(1, 11)).await;
        assert_eq!(verify(&state, result).billing_nullifier, 11u64.into());
    }

    /// A Selfie Check request: pipeline 4 of the test manifest.
    fn selfie_check() -> Payload {
        Payload {
            pipeline_id: 4,
            ..deep_face()
        }
    }

    #[tokio::test]
    async fn a_selfie_check_request_is_not_billed_at_a_billed_rp() {
        // No registration: a holder of only the Selfie Check Credential cannot make one.
        let state = billing_state(passing(), &[11]);
        for (nonce, billing_nullifier) in [(1u64, 0u64), (2, 11), (3, 12)] {
            let request = Request::new(
                AUD.into(),
                nonce.into(),
                EXPIRES_AT,
                billing_nullifier.into(),
                &selfie_check(),
                None,
            )
            .unwrap();
            let claims = verify(&state, exchange(Arc::clone(&state), &request).await);
            assert_eq!(claims.billing_nullifier, FieldElement::ZERO);
            assert_eq!(claims.pipeline_type, pipeline_type_hash(WIP202_FACE_TYPE));
        }
    }

    #[tokio::test]
    async fn a_billed_rp_needs_a_billing_nullifier_before_inference() {
        let engine = passing();
        let calls = Arc::clone(&engine.calls);
        let state = billing_state(engine, &[11]);
        assert_eq!(
            exchange(state, &billed_request(1, 0)).await,
            refused(VerifierErrorCode::BillingNullifierRequired)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_unregistered_request_fails_before_inference_and_a_retry_signs() {
        let engine = passing();
        let calls = Arc::clone(&engine.calls);
        let state = billing_state(engine, &[]);
        let request = billed_request(1, 11);
        assert_eq!(
            exchange(Arc::clone(&state), &request).await,
            refused(VerifierErrorCode::BillingUnregistered)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        state
            .billing()
            .apply(
                &BillingUpdateRequest {
                    seq: 1,
                    ops: vec![add(11)],
                    backfill_done: true,
                },
                state.now(),
            )
            .unwrap();
        // The rejection released the nonce, so even the same request may run.
        let claims = verify(&state, exchange(Arc::clone(&state), &request).await);
        assert_eq!(claims.billing_nullifier, 11u64.into());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn billing_changes_during_the_engine_run_do_not_change_its_outcome() {
        let mut slow = passing();
        slow.delay = Duration::from_millis(100);
        let state = billing_state(slow, &[11]);
        let unbilling = Arc::clone(&state);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let update = BillingUpdateRequest {
                seq: 1,
                ops: vec![BillingOp::SetBilledRp {
                    rp_id: RpId::new(AUD),
                    billed: false,
                }],
                backfill_done: true,
            };
            unbilling.billing().apply(&update, unbilling.now()).unwrap();
        });
        let result = exchange(Arc::clone(&state), &billed_request(1, 11)).await;
        assert_eq!(verify(&state, result).billing_nullifier, 11u64.into());
        assert_eq!(
            state
                .billing()
                .check(RpId::new(AUD), 11u64.into(), state.now()),
            Ok(FieldElement::ZERO),
            "the update applied during the run"
        );
    }

    #[tokio::test]
    async fn an_rp_that_is_not_billed_gets_zero_signed() {
        let state = billing_state(passing(), &[11]);
        let request = Request::new(
            (AUD + 1).into(),
            1u64.into(),
            EXPIRES_AT,
            11u64.into(),
            &deep_face(),
            None,
        )
        .unwrap();
        let claims = verify(&state, exchange(Arc::clone(&state), &request).await);
        assert_eq!(claims.billing_nullifier, FieldElement::ZERO);
    }

    #[tokio::test]
    async fn rejects_an_aud_not_below_two_to_the_64() {
        let state = loaded_state(UnusedBiometricEngine);
        let request = Request::new(
            FieldElement::from(u128::from(u64::MAX) + 1),
            1u64.into(),
            EXPIRES_AT,
            FieldElement::ZERO,
            &deep_face(),
            None,
        )
        .unwrap();
        assert_eq!(
            exchange(state, &request).await,
            refused(VerifierErrorCode::MalformedRequest)
        );
    }

    #[tokio::test]
    async fn signs_the_verified_aat_values() {
        let state = loaded_state(passing());
        let request = with_aat(request(&deep_face()));
        let aat = request.verify_aat(NOW).unwrap();
        let claims = verify(&state, exchange(Arc::clone(&state), &request).await);
        assert_eq!(claims.aat, aat);
        assert_eq!(claims.now, NOW);
    }

    #[tokio::test]
    async fn rejects_an_expired_or_too_distant_request_before_inference() {
        for expires_at in [u64::from(NOW) - 1, u64::from(NOW) + 601] {
            let state = loaded_state(UnusedBiometricEngine);
            assert_eq!(
                exchange(
                    state,
                    &request_for(AUD, &deep_face(), fresh_nonce(), expires_at)
                )
                .await,
                refused(VerifierErrorCode::Expired)
            );
        }
    }

    #[tokio::test]
    async fn an_aat_for_another_payload_rejects_before_inference() {
        let state = loaded_state(UnusedBiometricEngine);
        let mut request = with_aat(request(&deep_face()));
        let mut other = deep_face();
        other.strictness = 1;
        request.payload = other.encode().unwrap();
        for _ in 0..2 {
            assert_eq!(
                exchange(Arc::clone(&state), &request).await,
                refused(VerifierErrorCode::MalformedRequest),
                "a rejected request releases its pair"
            );
        }
    }

    #[tokio::test]
    async fn rejects_before_inference() {
        let changes: [fn(&mut Payload); 4] = [
            |p| p.strictness = 4,
            |p| p.pipeline_id = 9,
            // Pipeline 1 has three inputs.
            |p| {
                p.entries.pop();
            },
            // The thumbnail is not optional.
            |p| p.entries[0] = None,
        ];
        for change in changes {
            let state = loaded_state(UnusedBiometricEngine);
            let mut payload = deep_face();
            change(&mut payload);
            assert_eq!(
                exchange(state, &request(&payload)).await,
                refused(VerifierErrorCode::MalformedRequest)
            );
        }

        let state = loaded_state(UnusedBiometricEngine);
        assert_eq!(
            exchange_bytes(state, b"invalid").await,
            refused(VerifierErrorCode::MalformedRequest)
        );
    }

    #[tokio::test]
    async fn a_replay_that_does_not_fit_is_malformed() {
        let state = loaded_state(passing());
        let request = request(&deep_face());
        verify(&state, exchange(Arc::clone(&state), &request).await);
        let mut unfit = deep_face();
        unfit.pipeline_id = 9;
        assert_eq!(
            exchange(
                state,
                &request_for(AUD, &unfit, request.nonce, request.expires_at)
            )
            .await,
            refused(VerifierErrorCode::MalformedRequest)
        );
    }

    #[tokio::test]
    async fn rejects_a_request_above_the_limit_before_opening() {
        let state = loaded_state(UnusedBiometricEngine);
        let body = vec![0; MAX_MATCH_BODY_BYTES + 1];
        assert_eq!(
            handler(state, MatchRequest { body: body.into() }).await,
            Err(enclave_types::Error::RequestTooLarge)
        );
    }

    #[tokio::test]
    async fn refuses_requests_until_a_release_is_loaded() {
        let state = crate::test_support::state_with(Arc::new(crate::test_support::EchoAttestor));
        assert_eq!(
            handler(
                state,
                MatchRequest {
                    body: vec![0; 2048].into()
                }
            )
            .await,
            Err(enclave_types::Error::NotReady)
        );
    }

    #[tokio::test]
    async fn refuses_requests_until_billing_has_caught_up() {
        let state = loaded_billing_state(
            UnusedBiometricEngine,
            BillingConfig {
                max_registrations: 1,
            },
        );
        let request = MatchRequest {
            body: vec![0; 2048].into(),
        };
        assert_eq!(
            handler(Arc::clone(&state), request.clone()).await,
            Err(enclave_types::Error::NotReady)
        );
        for (seq, backfill_done) in [(0, false), (1, true)] {
            if seq == 1 {
                assert_eq!(
                    handler(Arc::clone(&state), request.clone()).await,
                    Err(enclave_types::Error::NotReady)
                );
            }
            state
                .billing()
                .apply(
                    &BillingUpdateRequest {
                        seq,
                        ops: Vec::new(),
                        backfill_done,
                    },
                    state.now(),
                )
                .unwrap();
        }
        // Past the readiness gate: the body is not a sealed request.
        assert_eq!(
            handler(state, request).await,
            Err(enclave_types::Error::RequestNotOpened)
        );
    }

    #[tokio::test]
    async fn a_processed_request_never_runs_again() {
        let code = ErrorCode::new(TEST_ERROR_CODE).unwrap();
        let failing = verdict(Verdict::Error(code));
        let calls = Arc::clone(&failing.calls);
        let state = loaded_state(failing);
        let request = request(&deep_face());
        // A failed match still consumes the nonce.
        assert!(matches!(
            exchange(Arc::clone(&state), &request).await,
            Response::EngineError { .. }
        ));
        let (first, second) = tokio::join!(
            exchange(Arc::clone(&state), &request),
            exchange(Arc::clone(&state), &request)
        );
        assert_eq!(first, refused(VerifierErrorCode::Replay));
        assert_eq!(second, refused(VerifierErrorCode::Replay));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Another `aud` or `nonce` is a new request; a new boot starts a new set.
        let other_aud = request_for(7, &deep_face(), request.nonce, EXPIRES_AT);
        assert!(matches!(
            exchange(Arc::clone(&state), &other_aud).await,
            Response::EngineError { .. }
        ));
        assert!(matches!(
            exchange(loaded_state(passing()), &request).await,
            Response::Success { .. }
        ));
    }

    /// Slots 400, 800 and 1600 ms, far apart so a debug build's decryption fits the first.
    const SLOTS: &[u64] = &[400, 800, 1600];

    async fn timed(state: Arc<EnclaveState>, request: &Request) -> (Response, Duration) {
        let start = Instant::now();
        let result = exchange(state, request).await;
        (result, start.elapsed())
    }

    #[tokio::test]
    async fn a_verifier_error_leaves_at_once() {
        let state = loaded_state_with_slots(UnusedBiometricEngine, SLOTS);
        let mut payload = deep_face();
        payload.strictness = 4;
        let (result, elapsed) = timed(state, &request(&payload)).await;
        assert_eq!(result, refused(VerifierErrorCode::MalformedRequest));
        assert!(elapsed < Duration::from_millis(400), "{elapsed:?}");
    }

    #[tokio::test]
    async fn an_engine_error_waits_for_the_first_slot() {
        let state = loaded_state_with_slots(engine(Err(BiometricError::Terminal)), SLOTS);
        let (result, elapsed) = timed(state, &request(&deep_face())).await;
        assert_eq!(result, engine_error(UNLISTED_ERROR, None));
        assert!(elapsed >= Duration::from_millis(400), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(800), "{elapsed:?}");
    }

    #[tokio::test]
    async fn signs_the_time_the_request_was_checked_at() {
        // The Engine finishes over a second after the checks, at the last slot.
        let slow = Engine {
            delay: Duration::from_millis(1100),
            ..passing()
        };
        let state = loaded_state_with_slots(slow, SLOTS);
        let claims = verify(
            &state,
            exchange(Arc::clone(&state), &request(&deep_face())).await,
        );
        assert_eq!(claims.now, NOW);
    }

    #[tokio::test]
    async fn a_result_is_released_at_the_next_slot() {
        let slow = Engine {
            delay: Duration::from_millis(500),
            ..passing()
        };
        let state = loaded_state_with_slots(slow, SLOTS);
        let (result, elapsed) = timed(Arc::clone(&state), &request(&deep_face())).await;
        assert!(matches!(result, Response::Success { .. }));
        assert!(elapsed >= Duration::from_millis(800), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(1600), "{elapsed:?}");
    }

    #[tokio::test]
    async fn an_engine_past_the_last_slot_times_out_and_the_next_request_runs() {
        let stuck = Engine {
            delay: Duration::from_secs(5),
            ..passing()
        };
        let calls = Arc::clone(&stuck.calls);
        let state = loaded_state_with_slots(stuck, SLOTS);
        let (result, elapsed) = timed(Arc::clone(&state), &request(&deep_face())).await;
        assert_eq!(result, engine_error(ENGINE_TIMEOUT, None));
        assert!(elapsed >= Duration::from_millis(1600), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        let (result, _) = timed(Arc::clone(&state), &request(&deep_face())).await;
        assert_eq!(result, engine_error(ENGINE_TIMEOUT, None));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// Passes at once and keeps one Engine until its hold drops, recording when each request
    /// entered it.
    struct Gated {
        gate: Arc<tokio::sync::Semaphore>,
        entered: Arc<Mutex<Vec<Instant>>>,
    }

    #[async_trait::async_trait]
    impl BiometricEngine for Gated {
        async fn evaluate(&self, _: Vec<u8>, _: Instant) -> Result<Outcome, BiometricError> {
            unreachable!("the handler runs the Engine with a hold")
        }

        async fn run(
            &self,
            _: Vec<u8>,
            deadline: Instant,
        ) -> (Result<Outcome, BiometricError>, EngineHold) {
            let Ok(Ok(permit)) =
                tokio::time::timeout_at(deadline, Arc::clone(&self.gate).acquire_owned()).await
            else {
                return (Err(BiometricError::Busy), EngineHold::default());
            };
            self.entered.lock().unwrap().push(Instant::now());
            let outcome = Outcome {
                verdict: Verdict::Pass,
                debug_report: None,
            };
            (Ok(outcome), EngineHold::new(permit))
        }
    }

    #[tokio::test]
    async fn the_next_request_enters_the_engine_only_at_the_previous_slot() {
        let entered = Arc::default();
        let gated = Gated {
            gate: Arc::new(tokio::sync::Semaphore::new(1)),
            entered: Arc::clone(&entered),
        };
        let state = loaded_state_with_slots(gated, SLOTS);
        let (a, b) = (request(&deep_face()), request(&deep_face()));
        let (first, second) = tokio::join!(
            exchange(Arc::clone(&state), &a),
            exchange(Arc::clone(&state), &b)
        );
        assert!(matches!(first, Response::Success { .. }));
        assert!(matches!(second, Response::Success { .. }));
        let entered = entered.lock().unwrap().clone();
        assert_eq!(entered.len(), 2);
        // The first slot is 400 ms after arrival; both arrived together.
        let gap = entered[1] - entered[0];
        assert!(gap >= Duration::from_millis(350), "{gap:?}");
    }
}
