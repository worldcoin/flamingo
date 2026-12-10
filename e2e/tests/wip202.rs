//! WIP-202 end to end: an in-process Verifier issues a Flamingo Token, the Authenticator turns it
//! into a Proof of Embedding Similarity, and an RP verifies it. Unbilled, and for an RP the WIP-107
//! Billing Contract bills, with the host following the contract on anvil.

#![deny(clippy::all, clippy::pedantic, clippy::nursery, dead_code)]
#![recursion_limit = "256"]

use std::{
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::Bytes;
use async_trait::async_trait;
use eyre::{Result, bail, eyre};
use flamingo_verifier_billing_follower::RpcUrl;
use flamingo_verifier_client::{
    Config, FlamingoVerifierClient, VerifiedMatch, VerifiedMatchResult,
};
use flamingo_verifier_enclave::{billing::BillingConfig, dev, state::EnclaveState};
use flamingo_verifier_enclave_types::{
    BillingStatus, BillingUpdateRequest, KeyAttestation, MatchRequest, MatchResponse,
};
use flamingo_verifier_host::{
    AppState, HostConfig, billing,
    enclave::{self, EnclaveClient},
    routes,
};
use flamingo_verifier_sealed_types::{
    VerifierErrorCode,
    dev::DevAttestation,
    testing::{self, WIP202_TYPE},
};
use tokio::net::TcpListener;
use world_id_core::{
    EdDSAPublicKey, EmbeddingSimilarityImages, FieldElement, FlamingoResult, LabeledInput,
    artifacts::{ZkArtifactSourceExt as _, embedded::EmbeddedZkArtifacts},
    embedding_similarity::{
        EmbeddingSimilarityVerificationError as VerifyError, FlamingoAttestationVerifier,
    },
    flamingo_pipelines, flamingo_request,
    requests::{EmbeddingSimilarityParams, ProofRequest, ProofType},
};
use world_id_flamingo::{
    PayloadCommitments, ReleaseManifest, engine_config_hash, pipeline_type_hash,
};
use world_id_test_utils::embedding_similarity::{
    EmbeddingSimilarityFixture, FixtureBilling, image_hash,
};

/// Response slots of the dev release, in milliseconds: the stub Engine answers at once.
const SLOTS: &[u64] = &[1, 500];

/// The dev Verifier's release.
fn manifest() -> String {
    testing::manifest_with_slots(testing::TEST_ENGINE_HASH, 1, SLOTS)
}

/// Calls the dev enclave operations in-process, where the host would use vsock.
struct DevEnclave(Arc<EnclaveState>);

#[async_trait]
impl EnclaveClient for DevEnclave {
    async fn health(&self) -> Result<(), enclave::Error> {
        dev::health(Arc::clone(&self.0))
            .await
            .map_err(enclave::Error::Operation)
    }

    async fn encryption_key_attestation(&self) -> Result<KeyAttestation, enclave::Error> {
        dev::encryption_key(Arc::clone(&self.0))
            .await
            .map_err(enclave::Error::Operation)
    }

    async fn run_match(&self, request: MatchRequest) -> Result<MatchResponse, enclave::Error> {
        dev::run_match(Arc::clone(&self.0), request)
            .await
            .map_err(enclave::Error::Operation)
    }

    async fn update_billing(
        &self,
        request: BillingUpdateRequest,
    ) -> Result<BillingStatus, enclave::Error> {
        dev::update_billing(Arc::clone(&self.0), request)
            .await
            .map_err(enclave::Error::Operation)
    }
}

/// Reads the dev signing key attestation, an unsigned [`DevAttestation`] of the raw key.
struct DevKeyAttestation;

impl FlamingoAttestationVerifier for DevKeyAttestation {
    fn attested_key(&self, attestation: &[u8]) -> Result<EdDSAPublicKey, String> {
        let document =
            DevAttestation::from_cbor(attestation).map_err(|error| format!("{error:?}"))?;
        let key = document
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| "not a 32-byte key".to_string())?;
        EdDSAPublicKey::from_compressed_bytes(key).map_err(|error| error.to_string())
    }
}

/// Serves a fresh dev Verifier on a local port and returns its URL. With `billing`, the host
/// follows that Billing Contract into the Verifier, which serves once it has caught up.
///
/// Fresh per call, because the Verifier rejects a replayed request nonce.
async fn serve_verifier(billing: Option<&FixtureBilling>) -> Result<String> {
    let state = dev::verifier(
        &manifest(),
        billing.map(|_| BillingConfig {
            max_registrations: 16,
        }),
    )
    .map_err(|error| eyre!("dev verifier: {error:?}"))?;
    let enclave: Arc<dyn EnclaveClient> = Arc::new(DevEnclave(Arc::clone(&state)));
    if let Some(fixture_billing) = billing {
        let config = billing::BillingConfig {
            rpc_url: RpcUrl(fixture_billing.rpc_url.parse()?),
            chain_id: fixture_billing.chain_id,
            contract: fixture_billing.contract,
            deploy_block: fixture_billing.deploy_block,
        };
        let follower_enclave = Arc::clone(&enclave);
        tokio::spawn(async move {
            let error = billing::run(config, follower_enclave).await;
            panic!("the billing follower stopped: {error:?}");
        });
        tokio::time::timeout(Duration::from_secs(60), async {
            while !state.billing().is_ready() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| eyre!("the Verifier's billing state did not catch up within 60 s"))?;
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let url = format!("http://{}", listener.local_addr()?);
    let app = routes::handler().with_state(AppState::new(HostConfig::default(), enclave));
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("the dev host stopped");
    });
    Ok(url)
}

/// What a Flamingo request returned, and the salt its `nonce` was derived with.
struct Attempt {
    result: VerifiedMatchResult,
    nonce_salt: FieldElement,
    commitments: PayloadCommitments,
}

/// The Proof of Embedding Similarity parameters of `proof_request`.
fn params_mut(proof_request: &mut ProofRequest) -> Result<&mut EmbeddingSimilarityParams> {
    let ProofType::EmbeddingSimilarity(params) = &mut proof_request.proof_type else {
        bail!("the fixture requests a Proof of Embedding Similarity");
    };
    Ok(params)
}

/// `proof_request` at `strictness`; the RP signature does not cover it.
fn with_strictness(proof_request: &ProofRequest, strictness: u8) -> Result<ProofRequest> {
    let mut request = proof_request.clone();
    params_mut(&mut request)?.strictness = strictness;
    Ok(request)
}

/// Sends the Authenticator's Flamingo request for `proof_request` to a fresh dev Verifier, on the
/// release's first pipeline offering the request's strictness, billing with `billing` if set.
async fn flamingo_call(
    fixture: &EmbeddingSimilarityFixture,
    proof_request: &mut ProofRequest,
    images: EmbeddingSimilarityImages,
    billing: Option<&FixtureBilling>,
    billing_nullifier: FieldElement,
) -> Result<Attempt> {
    let url = serve_verifier(billing).await?;
    let client = FlamingoVerifierClient::new(Config::dangerously_accept_dev_attestation(&url)?)?;
    let session = client.connect().await?;
    let release = session.assignment().release();
    let strictness = params_mut(proof_request)?.strictness;
    let credential = &fixture.credential.credential;
    let pipeline_id = flamingo_pipelines(release, credential.issuer_schema_id, strictness)
        .next()
        .ok_or_else(|| eyre!("the release offers no pipeline at strictness {strictness}"))?
        .pipeline_id;
    let attempt = flamingo_request(
        proof_request,
        credential,
        &fixture.binding,
        release,
        pipeline_id,
        images,
        billing_nullifier,
        now_secs(),
    )?;
    Ok(Attempt {
        result: session.request_match(&attempt.request).await?,
        nonce_salt: attempt.nonce_salt,
        commitments: attempt.commitments,
    })
}

/// The live capture label of the dev release's first pipeline.
const LABEL_LIVE_FRAME: &str = "live_frame";

/// Asserts that the Verifier rejected the request with `expected`.
fn assert_rejected(result: &VerifiedMatchResult, expected: VerifierErrorCode) {
    assert!(
        matches!(result, VerifiedMatchResult::VerifierError(code) if *code == expected),
        "expected {expected:?}, got {result:?}"
    );
}

/// What the Authenticator keeps of a successful match.
fn flamingo_result(
    Attempt {
        result,
        nonce_salt,
        commitments,
    }: Attempt,
) -> Result<FlamingoResult> {
    let VerifiedMatchResult::Success { verified, .. } = result else {
        bail!("expected a token, got {result:?}");
    };
    let VerifiedMatch {
        token,
        signing_key_attestation,
        verifier_key,
        ..
    } = *verified;
    Ok(FlamingoResult {
        token,
        verifier_key,
        signing_key_attestation: Bytes::from(signing_key_attestation),
        nonce_salt,
        commitments,
    })
}

/// Without a challenge (iDeepFace), the Verifier matches the Credential image with the live
/// capture and commits `0` for the challenge.
async fn token_without_challenge(
    fixture: &EmbeddingSimilarityFixture,
    images: EmbeddingSimilarityImages,
) -> Result<()> {
    let mut request = fixture.proof_request.clone();
    params_mut(&mut request)?.challenge_hash = None;
    let images = EmbeddingSimilarityImages {
        challenge: None,
        ..images
    };
    let token = flamingo_result(
        flamingo_call(fixture, &mut request, images, None, FieldElement::ZERO).await?,
    )?;
    assert_eq!(
        token.token.claims().entry_hashes,
        token.commitments.entry_hashes
    );
    // Committed roles in type order: credential_thumbnail, live_capture, challenge.
    let [credential, _, challenge, _] = token.token.claims().entry_hashes;
    assert_eq!(credential, image_hash(&fixture.credential_image));
    assert_eq!(
        challenge,
        FieldElement::ZERO,
        "the absent challenge commits 0"
    );
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after epoch")
        .as_secs()
}

// One test, since each fixture spawns anvil, containers and OPRF nodes.
#[tokio::test(flavor = "multi_thread")]
async fn wip202_proof_from_a_flamingo_token() -> Result<()> {
    let fixture = Box::pin(EmbeddingSimilarityFixture::spawn_billed(Arc::new(
        EmbeddedZkArtifacts.cached(),
    )))
    .await?;
    let billing = fixture
        .billing
        .as_ref()
        .ok_or_else(|| eyre!("the fixture bills the RP"))?;
    let images = EmbeddingSimilarityImages {
        credential_image: fixture.credential_image.clone(),
        live_capture: LabeledInput {
            label: LABEL_LIVE_FRAME.to_string(),
            data: b"live capture".to_vec(),
        },
        challenge: Some(fixture.challenge.clone()),
        evidence: Vec::new(),
    };
    let call = |strictness, billing, billing_nullifier| {
        let images = images.clone();
        let request = with_strictness(&fixture.proof_request, strictness);
        let fixture = &fixture;
        async move { flamingo_call(fixture, &mut request?, images, billing, billing_nullifier).await }
    };

    // The stub Engine rejects strictness 3, so no token is issued.
    let below = call(3, None, FieldElement::ZERO).await?.result;
    assert!(
        matches!(
            below,
            VerifiedMatchResult::EngineError {
                code: dev::DEV_ERROR_CODE,
                ..
            }
        ),
        "got {below:?}"
    );

    // A Verifier that bills nothing signs `billing_nullifier = 0`.
    let unbilled = flamingo_result(call(2, None, FieldElement::ZERO).await?)?;
    assert_eq!(
        unbilled.token.claims().billing_nullifier,
        FieldElement::ZERO
    );
    // The Verifier sees only the nonce derived from the RP's nonce and the attempt's salt.
    assert_ne!(unbilled.token.claims().nonce, fixture.proof_request.nonce);
    assert_eq!(
        unbilled.token.claims().pipeline_type,
        pipeline_type_hash(WIP202_TYPE)
    );
    assert_eq!(unbilled.token.claims().strictness, 2);
    let response = Box::pin(fixture.prove(&unbilled, None)).await?;

    // The proof binds the token's nonce to the RP's through the salt, so another salt fails.
    let mut wrong_salt = unbilled.clone();
    wrong_salt.nonce_salt = FieldElement::from(1u64);
    assert!(
        Box::pin(fixture.prove(&wrong_salt, None)).await.is_err(),
        "a proof with another salt"
    );

    // `flamingo_call` picks the release's first pipeline, the single live frame.
    let release = ReleaseManifest::from_jws(&manifest())?;
    let dev_engine = engine_config_hash(&release.release_hash(), 1);
    let policy = fixture.policy(DevKeyAttestation, [dev_engine].into());
    fixture
        .verify(&fixture.proof_request, &response, None, &policy)
        .await?;

    // The RP sent another challenge than the one the token compared.
    let mut other_challenge = fixture.proof_request.clone();
    params_mut(&mut other_challenge)?.challenge_hash = Some(image_hash(b"another frame"));
    let error = fixture
        .verify(&other_challenge, &response, None, &policy)
        .await
        .expect_err("another challenge");
    assert!(matches!(error, VerifyError::Proof(_)), "{error:?}");

    // The RP does not accept the dev release.
    let other_engine = fixture.policy(DevKeyAttestation, [FieldElement::from(1u64)].into());
    let error = fixture
        .verify(&fixture.proof_request, &response, None, &other_engine)
        .await
        .expect_err("another engine");
    assert!(
        matches!(error, VerifyError::EngineNotAccepted(hash) if hash == dev_engine),
        "{error:?}"
    );

    token_without_challenge(&fixture, images.clone()).await?;

    // A Verifier following the Billing Contract rejects the billed RP's request without a
    // registration (WIP-107 §4.7).
    let required = call(2, Some(billing), FieldElement::ZERO).await?.result;
    assert_rejected(&required, VerifierErrorCode::BillingNullifierRequired);
    let unregistered = call(2, Some(billing), FieldElement::from(1u64))
        .await?
        .result;
    assert_rejected(&unregistered, VerifierErrorCode::BillingUnregistered);

    // Once registered, it signs the registration's nullifier, and the proof binds it.
    let witness = Box::pin(fixture.register_billing()).await?;
    let billed = flamingo_result(call(2, Some(billing), witness.billing_nullifier).await?)?;
    assert_eq!(
        billed.token.claims().billing_nullifier,
        witness.billing_nullifier
    );
    let response = Box::pin(fixture.prove(&billed, Some(&witness))).await?;
    fixture
        .verify(&fixture.proof_request, &response, None, &policy)
        .await?;
    Ok(())
}
