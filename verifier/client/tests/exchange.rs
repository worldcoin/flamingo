//! Run the same encrypted exchange against the loopback verifier natively and in a worker.
#![cfg(feature = "dev")]

use std::time::Duration;

use flamingo_verifier_client::{
    Config, Error, FlamingoVerifierClient, PcrMeasurement, VerifiedMatchResult,
};
use flamingo_verifier_sealed_types::{Payload, Request, VerifierErrorCode};
use web_time::{SystemTime, UNIX_EPOCH};
use world_id_primitives::FieldElement;

#[cfg(not(target_arch = "wasm32"))]
#[path = "exchange/host.rs"]
mod host;

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen_test::wasm_bindgen_test]
async fn worker() {
    let (Some(base), Some(stalled)) = (
        option_env!("FLAMINGO_TEST_URL"),
        option_env!("FLAMINGO_STALLED_URL"),
    ) else {
        panic!("run the native browser test harness");
    };
    cases(base).await;
    browser_cases(base, stalled).await;
}

async fn cases(base: &str) {
    let run = |case| attempt(base, case);
    assert!(matches!(run("nitro").await, Err(Error::Channel(_))));
    assert!(matches!(
        run("release").await,
        Err(Error::ReleaseNotAttested)
    ));
    assert!(
        matches!(run("rejected").await, Err(Error::ApiFrame { code, allow_retry: false }) if code == "invalid_request")
    );
    assert!(matches!(run("binary").await, Err(Error::MalformedMessage)));
    assert!(matches!(run("closed").await, Err(Error::ConnectionClosed)));
    assert!(matches!(
        run("malformed").await,
        Err(Error::MalformedMessage)
    ));
    assert!(matches!(
        run("oversized").await,
        Err(Error::MalformedResult)
    ));
    assert!(matches!(run("tampered").await, Err(Error::Channel(_))));
    assert!(matches!(run("signing").await, Err(Error::Attestation(_))));
    for case in ["token", "claims"] {
        assert!(
            matches!(run(case).await, Err(Error::StatementInvalid)),
            "{case}"
        );
    }
    assert!(matches!(
        run("reassign").await,
        Err(Error::ReassignRequired)
    ));
    assert!(matches!(
        run("replay").await,
        Ok(VerifiedMatchResult::VerifierError(
            VerifierErrorCode::Replay
        ))
    ));
    for case in ["wait-assignment", "wait-match"] {
        assert!(matches!(run(case).await, Err(Error::Timeout)), "{case}");
    }

    let VerifiedMatchResult::Success { verified, .. } = run("success").await.unwrap() else {
        panic!("expected a verified token");
    };
    assert_eq!(verified.claims.nonce, FieldElement::from(42u64));
    assert_eq!(verified.claims.aud, FieldElement::from(7u64));
}

async fn attempt(base: &str, case: &str) -> Result<VerifiedMatchResult, Error> {
    let url = format!("{base}/{case}");
    let config = if case == "nitro" {
        let pins = (0..3).map(|i| PcrMeasurement::new(i, [0xab; 48])).collect();
        Config::new(&url, vec![pins])?
    } else {
        Config::dangerously_accept_dev_attestation(&url)?
    };
    let config = if case.starts_with("wait-") {
        config.with_request_timeout(Duration::from_millis(350))
    } else {
        config
    };
    let session = FlamingoVerifierClient::new(config)?.connect().await?;
    let release = session.assignment().release();
    assert!(release.pipeline(1).is_some());
    #[cfg(target_arch = "wasm32")]
    if case == "flood" {
        gloo_timers::future::TimeoutFuture::new(100).await;
    }
    let request = Request::new(
        7u64.into(),
        42u64.into(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300,
        FieldElement::ZERO,
        &Payload {
            pipeline_id: 1,
            strictness: 2,
            entries: vec![Some(vec![1]), Some(vec![2]), Some(vec![3])],
        },
        None,
    )
    .unwrap();
    session.request_match(&request).await
}

#[cfg(target_arch = "wasm32")]
async fn browser_cases(base: &str, stalled: &str) {
    use futures_util::future::{Either, select};
    use gloo_timers::future::TimeoutFuture;
    use std::pin::pin;

    for url in [
        "http://example.com",
        "https://example.com/?x=1",
        "https://user@example.com",
    ] {
        assert!(matches!(
            attempt(url, "invalid").await,
            Err(Error::InvalidConfig { .. })
        ));
    }
    assert!(matches!(
        attempt(base, "oversized-text").await,
        Err(Error::MalformedMessage)
    ));
    let config = Config::dangerously_accept_dev_attestation(&format!("{base}/drop")).unwrap();
    drop(
        FlamingoVerifierClient::new(config)
            .unwrap()
            .connect()
            .await
            .unwrap(),
    );
    assert!(matches!(
        attempt(base, "flood").await,
        Err(Error::ConnectionClosed)
    ));
    for case in ["cancel-assignment", "cancel-match"] {
        let pending = attempt(base, case);
        assert!(matches!(
            select(pin!(pending), TimeoutFuture::new(250)).await,
            Either::Right(_)
        ));
    }
    let cfg = Config::dangerously_accept_dev_attestation(stalled).unwrap();
    let mut json = serde_json::to_value(cfg).unwrap();
    json["connect_timeout_millis"] = 200.into();
    let client =
        FlamingoVerifierClient::new(Config::from_json(&json.to_string()).unwrap()).unwrap();
    assert!(matches!(client.connect().await, Err(Error::Timeout)));
    assert!(matches!(
        select(pin!(client.connect()), TimeoutFuture::new(50)).await,
        Either::Right(_)
    ));
    assert!(matches!(
        attempt(base, "success").await,
        Ok(VerifiedMatchResult::Success { .. })
    ));
}
