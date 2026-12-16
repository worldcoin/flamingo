//! Loopback verifier with unsigned dev documents and real channel and token keys.
use std::{
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use eddsa_babyjubjub::EdDSAPrivateKey;
use flamingo_verifier_api_types::{
    EnclaveAssignmentResponse, HostMessage, MAX_MATCH_BODY_BYTES, MAX_MATCH_PLAINTEXT_BYTES,
    MAX_MATCH_RESPONSE_BYTES,
};
use flamingo_verifier_sealed_types::{
    ByteBuf, CHANNEL_DOMAIN, FlamingoToken, ReleaseManifest, Request, Response, VerifierErrorCode,
    dev::DevAttestation, expected_claims, testing,
};
use futures_util::{SinkExt, StreamExt};
use pontifex::ChannelEnclave;
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{Error, Message, error::ProtocolError, handshake::server},
};

#[tokio::test]
async fn native() {
    serve(async |url| super::cases(&url).await).await;
}

#[tokio::test]
#[ignore = "requires wasm-bindgen-test-runner and a browser driver"]
async fn browser() {
    serve(async |url| {
        // A listening port that never answers the upgrade.
        let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_url = format!("http://{}", stalled.local_addr().unwrap());
        let status = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO"))
                .args([
                    "test",
                    "--locked",
                    "--target",
                    "wasm32-unknown-unknown",
                    "--features",
                    "dev",
                    "--test",
                    "exchange",
                ])
                .env(
                    "CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER",
                    "wasm-bindgen-test-runner",
                )
                .env("FLAMINGO_TEST_URL", url)
                .env("FLAMINGO_STALLED_URL", stalled_url)
                .status()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(status.success());
    })
    .await;
}

async fn serve(run: impl AsyncFnOnce(String)) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = run(format!("http://{}", listener.local_addr().unwrap()));
    tokio::pin!(client);
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            () = &mut client => break,
            incoming = listener.accept() => {
                let (stream, _) = incoming.unwrap();
                sessions.spawn(async move {
                    tokio::time::timeout(Duration::from_secs(10), respond(stream)).await.unwrap();
                });
            }
        }
    }
    assert!(!sessions.is_empty(), "the client must reach the verifier");
    while let Some(result) = sessions.join_next().await {
        result.unwrap();
    }
}

#[expect(
    clippy::result_large_err,
    reason = "tungstenite upgrade callback signature"
)]
async fn respond(stream: TcpStream) {
    let mut path = String::new();
    let mut ws = accept_hdr_async(stream, |request: &server::Request, response| {
        path = request.uri().path().to_owned();
        Ok(response)
    })
    .await
    .unwrap();
    let case = path
        .strip_prefix('/')
        .unwrap()
        .strip_suffix("/v1/matches")
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::text(r#"{"type":"assignment_request"}"#)
    );
    let enclave = ChannelEnclave::generate(CHANNEL_DOMAIN).unwrap();
    let manifest = testing::manifest(testing::TEST_ENGINE_HASH, 1);
    let release = ReleaseManifest::from_jws(&manifest).unwrap();
    let hash = if case == "release" {
        [0; 32]
    } else {
        release.release_hash()
    };
    let assignment = HostMessage::Assignment(EnclaveAssignmentResponse {
        public_key: STANDARD.encode(enclave.public_key()),
        attestation: STANDARD.encode(document(enclave.public_key_commitment(), Some(hash))),
        release_manifest: manifest,
    });
    let text = Message::text(serde_json::to_string(&assignment).unwrap());
    match case {
        "closed" => return ws.close(None).await.unwrap(),
        "binary" => ws
            .send(Message::binary(vec![0; MAX_MATCH_RESPONSE_BYTES + 1]))
            .await
            .unwrap(),
        "wait-assignment" | "cancel-assignment" => {}
        "nitro" | "release" | "drop" => ws.send(text).await.unwrap(),
        "rejected" => ws
            .send(Message::text(
                r#"{"allowRetry":false,"error":{"code":"invalid_request","message":"invalid"}}"#,
            ))
            .await
            .unwrap(),
        "oversized-text" => ws
            .send(Message::text("é".repeat(MAX_MATCH_BODY_BYTES / 2 + 1)))
            .await
            .unwrap(),
        "flood" => {
            for _ in 0..8 {
                ws.feed(text.clone()).await.unwrap();
            }
            ws.flush().await.unwrap();
        }
        _ => {
            ws.send(text).await.unwrap();
            let Message::Binary(bytes) = ws.next().await.unwrap().unwrap() else {
                panic!("expected one sealed request");
            };
            let (plaintext, sealer) = enclave.open(&bytes).unwrap();
            let request = Request::decode(&plaintext, MAX_MATCH_PLAINTEXT_BYTES as u64).unwrap();
            let reply = match case {
                "wait-match" | "cancel-match" => None,
                "malformed" => Some(Message::text("invalid")),
                "oversized" => Some(Message::binary(vec![0; MAX_MATCH_RESPONSE_BYTES + 1])),
                "reassign" => Some(Message::text(
                    r#"{"allowRetry":true,"error":{"code":"reassign_required","message":"stale"}}"#,
                )),
                _ => {
                    let response = result(case, &request, &release).encode_padded().unwrap();
                    let mut sealed = sealer.seal(&response).unwrap();
                    if case == "tampered" {
                        sealed[0] ^= 1;
                    }
                    Some(Message::binary(sealed))
                }
            };
            if let Some(frame) = reply {
                ws.send(frame).await.unwrap();
            }
        }
    }
    // In particular, no binary payload after a failed assignment, and no replay.
    match ws.next().await {
        Some(Ok(Message::Close(_))) => {}
        // Native connect drops the TCP stream if it cannot return a session.
        Some(Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake)))
            if matches!(
                case,
                "nitro" | "release" | "binary" | "rejected" | "wait-assignment"
            ) => {}
        _ => panic!("expected connection teardown for {case}"),
    }
}

fn result(case: &str, request: &Request, release: &ReleaseManifest) -> Response {
    if case == "replay" {
        return Response::VerifierError(VerifierErrorCode::Replay);
    }
    let mut claims =
        expected_claims(request, &request.payload().unwrap(), release, 1_783_446_000).unwrap();
    if case == "claims" {
        claims.nonce = 43u64.into();
    }
    let key = EdDSAPrivateKey::from_bytes([7; 32]);
    let public = key.public().to_compressed_bytes().unwrap();
    let signing_key_attestation = if case == "signing" {
        vec![0]
    } else {
        document(public, None)
    };
    let signer = if case == "token" {
        EdDSAPrivateKey::from_bytes([8; 32])
    } else {
        key
    };
    Response::Success {
        token: Box::new(FlamingoToken::sign(claims, &signer).unwrap()),
        signing_key_attestation,
        debug_report: None,
    }
}

fn document(key: [u8; 32], hash: Option<[u8; 32]>) -> Vec<u8> {
    DevAttestation {
        public_key: ByteBuf::from(key),
        user_data: hash.map(ByteBuf::from),
        timestamp_millis: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .try_into()
            .unwrap(),
    }
    .to_cbor()
    .unwrap()
}
