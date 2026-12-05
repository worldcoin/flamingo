//! The WebSocket session for the Flamingo Verifier host.
//!
//! A session performs exactly one exchange: the assignment request is answered with the
//! enclave's attested key, and then the match request is sealed to that key and sent as a
//! single binary frame. The socket and the verified assignment are held together, so a match
//! cannot be sent over a connection whose assignment was never verified.

use std::sync::Arc;
use std::time::Duration;

use flamingo_verifier_api_types::{
    ClientMessage, EnclaveAssignmentResponse, ErrorEnvelope, HostMessage, MAX_MATCH_BODY_BYTES,
    MAX_MATCH_RESPONSE_BYTES,
};
use flamingo_verifier_sealed_types::{ClaimsError, ReleaseManifest, Request, expected_claims};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{ClientRequestBuilder, Message};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
};
use url::Url;

use crate::client::{
    Attestations, VerifiedAssignment, VerifiedMatchResult, classify_envelope, ensure_claims_match,
    open_verified_match, verify_assignment,
};
use crate::config::Config;
use crate::error::Error;

/// The WebSocket the session owns, over plain TCP or TLS.
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// One verified exchange: a WebSocket bound to the enclave assignment delivered on it.
///
/// Created by [`crate::FlamingoVerifierClient::connect`].
#[derive(Debug)]
pub struct FlamingoVerifierSession {
    socket: Socket,
    assignment: VerifiedAssignment,
    attestations: Attestations,
    request_timeout: Duration,
    max_response_slots: usize,
}

impl FlamingoVerifierSession {
    /// The verified assignment delivered on this session's socket.
    #[must_use]
    pub const fn assignment(&self) -> &VerifiedAssignment {
        &self.assignment
    }

    /// Seals `request` to this session's verified enclave key, sends it as the one binary match
    /// frame, and returns the verified result or the sealed rejection.
    ///
    /// Consumes the session: one socket carries exactly one match, and it is closed after the
    /// exchange, including on failure.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if the request is malformed or does not fit the attested release,
    /// sealing or transport fails, the host answers with an error envelope, the response is
    /// oversized, or the result or its claims do not verify.
    pub async fn request_match(mut self, request: &Request) -> Result<VerifiedMatchResult, Error> {
        let result = exchange_match(
            &mut self.socket,
            self.assignment.consumer(),
            self.assignment.release(),
            self.max_response_slots,
            request,
            &self.attestations,
            self.request_timeout,
        )
        .await;

        let _ = tokio::time::timeout(self.request_timeout, self.socket.close(None)).await;

        result
    }
}

/// Creates the WebSocket upgrade request.
pub fn build_request(config: &Config) -> Result<ClientRequestBuilder, Error> {
    let url = websocket_url(config.host_url())?;
    let uri = url
        .as_str()
        .parse::<tokio_tungstenite::tungstenite::http::Uri>()
        .map_err(|error| Error::WebSocket(error.into()))?;
    Ok(ClientRequestBuilder::new(uri))
}

/// Opens the WebSocket and verifies the assignment the host delivers on it.
pub async fn connect(
    config: &Config,
    attestations: Attestations,
    request: ClientRequestBuilder,
) -> Result<FlamingoVerifierSession, Error> {
    let socket_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MATCH_BODY_BYTES))
        .max_frame_size(Some(MAX_MATCH_BODY_BYTES));
    let (mut socket, _response) = tokio::time::timeout(
        config.connect_timeout(),
        connect_async_tls_with_config(request, Some(socket_config), false, Some(tls_connector()?)),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|error| match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => response
            .body()
            .as_deref()
            .and_then(|body| serde_json::from_slice::<ErrorEnvelope>(body).ok())
            .map_or_else(
                || Error::WebSocket(tokio_tungstenite::tungstenite::Error::Http(response)),
                |envelope| classify_envelope(&envelope),
            ),
        other => Error::WebSocket(other),
    })?;

    let assignment =
        request_assignment(&mut socket, &attestations, config.request_timeout()).await?;

    Ok(FlamingoVerifierSession {
        socket,
        assignment,
        attestations,
        request_timeout: config.request_timeout(),
        max_response_slots: config.max_response_slots(),
    })
}

/// The TLS connector for `wss` hosts, trusting the webpki roots.
///
/// The crypto provider is chosen explicitly: rustls otherwise panics when no provider, or more
/// than one, is enabled through crate features across the dependency graph.
fn tls_connector() -> Result<Connector, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| Error::WebSocket(tokio_tungstenite::tungstenite::Error::Tls(error.into())))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Connector::Rustls(Arc::new(config)))
}

/// Maps the configured HTTP base URL onto its WebSocket endpoint.
fn websocket_url(host: &Url) -> Result<Url, Error> {
    let mut url = host.clone();
    let mapped = match host.scheme() {
        "http" => url.set_scheme("ws"),
        "https" => url.set_scheme("wss"),
        _ => {
            return Err(Error::InvalidConfig {
                attribute: "host_url".to_owned(),
                reason: "the base URL scheme must be http or https to map to a WebSocket"
                    .to_owned(),
            });
        }
    };
    mapped.map_err(|()| Error::InvalidConfig {
        attribute: "host_url".to_owned(),
        reason: "the base URL scheme could not be mapped to a WebSocket".to_owned(),
    })?;
    url.set_path(&format!("{}/v1/matches", host.path().trim_end_matches('/')));

    Ok(url)
}

/// Sends the assignment request and returns the verified assignment.
async fn request_assignment(
    socket: &mut Socket,
    attestations: &Attestations,
    request_timeout: Duration,
) -> Result<VerifiedAssignment, Error> {
    // One absolute deadline bounds the whole phase: ignored pings and the send do not extend it.
    let deadline = Instant::now() + request_timeout;
    let request = serde_json::to_string(&ClientMessage::AssignmentRequest)
        .map_err(|_| Error::MalformedMessage)?;
    send_message(socket, Message::Text(request.into()), deadline).await?;

    loop {
        match read_message(socket, deadline).await? {
            Message::Text(text) => {
                let response = decode_assignment(text.as_str())?;
                return verify_assignment(attestations, &response);
            }
            Message::Binary(_) => return Err(Error::MalformedMessage),
            Message::Close(_) => return Err(Error::ConnectionClosed),
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }
}

/// Seals the request, sends the one binary frame, and verifies the one binary response.
async fn exchange_match(
    socket: &mut Socket,
    consumer: &pontifex::ChannelConsumer,
    release: &ReleaseManifest,
    max_response_slots: usize,
    request: &Request,
    attestations: &Attestations,
    request_timeout: Duration,
) -> Result<VerifiedMatchResult, Error> {
    // Checks the bounds, the release, its timing budget and the AAT before any biometric data
    // leaves the device.
    let payload = request.payload().map_err(|_| Error::MalformedRequest)?;
    if release
        .pipeline(payload.pipeline_id)
        .is_some_and(|pipeline| pipeline.response_slots.0.len() > max_response_slots)
    {
        return Err(Error::TooManyResponseSlots);
    }
    let expected =
        expected_claims(request, &payload, release, unix_now()).map_err(|error| match error {
            ClaimsError::Fit(_) => Error::ReleaseUnavailable,
            ClaimsError::Aat(_) => Error::MalformedRequest,
        })?;
    drop(payload);
    let plaintext = zeroize::Zeroizing::new(request.encode());
    let (sealed, opener) = consumer
        .seal_to_enclave(&plaintext)
        .map_err(Error::Channel)?;
    if sealed.len() > MAX_MATCH_BODY_BYTES {
        return Err(Error::MalformedResult);
    }

    // One absolute deadline bounds the whole phase: ignored pings and the send do not extend it.
    let deadline = Instant::now() + request_timeout;
    send_message(socket, Message::Binary(sealed.into()), deadline).await?;

    loop {
        match read_message(socket, deadline).await? {
            Message::Binary(ciphertext) => {
                if ciphertext.len() > MAX_MATCH_RESPONSE_BYTES {
                    return Err(Error::MalformedResult);
                }
                let result = open_verified_match(attestations, &ciphertext, opener)?;
                ensure_claims_match(&expected, request.billing_nullifier, &result)?;
                return Ok(result);
            }
            Message::Text(text) => return Err(error_from_text(text.as_str())),
            Message::Close(_) => return Err(Error::ConnectionClosed),
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }
}

/// The device's time, in Unix seconds, for checking the AAT before sending.
fn unix_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u32::try_from(elapsed.as_secs()).ok())
        .unwrap_or(u32::MAX)
}

/// Parses the host's assignment text frame, or returns the error envelope it carries.
fn decode_assignment(text: &str) -> Result<EnclaveAssignmentResponse, Error> {
    if let Ok(HostMessage::Assignment(response)) = serde_json::from_str::<HostMessage>(text) {
        return Ok(response);
    }

    Err(error_from_text(text))
}

/// Reads a host text frame as an error envelope, falling back to a malformed-message error.
fn error_from_text(text: &str) -> Error {
    serde_json::from_str::<ErrorEnvelope>(text).map_or(Error::MalformedMessage, |envelope| {
        classify_envelope(&envelope)
    })
}

/// Reads the next frame, bounded by the phase's absolute deadline.
async fn read_message(socket: &mut Socket, deadline: Instant) -> Result<Message, Error> {
    match tokio::time::timeout_at(deadline, socket.next()).await {
        Err(_) => Err(Error::Timeout),
        Ok(None) => Err(Error::ConnectionClosed),
        Ok(Some(Err(error))) => Err(Error::WebSocket(error)),
        Ok(Some(Ok(message))) => Ok(message),
    }
}

/// Sends a frame, bounded by the phase's absolute deadline.
async fn send_message(
    socket: &mut Socket,
    message: Message,
    deadline: Instant,
) -> Result<(), Error> {
    match tokio::time::timeout_at(deadline, socket.send(message)).await {
        Err(_) => Err(Error::Timeout),
        Ok(Err(error)) => Err(Error::WebSocket(error)),
        Ok(Ok(())) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;

    use flamingo_verifier_api_types::MAX_MATCH_RESPONSE_BYTES;
    use flamingo_verifier_sealed_types::{
        CHANNEL_DOMAIN, FlamingoToken, Payload, ReleaseManifest, Request, Response,
        VerifierErrorCode, expected_claims, testing,
    };
    use futures_util::{SinkExt, StreamExt};
    use pontifex::attestation::PcrConfig;
    use pontifex::{ChannelConsumer, ChannelEnclave};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::{WebSocketStream, accept_async, connect_async};
    use world_id_primitives::FieldElement;

    use super::{Socket, exchange_match, websocket_url};
    use crate::VerifiedMatchResult;
    use crate::error::Error;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn verifier() -> super::Attestations {
        super::Attestations::Nitro(pontifex::attestation::Verifier::new(
            vec![PcrConfig::new([0xab; 48])],
            Duration::from_mins(1),
        ))
    }

    /// The client's default slot budget; the test manifest lists 4 slots.
    const MAX_SLOTS: usize = 8;

    fn release() -> ReleaseManifest {
        ReleaseManifest::from_jws(&testing::manifest(testing::TEST_ENGINE_HASH, 1))
            .expect("a valid manifest")
    }

    fn payload() -> Payload {
        Payload {
            pipeline_id: 1,
            strictness: 2,
            entries: vec![
                Some(b"thumbnail".to_vec()),
                Some(b"live".to_vec()),
                Some(b"challenge".to_vec()),
            ],
        }
    }

    fn request_with(payload: &Payload) -> Request {
        Request::new(
            0u64.into(),
            42u64.into(),
            u64::from(super::unix_now()) + 300,
            FieldElement::ZERO,
            payload,
            None,
        )
        .expect("a valid request")
    }

    fn request() -> Request {
        request_with(&payload())
    }

    fn consumer_for(enclave: &ChannelEnclave) -> ChannelConsumer {
        ChannelConsumer::from_unverified_public_key(CHANNEL_DOMAIN, &enclave.public_key())
            .expect("valid key")
    }

    /// Answers the client's binary frame with whatever `handler` sends back.
    async fn connect_to_stub<F, Fut>(handler: F) -> Socket
    where
        F: FnOnce(WebSocketStream<TcpStream>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("should bind an ephemeral port");
        let address = listener
            .local_addr()
            .expect("listener should have an address");

        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("should accept");
            let socket = accept_async(stream).await.expect("should upgrade");
            handler(socket).await;
        });

        let (client, _) = connect_async(format!("ws://{address}"))
            .await
            .expect("client should upgrade");
        client
    }

    /// Reads one binary request frame and returns the responder sealed to the enclave.
    async fn open_request(socket: &mut WebSocketStream<TcpStream>) -> Arc<ChannelEnclave> {
        let request = socket
            .next()
            .await
            .expect("a frame")
            .expect("a valid frame");
        let Message::Binary(_) = request else {
            panic!("expected a binary match frame");
        };
        Arc::new(ChannelEnclave::generate(CHANNEL_DOMAIN).expect("channel key"))
    }

    fn responder() -> Arc<ChannelEnclave> {
        Arc::new(ChannelEnclave::generate(CHANNEL_DOMAIN).expect("channel key"))
    }

    fn engine_error() -> Response {
        Response::EngineError {
            code: testing::TEST_ERROR_CODE,
            debug_report: Some(b"{\"diagnostic\":1}".to_vec()),
        }
    }

    async fn rejection_round_trip(
        answer: Response,
        foreign_reply: bool,
    ) -> Result<VerifiedMatchResult, Error> {
        let responder = responder();
        let server = Arc::clone(&responder);

        let mut socket = connect_to_stub(move |mut socket| async move {
            let request = socket
                .next()
                .await
                .expect("a frame")
                .expect("a valid frame");
            let Message::Binary(ciphertext) = request else {
                panic!("expected a binary match frame");
            };
            let (_, own_sealer) = server.open(&ciphertext).expect("opens its own request");
            let sealer = if foreign_reply {
                let stranger = consumer_for(&server);
                let (other, _) = stranger.seal_to_enclave(b"unrelated").expect("seal");
                server.open(&other).expect("opens its own").1
            } else {
                own_sealer
            };
            let encoded = answer.encode_padded().expect("fits the envelope");
            socket
                .send(Message::Binary(sealer.seal(&encoded).unwrap().into()))
                .await
                .expect("should send");
        })
        .await;

        exchange_match(
            &mut socket,
            &consumer_for(&responder),
            &release(),
            MAX_SLOTS,
            &request(),
            &verifier(),
            TIMEOUT,
        )
        .await
    }

    #[tokio::test]
    async fn sealed_errors_round_trip_over_the_socket() {
        let result = rejection_round_trip(engine_error(), false)
            .await
            .expect("an engine error is a normal return");
        assert_eq!(
            result,
            VerifiedMatchResult::EngineError {
                code: testing::TEST_ERROR_CODE,
                debug_report: Some(b"{\"diagnostic\":1}".to_vec()),
            }
        );
        assert!(!format!("{result:?}").contains("diagnostic"));

        let result =
            rejection_round_trip(Response::VerifierError(VerifierErrorCode::Replay), false)
                .await
                .expect("a verifier error is a normal return");
        assert_eq!(
            result,
            VerifiedMatchResult::VerifierError(VerifierErrorCode::Replay)
        );
    }

    #[tokio::test]
    async fn a_reply_from_another_exchange_cannot_be_opened() {
        let error = rejection_round_trip(engine_error(), true)
            .await
            .expect_err("a reply sealed on another exchange must not open");

        assert!(matches!(error, Error::Channel(_)), "got {error:?}");
    }

    #[tokio::test]
    async fn a_ping_storm_does_not_extend_the_phase_deadline() {
        let mut socket = connect_to_stub(|mut socket| async move {
            let _ = open_request(&mut socket).await;
            let ping = Message::Ping(Vec::new().into());
            // Keeps pinging well past the client's deadline: a per-read timeout would be reset
            // by each frame and never elapse.
            for _ in 0..500 {
                if socket.send(ping.clone()).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;

        let started = std::time::Instant::now();
        let error = exchange_match(
            &mut socket,
            &consumer_for(&responder()),
            &release(),
            MAX_SLOTS,
            &request(),
            &verifier(),
            Duration::from_millis(100),
        )
        .await
        .expect_err("a stream of pings must not keep the phase alive");

        assert!(matches!(error, Error::Timeout), "got {error:?}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the deadline was restarted by pings"
        );
    }

    #[tokio::test]
    async fn an_oversized_binary_response_is_rejected() {
        let mut socket = connect_to_stub(|mut socket| async move {
            let _ = open_request(&mut socket).await;
            let oversized = vec![0u8; MAX_MATCH_RESPONSE_BYTES + 1];
            socket
                .send(Message::Binary(oversized.into()))
                .await
                .expect("should send");
        })
        .await;

        let error = exchange_match(
            &mut socket,
            &consumer_for(&responder()),
            &release(),
            MAX_SLOTS,
            &request(),
            &verifier(),
            TIMEOUT,
        )
        .await
        .expect_err("an oversized response must be rejected");

        assert!(matches!(error, Error::MalformedResult), "got {error:?}");
    }

    #[tokio::test]
    async fn a_request_the_release_does_not_support_is_never_sent() {
        let mut unknown_pipeline = payload();
        unknown_pipeline.pipeline_id = 9;
        let mut unknown_level = payload();
        unknown_level.strictness = 4;
        // Pipeline 3 has four inputs.
        let mut misfit = payload();
        misfit.pipeline_id = 3;
        for payload in [unknown_pipeline, unknown_level, misfit] {
            let mut socket = connect_to_stub(|_| async {}).await;
            let error = exchange_match(
                &mut socket,
                &consumer_for(&responder()),
                &release(),
                MAX_SLOTS,
                &request_with(&payload),
                &verifier(),
                TIMEOUT,
            )
            .await
            .expect_err("an unsupported request must be rejected");
            assert!(matches!(error, Error::ReleaseUnavailable), "got {error:?}");
        }
    }

    #[tokio::test]
    async fn a_pipeline_above_the_slot_budget_is_never_sent() {
        // The test manifest lists 4 slots per pipeline.
        let mut socket = connect_to_stub(|_| async {}).await;
        let error = exchange_match(
            &mut socket,
            &consumer_for(&responder()),
            &release(),
            3,
            &request(),
            &verifier(),
            TIMEOUT,
        )
        .await
        .expect_err("a pipeline with too many slots must be rejected");
        assert!(
            matches!(error, Error::TooManyResponseSlots),
            "got {error:?}"
        );
    }

    #[tokio::test]
    async fn an_empty_binary_response_is_rejected() {
        let mut socket = connect_to_stub(|mut socket| async move {
            let _ = open_request(&mut socket).await;
            socket
                .send(Message::Binary(Vec::new().into()))
                .await
                .expect("should send");
        })
        .await;

        let error = exchange_match(
            &mut socket,
            &consumer_for(&responder()),
            &release(),
            MAX_SLOTS,
            &request(),
            &verifier(),
            TIMEOUT,
        )
        .await
        .expect_err("an empty response must be rejected");

        assert!(matches!(error, Error::Channel(_)), "got {error:?}");
    }

    #[tokio::test]
    async fn an_error_envelope_before_the_result_surfaces() {
        let mut socket = connect_to_stub(|mut socket| async move {
            let _ = open_request(&mut socket).await;
            let envelope =
                r#"{"allowRetry":true,"error":{"code":"reassign_required","message":"stale"}}"#;
            socket
                .send(Message::Text(envelope.into()))
                .await
                .expect("should send");
        })
        .await;

        let error = exchange_match(
            &mut socket,
            &consumer_for(&responder()),
            &release(),
            MAX_SLOTS,
            &request(),
            &verifier(),
            TIMEOUT,
        )
        .await
        .expect_err("an envelope is an error");

        assert!(matches!(error, Error::ReassignRequired), "got {error:?}");
    }

    #[tokio::test]
    async fn unexpected_text_before_the_result_is_rejected() {
        let mut socket = connect_to_stub(|mut socket| async move {
            let _ = open_request(&mut socket).await;
            socket
                .send(Message::Text("not json".into()))
                .await
                .expect("should send");
        })
        .await;

        let error = exchange_match(
            &mut socket,
            &consumer_for(&responder()),
            &release(),
            MAX_SLOTS,
            &request(),
            &verifier(),
            TIMEOUT,
        )
        .await
        .expect_err("stray text must be rejected");

        assert!(matches!(error, Error::MalformedMessage), "got {error:?}");
    }

    #[tokio::test]
    async fn a_statement_whose_attestation_does_not_verify_is_rejected_over_the_socket() {
        let responder = responder();
        let claimed = request();
        let claims = expected_claims(
            &claimed,
            &claimed.payload().unwrap(),
            &release(),
            1_783_446_000,
        )
        .unwrap();
        let key = eddsa_babyjubjub::EdDSAPrivateKey::from_bytes([7; 32]);
        let answer = Response::Success {
            token: Box::new(FlamingoToken::sign(claims, &key).unwrap()),
            signing_key_attestation: b"not a COSE attestation document".to_vec(),
            debug_report: None,
        };
        let server = Arc::clone(&responder);

        let mut socket = connect_to_stub(move |mut socket| async move {
            let request = socket
                .next()
                .await
                .expect("a frame")
                .expect("a valid frame");
            let Message::Binary(ciphertext) = request else {
                panic!("expected a binary match frame");
            };
            let (_, sealer) = server.open(&ciphertext).expect("opens its own request");
            let encoded = answer.encode_padded().expect("fits the envelope");
            socket
                .send(Message::Binary(sealer.seal(&encoded).unwrap().into()))
                .await
                .expect("should send");
        })
        .await;

        let error = exchange_match(
            &mut socket,
            &consumer_for(&responder),
            &release(),
            MAX_SLOTS,
            &request(),
            &verifier(),
            TIMEOUT,
        )
        .await
        .expect_err("an unverifiable attestation must not yield a statement");

        assert!(matches!(error, Error::Attestation(_)), "got {error:?}");
    }

    #[test]
    fn base_urls_map_onto_the_matches_endpoint() {
        let secure = websocket_url(&url::Url::parse("https://verifier.example.com").unwrap())
            .expect("https should map");
        assert_eq!(secure.as_str(), "wss://verifier.example.com/v1/matches");

        let plain = websocket_url(&url::Url::parse("http://127.0.0.1:8080").unwrap())
            .expect("http should map");
        assert_eq!(plain.as_str(), "ws://127.0.0.1:8080/v1/matches");

        let prefixed =
            websocket_url(&url::Url::parse("https://verifier.example.com/verifier/").unwrap())
                .expect("a prefixed base URL should map");
        assert_eq!(
            prefixed.as_str(),
            "wss://verifier.example.com/verifier/v1/matches"
        );
    }

    #[test]
    fn a_non_http_base_url_scheme_is_rejected() {
        let error = websocket_url(&url::Url::parse("ftp://verifier.example.com").unwrap())
            .expect_err("a non-http scheme has no WebSocket mapping");

        assert!(
            matches!(error, Error::InvalidConfig { .. }),
            "got {error:?}"
        );
    }
}
