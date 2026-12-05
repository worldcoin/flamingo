use std::{future::Future, time::Duration};

use flamingo_engine_interface::{
    self as interface, CodecError, ErrorCode, MAX_READY_BYTES, MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
};
use tabernaculum::{ConnectionConfig, ConnectionError, PoolError};

/// Every worker serves one request, so every request carries the same ID.
const REQUEST_ID: u64 = 1;

/// The worker connection for the engine interface's limits; `request_timeout` bounds one
/// exchange.
#[must_use]
pub fn connection(request_timeout: Duration) -> ConnectionConfig {
    ConnectionConfig {
        request_timeout,
        max_ready_bytes: MAX_READY_BYTES,
        max_request_bytes: MAX_REQUEST_BYTES,
        max_response_bytes: MAX_RESPONSE_BYTES,
        ..ConnectionConfig::default()
    }
}

/// Accepts only this protocol version's readiness frame, for `tabernaculum::PoolConfig::ready`.
#[must_use]
pub fn accepts_ready(frame: &[u8]) -> bool {
    interface::decode_ready(frame)
}

/// One request to a fresh worker that is killed afterwards; a response `accept` rejects counts
/// as a worker failure.
pub trait Exchange: Send + Sync + 'static {
    /// Sends `request` and returns the response `accept` took.
    fn exchange(
        &self,
        request: Vec<u8>,
        accept: fn(&[u8]) -> bool,
    ) -> impl Future<Output = Result<Vec<u8>, PoolError>> + Send;

    /// Whether a worker can take a request soon; `false` while workers keep failing and none is
    /// idle.
    fn is_ready(&self) -> bool {
        true
    }

    /// Whether a worker is idle, so an exchange starts without waiting for one to launch.
    fn has_idle(&self) -> bool {
        true
    }
}

#[cfg(target_os = "linux")]
impl Exchange for tabernaculum::OneShotPool {
    fn exchange(
        &self,
        request: Vec<u8>,
        accept: fn(&[u8]) -> bool,
    ) -> impl Future<Output = Result<Vec<u8>, PoolError>> + Send {
        self.exchange_checked(request, accept)
    }

    fn is_ready(&self) -> bool {
        let status = self.status();
        status.recent_failures == 0 || status.idle > 0
    }

    fn has_idle(&self) -> bool {
        self.status().idle > 0
    }
}

/// Runs WIP-201 payloads on the sandboxed Engine.
pub struct EngineClient<P> {
    pool: P,
}

impl<P: Exchange> EngineClient<P> {
    /// Wraps a pool whose workers announced [`accepts_ready`] frames.
    pub const fn new(pool: P) -> Self {
        Self { pool }
    }

    /// Whether the pool can serve requests, as [`Exchange::is_ready`].
    pub fn is_ready(&self) -> bool {
        self.pool.is_ready()
    }

    /// Whether a worker is idle, as [`Exchange::has_idle`].
    pub fn has_idle(&self) -> bool {
        self.pool.has_idle()
    }

    /// Forwards `payload` unchanged and returns the Engine's verdict.
    ///
    /// # Cancel safety
    /// As the pool's exchange: dropping the future kills the worker.
    ///
    /// # Errors
    /// Returns an [`EngineFailure`] for a request the Engine did not answer with a verdict.
    #[tracing::instrument(skip_all, fields(dependency = "biometric_worker"))]
    pub async fn evaluate(&self, payload: &[u8]) -> Result<Outcome, EngineFailure> {
        let result = self.run(payload).await;
        if let Err(failure) = &result {
            tracing::warn!(
                dependency = "biometric_worker",
                failure_class = failure.class(),
                "engine request failed"
            );
        }
        result
    }

    async fn run(&self, payload: &[u8]) -> Result<Outcome, EngineFailure> {
        let request = interface::encode_request(REQUEST_ID, payload)
            .map_err(|_| EngineFailure::InvalidRequest)?;
        let response = self
            .pool
            .exchange(request, accepts_response)
            .await
            .map_err(EngineFailure::from)?;
        let response = decode(&response).map_err(|_| EngineFailure::Worker)?;
        let verdict = match response.verdict {
            interface::Verdict::Pass => Verdict::Pass,
            interface::Verdict::Error(code) => Verdict::Error(code),
            interface::Verdict::Fault => return Err(EngineFailure::Fault),
        };
        Ok(Outcome {
            verdict,
            debug_report: response.debug_report,
        })
    }
}

/// A well-formed response to this client's request; a Fault is one too.
fn accepts_response(bytes: &[u8]) -> bool {
    decode(bytes).is_ok()
}

fn decode(bytes: &[u8]) -> Result<interface::Response, CodecError> {
    interface::decode_response(bytes).and_then(|response| {
        if response.request_id == REQUEST_ID {
            Ok(response)
        } else {
            Err(CodecError::Malformed)
        }
    })
}

/// The Engine's non-terminal verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The pipeline passed.
    Pass,
    /// The pipeline did not pass, with the Engine's code.
    Error(ErrorCode),
}

/// A verdict and the Engine's optional report. Debug hides the report.
#[derive(Clone, PartialEq, Eq)]
pub struct Outcome {
    /// What the Engine decided.
    pub verdict: Verdict,
    /// Opaque Engine-defined bytes (WIP-201 §4.4.6).
    pub debug_report: Option<Vec<u8>>,
}

impl std::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outcome")
            .field("verdict", &self.verdict)
            .field("report_bytes", &self.debug_report.as_ref().map(Vec::len))
            .finish()
    }
}

/// A request the Engine did not answer with a verdict. Only [`EngineFailure::InvalidRequest`]
/// and [`EngineFailure::Unavailable`] mean no worker ran it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EngineFailure {
    /// The payload is empty or over the interface's limit; nothing was sent.
    #[error("engine request rejected before sending")]
    InvalidRequest,
    /// The Engine answered `Fault`.
    #[error("engine fault")]
    Fault,
    /// The worker crashed or broke the protocol.
    #[error("engine worker failed")]
    Worker,
    /// The worker did not answer within the connection's request timeout.
    #[error("engine worker timed out")]
    Timeout,
    /// The pool serves no requests: shut down, crash-looping or without its launcher.
    #[error("engine pool unavailable")]
    Unavailable,
}

impl EngineFailure {
    /// A payload-free label for logs.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Fault => "fault",
            Self::Worker => "worker",
            Self::Timeout => "timeout",
            Self::Unavailable => "unavailable",
        }
    }
}

impl From<PoolError> for EngineFailure {
    fn from(error: PoolError) -> Self {
        match error {
            PoolError::Request(_) => Self::InvalidRequest,
            PoolError::Worker(ConnectionError::RequestTimeout) => Self::Timeout,
            PoolError::Worker(_) => Self::Worker,
            _ => Self::Unavailable,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use flamingo_engine_interface::{MAX_PAYLOAD_BYTES, Response};

    use super::*;

    /// Records the request and answers with `reply`, applying `accept` as the pool does.
    struct Fake {
        reply: Result<Vec<u8>, PoolError>,
        requests: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Exchange for Fake {
        async fn exchange(
            &self,
            request: Vec<u8>,
            accept: fn(&[u8]) -> bool,
        ) -> Result<Vec<u8>, PoolError> {
            self.requests.lock().unwrap().push(request);
            let response = self.reply.clone()?;
            if accept(&response) {
                Ok(response)
            } else {
                Err(PoolError::Worker(ConnectionError::Protocol))
            }
        }
    }

    type Requests = Arc<Mutex<Vec<Vec<u8>>>>;

    fn client(reply: Result<Vec<u8>, PoolError>) -> (EngineClient<Fake>, Requests) {
        let requests = Arc::default();
        (
            EngineClient::new(Fake {
                reply,
                requests: Arc::clone(&requests),
            }),
            requests,
        )
    }

    fn response(request_id: u64, verdict: interface::Verdict, report: Option<&[u8]>) -> Vec<u8> {
        interface::encode_response(&Response {
            request_id,
            verdict,
            debug_report: report.map(<[u8]>::to_vec),
        })
        .unwrap()
    }

    fn code(code: u16) -> ErrorCode {
        ErrorCode::new(code).unwrap()
    }

    #[tokio::test]
    async fn forwards_the_payload_byte_for_byte() {
        let (client, requests) = client(Ok(response(1, interface::Verdict::Pass, None)));
        let payload = b"canonical WIP-201 payload";
        client.evaluate(payload).await.unwrap();
        let requests = requests.lock().unwrap();
        assert_eq!(
            interface::decode_request(&requests[0]).unwrap(),
            (REQUEST_ID, &payload[..])
        );
    }

    #[tokio::test]
    async fn pass_and_error_verdicts_carry_their_reports() {
        for (verdict, expected) in [
            (interface::Verdict::Pass, Verdict::Pass),
            (
                interface::Verdict::Error(code(0x0102)),
                Verdict::Error(code(0x0102)),
            ),
        ] {
            for report in [None, Some(&b"report"[..])] {
                let (client, _) = client(Ok(response(1, verdict, report)));
                assert_eq!(
                    client.evaluate(b"payload").await,
                    Ok(Outcome {
                        verdict: expected,
                        debug_report: report.map(<[u8]>::to_vec),
                    })
                );
            }
        }
    }

    #[tokio::test]
    async fn a_fault_is_accepted_by_the_pool_and_terminal_here() {
        let (client, _) = client(Ok(response(1, interface::Verdict::Fault, Some(b"x"))));
        assert_eq!(client.evaluate(b"payload").await, Err(EngineFailure::Fault));
    }

    #[tokio::test]
    async fn a_wrong_id_or_malformed_response_is_a_worker_failure() {
        for reply in [response(2, interface::Verdict::Pass, None), vec![0xff]] {
            let (client, _) = client(Ok(reply));
            assert_eq!(
                client.evaluate(b"payload").await,
                Err(EngineFailure::Worker)
            );
        }
    }

    #[tokio::test]
    async fn pool_errors_map_to_failures() {
        for (error, expected) in [
            (
                PoolError::Worker(ConnectionError::Protocol),
                EngineFailure::Worker,
            ),
            (
                PoolError::Worker(ConnectionError::RequestTimeout),
                EngineFailure::Timeout,
            ),
            (
                PoolError::Request(ConnectionError::InvalidRequest),
                EngineFailure::InvalidRequest,
            ),
            (PoolError::ShutDown, EngineFailure::Unavailable),
            (
                PoolError::CrashLoop { failures: 6 },
                EngineFailure::Unavailable,
            ),
        ] {
            let (client, _) = client(Err(error));
            assert_eq!(client.evaluate(b"payload").await, Err(expected));
        }
    }

    #[tokio::test]
    async fn an_empty_or_oversized_payload_is_never_sent() {
        for payload in [Vec::new(), vec![0; MAX_PAYLOAD_BYTES + 1]] {
            let (client, requests) = client(Ok(response(1, interface::Verdict::Pass, None)));
            assert_eq!(
                client.evaluate(&payload).await,
                Err(EngineFailure::InvalidRequest)
            );
            assert!(requests.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn the_connection_takes_the_interface_limits() {
        let connection = connection(Duration::from_secs(16));
        connection.validate().unwrap();
        assert_eq!(connection.request_timeout, Duration::from_secs(16));
        assert_eq!(connection.max_ready_bytes, MAX_READY_BYTES);
        assert_eq!(connection.max_request_bytes, MAX_REQUEST_BYTES);
        assert_eq!(connection.max_response_bytes, MAX_RESPONSE_BYTES);
    }

    // Every payload the host admits fits a worker request.
    const _: () =
        assert!(MAX_REQUEST_BYTES >= 8 + flamingo_verifier_api_types::MAX_MATCH_PLAINTEXT_BYTES);

    #[test]
    fn readiness_requires_this_protocol_version() {
        assert!(accepts_ready(&interface::encode_ready()));
        assert!(!accepts_ready(b"ready"));
    }

    #[test]
    fn debug_hides_the_report() {
        let outcome = Outcome {
            verdict: Verdict::Pass,
            debug_report: Some(b"private biometric report".to_vec()),
        };
        assert!(!format!("{outcome:?}").contains("private"));
    }
}
