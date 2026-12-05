//! The Engine boundary: one WIP-201 payload in, the Engine's verdict out, by a deadline.

use std::time::Duration;

use async_trait::async_trait;
use flamingo_verifier_sandbox_client::{EngineClient, EngineFailure, Exchange};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout_at},
};

pub use flamingo_verifier_sandbox_client::{ErrorCode, Outcome, Verdict};

/// The latest response slot a release may list. A worker that outlives it is killed, so an
/// Engine never holds a worker past its request (WIP-201 §4.5.5).
pub const MAX_RESPONSE_SLOT: Duration = Duration::from_secs(20);
/// Workers kept running. One more than [`MAX_CONCURRENT_REQUESTS`], so a replacement starts
/// while another worker serves.
pub const POOL_SIZE: usize = 2;
/// Requests the Engine runs at once.
pub const MAX_CONCURRENT_REQUESTS: usize = 1;
/// Longest wait for the Engine before a request is refused as busy.
const QUEUE_TIMEOUT: Duration = Duration::from_secs(5);

/// Why the Engine returned no verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BiometricError {
    /// The Engine was busy until the queue wait or the deadline expired; it never saw the request.
    Busy,
    /// The Engine did not answer by the deadline.
    Timeout,
    /// The Engine faulted or its worker failed; the worker was killed.
    Terminal,
    /// The Engine serves no requests; it never saw the request.
    Unavailable,
}

/// Runs a payload on the Engine; implementations must answer by `deadline`.
#[async_trait]
pub trait BiometricEngine: Send + Sync {
    /// Forwards the canonical WIP-201 payload unchanged.
    /// # Errors
    /// Returns a [`BiometricError`] when the Engine returned no verdict.
    async fn evaluate(
        &self,
        payload: Vec<u8>,
        deadline: Instant,
    ) -> Result<Outcome, BiometricError>;
    /// Whether the Engine can take requests.
    fn is_ready(&self) -> bool {
        true
    }
}

/// The sandboxed Engine: each request runs on a fresh worker of a one-shot pool.
pub struct PoolEngine<P> {
    client: EngineClient<P>,
    running: Semaphore,
}

impl<P: Exchange> PoolEngine<P> {
    /// Runs requests on `pool`, at most [`MAX_CONCURRENT_REQUESTS`] at once.
    #[must_use]
    pub fn new(pool: P) -> Self {
        Self {
            client: EngineClient::new(pool),
            running: Semaphore::new(MAX_CONCURRENT_REQUESTS),
        }
    }
}

#[async_trait]
impl<P: Exchange> BiometricEngine for PoolEngine<P> {
    async fn evaluate(
        &self,
        payload: Vec<u8>,
        deadline: Instant,
    ) -> Result<Outcome, BiometricError> {
        let _running = timeout_at(
            deadline.min(Instant::now() + QUEUE_TIMEOUT),
            self.running.acquire(),
        )
        .await
        .map_err(|_| BiometricError::Busy)?
        .map_err(|_| BiometricError::Unavailable)?;
        if Instant::now() >= deadline {
            return Err(BiometricError::Busy);
        }
        // Dropping the exchange at the deadline kills its worker.
        match timeout_at(deadline, self.client.evaluate(&payload)).await {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(EngineFailure::Fault | EngineFailure::Worker)) => Err(BiometricError::Terminal),
            Ok(Err(EngineFailure::Timeout)) | Err(_) => Err(BiometricError::Timeout),
            Ok(Err(EngineFailure::InvalidRequest | EngineFailure::Unavailable)) => {
                Err(BiometricError::Unavailable)
            }
        }
    }

    fn is_ready(&self) -> bool {
        self.client.is_ready()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use flamingo_engine_interface::{self as interface, Response};
    use tabernaculum::{ConnectionError, PoolError};
    use tokio::sync::Notify;

    use super::*;

    /// Answers each request after `delay` with `reply`, counting the requests it started.
    struct Fake {
        delay: Duration,
        reply: Result<interface::Verdict, PoolError>,
        started: Arc<AtomicUsize>,
        entered: Arc<Notify>,
    }

    fn fake(delay: Duration, reply: Result<interface::Verdict, PoolError>) -> Fake {
        Fake {
            delay,
            reply,
            started: Arc::default(),
            entered: Arc::default(),
        }
    }

    impl Exchange for Fake {
        async fn exchange(
            &self,
            _: Vec<u8>,
            accept: fn(&[u8]) -> bool,
        ) -> Result<Vec<u8>, PoolError> {
            self.started.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            tokio::time::sleep(self.delay).await;
            let response = interface::encode_response(&Response {
                request_id: 1,
                verdict: self.reply.clone()?,
                debug_report: None,
            })
            .unwrap();
            assert!(accept(&response));
            Ok(response)
        }
    }

    fn deadline(after: Duration) -> Instant {
        Instant::now() + after
    }

    #[tokio::test(start_paused = true)]
    async fn verdicts_and_failures_map_to_outcomes() {
        let code = ErrorCode::new(0x0102).unwrap();
        for (reply, expected) in [
            (
                Ok(interface::Verdict::Pass),
                Ok(Outcome {
                    verdict: Verdict::Pass,
                    debug_report: None,
                }),
            ),
            (
                Ok(interface::Verdict::Error(code)),
                Ok(Outcome {
                    verdict: Verdict::Error(code),
                    debug_report: None,
                }),
            ),
            (Ok(interface::Verdict::Fault), Err(BiometricError::Terminal)),
            (
                Err(PoolError::Worker(ConnectionError::Protocol)),
                Err(BiometricError::Terminal),
            ),
            (
                Err(PoolError::Worker(ConnectionError::RequestTimeout)),
                Err(BiometricError::Timeout),
            ),
            (Err(PoolError::ShutDown), Err(BiometricError::Unavailable)),
        ] {
            let engine = PoolEngine::new(fake(Duration::ZERO, reply));
            assert_eq!(
                engine
                    .evaluate(b"payload".to_vec(), deadline(Duration::from_secs(1)))
                    .await,
                expected
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_engine_past_the_deadline_times_out_at_the_deadline() {
        let engine = PoolEngine::new(fake(Duration::from_secs(5), Ok(interface::Verdict::Pass)));
        let start = Instant::now();
        assert_eq!(
            engine
                .evaluate(b"payload".to_vec(), start + Duration::from_secs(1))
                .await,
            Err(BiometricError::Timeout)
        );
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_queued_request_is_busy_without_reaching_the_engine() {
        let slow = fake(Duration::from_secs(30), Ok(interface::Verdict::Pass));
        let started = Arc::clone(&slow.started);
        let entered = Arc::clone(&slow.entered);
        let engine = Arc::new(PoolEngine::new(slow));
        let running = tokio::spawn({
            let engine = Arc::clone(&engine);
            async move {
                engine
                    .evaluate(b"first".to_vec(), deadline(Duration::from_secs(60)))
                    .await
            }
        });
        entered.notified().await;
        let start = Instant::now();
        assert_eq!(
            engine
                .evaluate(b"second".to_vec(), deadline(Duration::from_secs(60)))
                .await,
            Err(BiometricError::Busy)
        );
        assert_eq!(start.elapsed(), QUEUE_TIMEOUT);
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert!(running.await.unwrap().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_deadline_never_reaches_the_engine() {
        let idle = fake(Duration::ZERO, Ok(interface::Verdict::Pass));
        let started = Arc::clone(&idle.started);
        let engine = PoolEngine::new(idle);
        assert_eq!(
            engine.evaluate(b"payload".to_vec(), Instant::now()).await,
            Err(BiometricError::Busy)
        );
        assert_eq!(started.load(Ordering::SeqCst), 0);
    }
}
