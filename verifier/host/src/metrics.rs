//! Metrics through the `metrics` facade; they reach a backend once a recorder is installed.

use crate::{Environment, error::ApiError};

pub const BILLING_PUSHES: &str = "flamingo.billing.pushes";
pub const BILLING_RESTARTS: &str = "flamingo.billing.restarts";
pub const BILLING_PUSHED_BLOCK: &str = "flamingo.billing.pushed_block";
pub const BILLING_ENCLAVE_REGISTRATIONS: &str = "flamingo.billing.enclave_registrations";
pub const BILLING_ENCLAVE_READY: &str = "flamingo.billing.enclave_ready";
pub const BILLING_ENCLAVE_MAX_REGISTRATIONS: &str = "flamingo.billing.enclave_max_registrations";

/// A gauge value; block numbers and counts stay far below `f64`'s exact integer range.
#[expect(clippy::cast_precision_loss, reason = "values stay below 2^53")]
pub const fn gauge_value(value: u64) -> f64 {
    value as f64
}

/// Own one per admission so that even an abandoned upgrade or cancelled task is counted once.
pub struct SessionMetric {
    env: &'static str,
    pub phase: &'static str,
    result: Option<(&'static str, &'static str)>,
}

impl SessionMetric {
    pub const fn new(environment: Environment) -> Self {
        Self {
            env: match environment {
                Environment::Production => "prod",
                Environment::Staging => "stage",
                Environment::Development => "dev",
            },
            phase: "admission",
            result: None,
        }
    }

    pub const fn delivered(&mut self) {
        self.result = Some(("delivered", "ok"));
    }

    pub const fn disconnected(&mut self) {
        self.result = Some(("disconnected", "client_disconnected"));
    }

    pub fn fail(&mut self, error: &ApiError) {
        let outcome = match error.code() {
            "client_disconnected" => "disconnected",
            "reassign_required" => "reassign_required",
            "idle_timeout" => "idle_timeout",
            _ if error.status().is_server_error() => "server_error",
            _ => "client_error",
        };
        self.result = Some((outcome, error.code()));
    }
}

impl Drop for SessionMetric {
    fn drop(&mut self) {
        let (outcome, code) = self.result.unwrap_or(match self.phase {
            "upgrade" => ("upgrade_failed", "upgrade_failed"),
            _ => ("cancelled", "cancelled"),
        });
        metrics::counter!(
            "flamingo.host.sessions",
            "service" => "flamingo-verifier",
            "env" => self.env,
            "phase" => self.phase,
            "outcome" => outcome,
            "code" => code,
        )
        .increment(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, time::Duration};

    #[tokio::test]
    async fn dropped_upgrade_and_cancelled_session_have_separate_outcomes() {
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        sink.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let recorder = metrics_exporter_statsd::StatsdBuilder::from(
            "127.0.0.1",
            sink.local_addr().unwrap().port(),
        )
        .with_buffer_size(0)
        .build(None)
        .unwrap();
        let _guard = metrics::set_default_local_recorder(&recorder);
        let mut upgrade = SessionMetric::new(Environment::Production);
        upgrade.phase = "upgrade";
        drop(upgrade);

        let mut active = SessionMetric::new(Environment::Staging);
        active.phase = "enclave";
        let task = tokio::spawn(async move {
            let _metric = active;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        for expected in [
            "env:prod,phase:upgrade,outcome:upgrade_failed,code:upgrade_failed",
            "env:stage,phase:enclave,outcome:cancelled,code:cancelled",
        ] {
            let mut packet = [0; 512];
            let len = sink.recv(&mut packet).unwrap();
            assert!(
                std::str::from_utf8(&packet[..len])
                    .unwrap()
                    .ends_with(expected)
            );
        }
    }
}
