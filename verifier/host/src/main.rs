use std::sync::Arc;

use anyhow::Context as _;
use clap::Parser as _;
use flamingo_verifier_host::{AppState, HostConfig, enclave::PontifexEnclaveClient};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Keep the guard alive until the server stops so buffered spans are flushed.
    let telemetry = telemetry_batteries::TelemetryConfig::from_env()
        .map_err(|error| anyhow::anyhow!("failed to configure telemetry: {error:?}"))?;
    let _telemetry = init_telemetry(telemetry)?;

    let config = HostConfig::parse();
    tracing::info!(?config, "Starting API");

    let enclave_client = Arc::new(PontifexEnclaveClient::new(
        config.enclave_cid,
        config.enclave_port,
    ));
    let billing = config.billing();
    let state = AppState::new(config, enclave_client.clone());
    let server = flamingo_verifier_host::server::start(state);

    let Some(billing) = billing else {
        tracing::warn!("no billing configuration; the host supplies no billing state");
        return server.await;
    };
    // A stopped follower leaves the enclave's billing state stale, so it ends the process.
    tokio::select! {
        result = server => result,
        result = flamingo_verifier_host::billing::run(billing, enclave_client) => {
            result.context("billing state sync stopped")
        }
    }
}

fn init_telemetry(
    mut telemetry: telemetry_batteries::TelemetryConfig,
) -> anyhow::Result<telemetry_batteries::TelemetryGuard> {
    // The byte buffer flushes only on overflow. Keep the bounded queue, but send
    // even a single event on an otherwise idle host to the agent immediately.
    telemetry.metrics.statsd.buffer_size = 0;
    telemetry_batteries::init_with_config(telemetry)
        .map_err(|error| anyhow::anyhow!("failed to initialize telemetry: {error:?}"))
}

#[cfg(test)]
mod tests {
    use std::{net::UdpSocket, time::Duration};

    #[test]
    fn one_counter_reaches_statsd_on_an_idle_host() {
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        sink.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut config = telemetry_batteries::TelemetryConfig {
            preset: telemetry_batteries::TelemetryPreset::None,
            ..Default::default()
        };
        config.metrics.backend = telemetry_batteries::MetricsBackend::Statsd;
        config.metrics.statsd.host = "127.0.0.1".into();
        config.metrics.statsd.port = sink.local_addr().unwrap().port();
        let _guard = super::init_telemetry(config).unwrap();

        metrics::counter!("host.test").increment(1);
        let mut packet = [0; 128];
        let len = sink.recv(&mut packet).unwrap();
        assert_eq!(&packet[..len], b"host.test:1|c");
    }
}
