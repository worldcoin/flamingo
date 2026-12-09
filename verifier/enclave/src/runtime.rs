//! Provisioned worker startup and enclave serving on Linux.

use std::{
    path::Path,
    sync::{Arc, LazyLock},
};

use anyhow::{Context, anyhow};
use flamingo_verifier_enclave::{
    attestation::{self, NsmAttestor},
    billing::BillingConfig,
    biometric_engine::{MAX_RESPONSE_SLOT, POOL_SIZE, PoolEngine},
    rng, server,
    state::EnclaveState,
};
use flamingo_verifier_sandbox_client::{accepts_ready, connection};
use hex::FromHex as _;
use pontifex::SecureModule;
use tabernaculum::{
    Launcher, Limits, OneShotPool, PoolConfig, PoolError, SandboxConfig, SeccompPolicy,
    WorkerOutput,
    bundle::{
        BootstrapConfig,
        enclave::{self, Bootstrap, STAGING_DIR},
    },
};
use tracing::error;
use tracing_subscriber::EnvFilter;

const PONTIFEX_PORT: u32 = 1000;

/// The reviewed default worker policy, unchanged.
static POLICY: LazyLock<SeccompPolicy> = LazyLock::new(SeccompPolicy::default_worker);

/// Provisions the worker and forks its launcher while no executor threads or broker keys exist.
pub(super) fn run() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
    std::panic::set_hook(Box::new(|_| {
        error!("enclave panicked");
    }));

    rng::verify_nsm_hwrng_current().context("Nitro hardware RNG is not configured")?;
    let boot = enclave::accept(&BootstrapConfig::default(), Path::new(STAGING_DIR))
        .context("worker artifact provisioning failed")?;
    let runtime = boot.runtime();
    // WIP-201 §4.3.4 names the bundle by the SHA-384 tabernaculum checked the executable against.
    let engine_hash = <[u8; 48]>::from_hex(&runtime.sha384)
        .context("the worker executable's SHA-384 is not 96 hex digits")?;
    tracing::info!(engine_hash = %runtime.sha384, "worker executable provisioned");
    // A worker never outlives the latest slot a release may list.
    let launcher = Launcher::fork(
        &runtime.binary,
        SandboxConfig {
            root: runtime.root.path(),
            limits: Limits::default(),
            policy: &POLICY,
            output: WorkerOutput::Discard,
        },
        connection(MAX_RESPONSE_SLOT),
    )
    .context("worker launcher fork failed")?;

    // The verified runtime root must outlive the launcher and every worker.
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start enclave executor")?
        .block_on(serve(boot, launcher, engine_hash))
}

/// Workers that keep failing, or a failed launcher, end the boot; init tears down the guest.
fn pool_failed(error: PoolError) -> ! {
    error!(
        dependency = "biometric_worker",
        %error,
        "worker pool failed; exiting enclave"
    );
    std::process::exit(1)
}

/// Starts the worker pool, attests boot keys after isolation and model initialization, then
/// accepts requests.
async fn serve(boot: Bootstrap, launcher: Launcher, engine_hash: [u8; 48]) -> anyhow::Result<()> {
    let pool = OneShotPool::start(
        launcher,
        PoolConfig {
            size: POOL_SIZE,
            ready: accepts_ready,
            ..PoolConfig::default()
        },
        pool_failed,
    )
    .await
    .context("sandboxed worker launch failed")?;
    let engine = Box::new(PoolEngine::new(pool));
    // Attests both boot keys, so a broken NSM stops the boot and both caches start populated.
    attestation::connect()
        .await
        .context("Nitro Secure Module is unavailable")?;
    // The billing config is part of the measured image's environment; a malformed one stops the boot.
    let billing =
        BillingConfig::from_env().map_err(|error| anyhow!("invalid billing config: {error}"))?;
    if billing.is_none() {
        tracing::warn!("no billing config in the image; this enclave bills no RP");
    }
    let mut state = EnclaveState::generate(Arc::new(NsmAttestor), engine, engine_hash, billing)
        .map_err(|error| anyhow!("failed to generate and attest the boot keys: {error:?}"))?;
    let (encryption_refresh, signing_refresh) = state.start_attestation_refresh();
    let state = Arc::new(state);
    let replay_sweep = state.start_replay_sweep();

    let document = SecureModule::global()
        .attest(None::<Vec<u8>>, None::<Vec<u8>>, None::<Vec<u8>>)
        .context("failed to read boot measurements")?;
    attestation::log_boot_measurements(&document);

    // The verified runtime root must outlive the workers, so hold it while serving.
    let _runtime = boot
        .acknowledge()
        .context("failed to acknowledge worker startup")?;

    tokio::select! {
        result = server::start(state, PONTIFEX_PORT) => {
            result.map_err(|error| {
                error!(%error, "enclave Pontifex server stopped");
                error
            })
        }
        result = encryption_refresh => {
            Err(anyhow!(
                "encryption key attestation refresh stopped: {result:?}"
            ))
        }
        result = signing_refresh => {
            Err(anyhow!(
                "signing key attestation refresh stopped: {result:?}"
            ))
        }
        result = replay_sweep => {
            Err(anyhow!("replay sweep stopped: {result:?}"))
        }
    }
}
