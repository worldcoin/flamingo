//! Opt-in Linux smoke test of the packaged worker under the production Minijail policy.

#[cfg(target_os = "linux")]
/// Uses explicit resource budgets and an approved face fixture; never starts a broker runtime.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use flamingo_engine_interface::MAX_PAYLOAD_BYTES;
    use flamingo_verifier_sandbox_client::{EngineClient, Verdict, accepts_ready, connection};
    use std::{fs::File, io::Read, path::Path, time::Duration};
    use tabernaculum::{
        Launcher, Limits, OneShotPool, PoolConfig, SandboxConfig, SeccompPolicy, WorkerOutput,
        bundle::WORKER_PATH,
    };
    use world_id_flamingo::Payload;

    let args: Vec<_> = std::env::args().collect();
    if args.len() != 5 {
        return Err(
            "usage: qualify-worker RUNTIME_ROOT ADDRESS_SPACE_BYTES MAX_THREADS FACE_FIXTURE"
                .into(),
        );
    }

    let root = Path::new(&args[1]);
    // The fixture is sent three times, so the payload stays under the interface's cap.
    let max_image = MAX_PAYLOAD_BYTES / 3 - 1024;
    let mut image = Vec::new();
    File::open(&args[4])?
        .take(max_image as u64 + 1)
        .read_to_end(&mut image)?;
    if image.is_empty() || image.len() > max_image {
        return Err("fixture exceeds the payload limit".into());
    }
    // Pipeline 1: thumbnail, live frame, challenge.
    let payload = |entry: &[u8]| {
        Payload {
            pipeline_id: 1,
            strictness: 1,
            entries: vec![Some(entry.to_vec()); 3],
        }
        .encode()
    };
    let matching = payload(&image)?;
    let invalid = payload(&[1])?;

    let binary = File::open(root.join(WORKER_PATH))?;
    let policy = SeccompPolicy::default_worker();
    // Forked before the executor starts any thread.
    let launcher = Launcher::fork(
        &binary,
        SandboxConfig {
            root,
            limits: Limits {
                address_space_bytes: args[2].parse()?,
                max_threads: args[3].parse()?,
            },
            policy: &policy,
            output: WorkerOutput::Inherit,
        },
        connection(Duration::from_secs(60)),
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let pool = OneShotPool::start(
                launcher,
                PoolConfig {
                    size: 1,
                    ready: accepts_ready,
                    ..PoolConfig::default()
                },
                fatal,
            )
            .await?;
            let engine = EngineClient::new(pool);
            assert_eq!(engine.evaluate(&matching).await?.verdict, Verdict::Pass);
            assert!(matches!(
                engine.evaluate(&invalid).await?.verdict,
                Verdict::Error(_)
            ));
            // A fresh worker serves the same request the same way.
            assert_eq!(engine.evaluate(&matching).await?.verdict, Verdict::Pass);
            Ok(())
        })
}

#[cfg(target_os = "linux")]
/// A failing pool ends qualification; no retry.
fn fatal(error: tabernaculum::PoolError) -> ! {
    eprintln!("worker qualification failed: {error}");
    std::process::exit(1)
}

#[cfg(not(target_os = "linux"))]
/// Fails explicitly instead of silently skipping the sandbox.
fn main() {
    eprintln!("worker sandbox qualification requires x86_64 Linux");
    std::process::exit(1)
}
