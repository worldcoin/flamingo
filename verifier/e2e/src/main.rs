use std::{
    env, fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use flamingo_verifier_client::{Config, FlamingoVerifierClient, VerifiedMatchResult};
use flamingo_verifier_sealed_types::{Payload, Request};
use world_id_primitives::FieldElement;

/// The pipelines of the deployed release manifests: one live frame, or a `LightGuard` capture
/// matching its illuminated or its unilluminated frame. Each takes the Credential image, the
/// compared frame, the other `LightGuard` frame if any, and the optional challenge, in that order.
const PIPELINE_SINGLE_FRAME: u16 = 1;
const PIPELINE_LIGHTGUARD_ILLUMINATED: u16 = 2;
const PIPELINE_LIGHTGUARD_UNILLUMINATED: u16 = 3;
const DEFAULT_STRICTNESS: u8 = 2;

#[tokio::main]
async fn main() -> Result<()> {
    let image_paths = image_paths()?;
    let live = read_image(&image_paths.live, "live")?;
    let mut entries = vec![Some(read_image(&image_paths.credential, "credential")?)];
    let pipeline_id = match env::var("LIGHT_GUARD_UNILLUMINATED_IMAGE") {
        Ok(path) => {
            let unilluminated = read_image(&PathBuf::from(path), "unilluminated")?;
            match env::var("LIGHT_GUARD_MATCHING_FRAME").as_deref() {
                Err(env::VarError::NotPresent) | Ok("illuminated") => {
                    entries.extend([Some(live), Some(unilluminated)]);
                    PIPELINE_LIGHTGUARD_ILLUMINATED
                }
                Ok("unilluminated") => {
                    entries.extend([Some(unilluminated), Some(live)]);
                    PIPELINE_LIGHTGUARD_UNILLUMINATED
                }
                _ => bail!("LIGHT_GUARD_MATCHING_FRAME must be illuminated or unilluminated"),
            }
        }
        Err(env::VarError::NotPresent) => {
            ensure!(
                env::var_os("LIGHT_GUARD_MATCHING_FRAME").is_none(),
                "LIGHT_GUARD_MATCHING_FRAME requires LIGHT_GUARD_UNILLUMINATED_IMAGE"
            );
            entries.push(Some(live));
            PIPELINE_SINGLE_FRAME
        }
        Err(error) => return Err(error.into()),
    };
    entries.push(
        image_paths
            .challenge
            .map(|path| read_image(&path, "challenge"))
            .transpose()?,
    );

    let strictness = env::var("MATCH_STRICTNESS").map_or(Ok(DEFAULT_STRICTNESS), |value| {
        value.parse().context("MATCH_STRICTNESS must be a valid u8")
    })?;

    let config = load_config()?;
    let client = FlamingoVerifierClient::new(config).context("failed to build the client")?;
    let session = client
        .connect()
        .await
        .context("enclave assignment did not verify")?;
    let payload = Payload {
        pipeline_id,
        strictness,
        entries,
    };
    // A test RP: `aud` 0 and a random nonce, since the enclave rejects a repeated one. It bills
    // nothing, and the request expires in 5 minutes.
    let nonce = rand::random::<u64>().max(1);
    let expires_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 300;
    let request = Request::new(
        0u64.into(),
        nonce.into(),
        expires_at,
        FieldElement::ZERO,
        &payload,
        None,
    )
    .context("the request is out of bounds")?;

    let result = session
        .request_match(&request)
        .await
        .context("match exchange did not verify")?;
    match result {
        VerifiedMatchResult::Success { debug_report, .. } => {
            print_debug_report(debug_report.as_deref());
            println!("attested match succeeded; Flamingo Token and its claims verified");
        }
        VerifiedMatchResult::VerifierError(code) => {
            bail!("the Verifier rejected the request: {code:?}")
        }
        VerifiedMatchResult::EngineError { code, debug_report } => {
            print_debug_report(debug_report.as_deref());
            bail!("the Engine returned error {code:#06x} ({code})")
        }
    }
    Ok(())
}

/// Prints the Engine's debug report, the only Engine diagnostics that leave the enclave.
fn print_debug_report(report: Option<&[u8]>) {
    match report {
        Some(report) => eprintln!("Engine debug report:\n{}", String::from_utf8_lossy(report)),
        None => eprintln!("the Engine sent no debug report"),
    }
}

/// Loads the client configuration named by `VERIFIER_CONFIG`; see `docs/api.md`.
fn load_config() -> Result<Config> {
    let path = env::var("VERIFIER_CONFIG")
        .context("VERIFIER_CONFIG must name a JSON client configuration file")?;
    let json = fs::read_to_string(&path)
        .with_context(|| format!("failed to read the client config at {path}"))?;

    Config::from_json(&json).with_context(|| format!("{path} is not a valid client config"))
}

struct ImagePaths {
    credential: PathBuf,
    live: PathBuf,
    challenge: Option<PathBuf>,
}

fn image_paths() -> Result<ImagePaths> {
    let usage = "usage: e2e <credential-image> <live-image> [<challenge-image>]";
    let mut args = env::args_os().skip(1).map(PathBuf::from);
    let credential = args.next().context(usage)?;
    let live = args.next().context(usage)?;
    let challenge = args.next();
    ensure!(args.next().is_none(), "{usage}");

    Ok(ImagePaths {
        credential,
        live,
        challenge,
    })
}

fn read_image(path: &PathBuf, label: &str) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| format!("failed to read {label} image at {}", path.display()))
}
