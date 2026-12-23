# Development

## Setup and checks

Use the Rust toolchain in [`rust-toolchain.toml`](../rust-toolchain.toml). Git credentials must allow access to the private `worldcoin/biometric-engines` dependency. The Nix development shell supplies Rust, Clang, pkg-config, jq, and Linux sandbox dependencies:

```bash
nix develop
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features
cargo test --locked --workspace --all-features
cargo deny --all-features check
```

Install `cargo-deny` separately. Minijail process tests live in [tabernaculum](https://github.com/worldcoin/tabernaculum).

## Build images

Build on x86_64 Linux with Nix, jq, and curl. Nitro hardware is only needed to run the enclave. Git must have access to `biometric-engines`; set `HUGGING_FACE_TOKEN` to fetch private models that are not already in the Nix store.

```bash
scripts/build-enclaves.sh --workload verifier
jq . target/eif/verifier-pcr.json
```

The script builds a reproducible OCI image and writes `target/eif/verifier-enclave.eif` and `target/eif/verifier-pcr.json`. Both images use the same root filesystem. Expect about 90 minutes for a cold build. `--billing` builds the image that enforces WIP-107 billing (`.#verifier-billing-oci` and `.#verifier-billing-eif`) into the same file names.

To build and inspect only the OCI image after fetching the models:

```bash
nix build --no-update-lock-file .#verifier-oci
skopeo inspect \
  "oci:$(readlink -f result):$(nix eval --raw --no-update-lock-file .#packages.x86_64-linux.verifier-enclave.version)"
```

Install `skopeo` separately. The [Docker workflow](../.github/workflows/build-docker.yml) builds host images; Nix builds enclave images. See [releases](release.md) for publishing and measurement changes.

## Prepare a Nitro host

Use an Amazon Linux 2023 EC2 instance that supports Nitro Enclaves, with enclaves enabled at launch. Restrict inbound SSH to your IP. Install the runtime:

```bash
sudo dnf install -y docker aws-nitro-enclaves-cli aws-nitro-enclaves-cli-devel
sudo usermod -aG ne "$USER"
sudo usermod -aG docker "$USER"
sudo systemctl enable --now nitro-enclaves-allocator.service
sudo systemctl enable --now docker
```

Set the enclave's CPU and memory reservation in `/etc/nitro_enclaves/allocator.yaml`, then restart the allocator service. Reconnect after changing group membership and check the runtime:

```bash
nitro-cli --version
nitro-cli describe-enclaves
docker version
```

## Run the host and a match

Use the Rust provisioner in [flamingo-deploy](https://github.com/worldcoin/flamingo-deploy)
to launch the EIF, sideload its worker, load the matching WIP-201 manifest, and check enclave
health before publishing readiness. The provisioner receives `RELEASE_MANIFEST_PATH`; the API
host can start independently. Use a normal enclave, since the client rejects debug measurements.
Set `ENCLAVE_CID` to the provisioned enclave's CID; its vsock port is `1000`.

Flamingo pins Tabernaculum `v0.2.0` (bootstrap format 4). The deploy-owned provisioner
must use the matching release. Rebuild the EIF and deploy it with the matching provisioner;
the Tabernaculum v0.1.0 provisioner image uses the incompatible format 3.

The host reads every setting from an environment variable and an equivalent CLI flag, with a flag overriding its variable:

| Flag | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `--app-env` | `APP_ENV` | `development` | `production`, `staging`, or `development`. |
| `--enclave-cid` | `ENCLAVE_CID` | required | Nitro enclave CID. |
| `--enclave-port` | `ENCLAVE_PORT` | required | Enclave Pontifex port. |
| `--engine-provider-metadata` | `ENGINE_PROVIDER_METADATA` | unset | Complete public WIP-201 provider JSON; unset disables discovery. |
| `--port` | `PORT` | `8000` | API listen port. |
| `--ws-idle-timeout-secs` | `WS_IDLE_TIMEOUT_SECS` | `30` | Idle deadline for each WebSocket session phase. |
| `--ws-max-connections` | `WS_MAX_CONNECTIONS` | `100` | Concurrent WebSocket sessions per host process. |
| `--billing-rpc-url` | `BILLING_RPC_URL` | unset | JSON-RPC endpoint of the Billing Contract's chain; unset turns billing off. Never logged. |
| `--billing-chain-id` | `BILLING_CHAIN_ID` | unset | The Billing Contract's chain; the follower fails on another one. |
| `--billing-contract` | `BILLING_CONTRACT` | unset | The Billing Contract's address. |
| `--billing-deploy-block` | `BILLING_DEPLOY_BLOCK` | unset | The block the Billing Contract was deployed in. |

`PORT`, `WS_IDLE_TIMEOUT_SECS`, and `WS_MAX_CONNECTIONS` reject zero. The four billing settings without a default are set together or not at all. The API host publishes configured provider metadata but does not provision enclave manifests. The enclave accepts only a manifest whose `engine_hash` matches the SHA-384 of its worker executable and reports not ready until the provisioner has loaded it.

```bash
RUST_LOG=info ENCLAVE_CID=16 ENCLAVE_PORT=1000 \
  cargo run --locked --bin flamingo-verifier-host
```

In another shell:

```bash
curl --fail http://localhost:8000/health
curl --fail http://localhost:8000/ready
```

The enclave binary, `verifier-enclave`, requires the Nitro Secure Module and its hardware RNG. Run it through the EIF.

Create `client.json` using the [client configuration](api.md#client-configuration), then supply the three images:

```bash
VERIFIER_CONFIG=./client.json cargo run --locked --bin flamingo-verifier-e2e -- \
  credential.png live.png challenge.png
```

The harness opens the WebSocket session — one assignment text frame, then one sealed match binary frame over the same socket — submits an encrypted WIP-202 payload, and verifies the Flamingo Token and its claims. It uses the first Engine the host serves and strictness `2`; `MATCH_STRICTNESS` overrides it. It prints the Engine's debug report, if any, to stderr: Engine stdout and stderr never leave the enclave, so the report is the only way to see why an Engine rejected a match.

Leaving out `<challenge-image>` sends a request without a challenge, which matches only the Credential and live images. `LIGHT_GUARD_UNILLUMINATED_IMAGE` adds the second frame and `LIGHT_GUARD_MATCHING_FRAME` selects `illuminated` (default) or `unilluminated`.
