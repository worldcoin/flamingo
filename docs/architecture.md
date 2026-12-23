# Architecture

The client encrypts images for an attested enclave. The HTTP host forwards the ciphertext over vsock. The enclave compares the faces and returns an encrypted result. Successful matches include a signed [WIP-201](https://github.com/worldcoin/world-id-protocol/blob/main/docs/WIPs/wip-201.md) Flamingo Token and an attestation of the signing key.

## Trust and attestation

The client verifies the Nitro attestation against the AWS root certificate, the configured PCR measurements, and an age limit. It checks that the encryption key matches the commitment in the attestation before using that key. The host neither decrypts images nor pins enclave measurements.

The enclave generates encryption and signing keys at boot. Keys stay in memory and change on restart. Both attestations must succeed before the enclave starts serving requests.

The enclave caches attestations and refreshes them every 10 minutes. Requests receive the last successful document while a refresh runs. If a refresh fails and the cached document is at least an hour old, the enclave exits.

Tests run the Verifier in-process with the enclave's `dev` feature: a stub Engine, unsigned attestations and no vsock. Only a client built with its own `dev` feature and configured with `Config::dangerously_accept_dev_attestation` accepts them. The enclave binary does not compile with `dev` in release builds and refuses to start in debug builds.

## Flamingo Tokens

The enclave validates request bounds, expiry, pipeline, match strictness and optional AAT against the loaded release and its own time, and rejects replays. It forwards the payload unchanged; the Engine decides each pipeline's inputs, roles and pass rule. A token signs the enclave's time, the payload's entry commitments, the RP's `aud` and `nonce`, `engine_config_hash` over the loaded `release_hash`, pipeline and match strictness, and `billing_nullifier`: the request's registered nullifier for a billed RP, or `0` for any other RP or when billing is off ([Billing state](#billing-state)). It carries no score. Binding the Credential image to a Credential is the job of the downstream proof (WIP-202). The request and token formats come from [`world-id-flamingo`](https://github.com/worldcoin/world-id-protocol/tree/main/crates/flamingo).

The enclave's time is the `timestamp` of its latest Nitro attestation, advanced on its monotonic clock (WIP-201 §4.4.2). It attests its channel key again with the loaded `release_hash` as `user_data` when the provisioner loads the release.

The enclave runs each (`aud`, `nonce`) once per boot. It checks a request's expiry and records its pair under one lock, at a time read under that lock, and a background task sweeps pairs whose `expires_at` has passed every second. Its clock never moves backward, so a swept request stays expired. It holds up to 262,144 unexpired pairs; while full, it refuses requests and reports not ready until they expire.

## Billing state

The enclave checks WIP-107 billing against state its host supplies (WIP-107 §4.8). The host runs [`flamingo-verifier-billing-follower`](../verifier/billing-follower), which follows the Billing Contract at the latest block and undoes reorganizations, and passes each of its updates to the enclave's `/v2/billing` route as the next update of a numbered stream, at most 8,192 ops per update. The enclave applies a repeated update once, so the host retries an update whose answer it lost. When the enclave refuses an update, e.g. after it restarted, or the follower meets a fork deeper than its window, the host first clears the enclave's state so it stops serving, then follows the chain again from the Billing Contract's deployment and starts a new stream; the enclave serves again once that stream has caught up. Restarts back off from 1 s to 5 min, so an enclave that keeps rejecting the state does not cause back-to-back backfills.

Deploy a matching billing host and enclave together. The internal route is versioned so an incompatible pair cannot complete the initial sync, even when there are no registrations. The follower reads `RegisteredForPeriod` from the anniversary billing proxy. Each registration and its undo carry the RP, start, exclusive end and nullifier. The enclave requires both bounds and checks its own clock on each match. Expiry works even when the host receives no new blocks.

An enclave bills when `FLAMINGO_BILLING_MAX_REGISTRATIONS` is set in the EIF's environment, so the switch and the bound are part of the measurement; an image without it bills nothing. The `verifier-billing` images set it to 4,194,304, and a [server release](release.md#server-releases) with `billing=true` ships them. The host is trusted for the billing state, so the enclave does not check which chain or contract it comes from; the host's follower fails on a wrong chain or a missing contract. An enclave that bills reports not ready until it has a caught-up state, and after it rejects an update, until a new stream catches up. Ended periods are dropped before an update applies, and an update that would pass the registration bound is rejected. The enclave keeps each registration as a 64-bit SipHash-2-4 digest of the nullifier and RP, keyed at boot from the hardware-seeded RNG, in one set per RP and period. Each update drops expired sets in end-time order. Allow memory for the per-period indexes and for a second copy during stream replacement. Neither the key nor any digest leaves the enclave, so a collision cannot be searched for; a blind one has a chance of about `n / 2^64`. The host's follower keeps no registrations: the Billing Contract emits `RegisteredForPeriod` once per nullifier, so it undoes a reorganized registration with its removal, and keeps only the billed RPs and its window's undo ops. A stopped follower ends the host process. While the host cannot read the chain, the enclave keeps serving the state it has, as WIP-107 §4.8 allows; alert on `flamingo.billing.pushed_block` trailing the chain. Updates without ops still go out every block, so the host notices a restarted enclave within a block.

## Repository layout

All crates share the root [Cargo workspace](../Cargo.toml) and lockfile.

| Runtime crate | Purpose |
| --- | --- |
| [`host`](../verifier/host) | HTTP API and vsock relay. |
| [`enclave`](../verifier/enclave) | Face comparison, key attestation, and match signing. |
| [`client`](../verifier/client) | Attestation verification and encrypted HTTP requests. |
| [`e2e`](../verifier/e2e) | Runs a match against a host and enclave. |

| Contract crate | Purpose |
| --- | --- |
| [`api-types`](../verifier/api-types) | HTTP responses, errors, and payload limits. |
| [`enclave-types`](../verifier/enclave-types) | Host/enclave vsock messages. |
| [`sealed-types`](../verifier/sealed-types) | Plaintext CBOR requests and results carried inside encryption. |

[tabernaculum](https://github.com/worldcoin/tabernaculum) receives the external biometric worker with size and digest integrity checks and launches it under Minijail with its reviewed seccomp policy. The [sandbox client](../verifier/sandbox-client) speaks the [engine interface](../verifier/engine-interface) to a one-shot worker pool: each request runs on a fresh worker that is killed afterwards. The enclave owns request validation, replay rejection, billing and signing, and runs one request on the Engine at a time.

Nix uses the root workspace and lockfile to build the enclave. Public binaries, Docker images and EIFs exclude the biometric engine and models; the worker is provisioned at runtime. Shared dependency changes can affect its PCR measurements. The separate [DeepIdentifier migration](https://github.com/worldcoin/di-migration-tee) lives in its own repository.
