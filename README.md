```text
                    __
                  .'o `.
                 /  .-. \
                 \_/  / /
                     / /       _____
                    / /     .-'     `-.
                   / /    .'           \
                  /  `---'    .---.     \
                  `-.______.-'    `-.   \
                           `-._      \   \
                               `-----.\   \
                                  ||  `-._ \
                                  ||      `-\
                                  ||      //
                                  ||     //
                                  ||    //
                                  ||   //
                                  ||  //
                                  || ((
                                  ||  `'
                               ___||___
```

<h1 align="center">Flamingo</h1>

<p align="center">
  <a href="https://github.com/worldcoin/flamingo/actions/workflows/rust-ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/worldcoin/flamingo/rust-ci.yml?style=flat&labelColor=1C2C2E&label=ci&color=BEC5C9&logo=GitHub%20Actions&logoColor=BEC5C9" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-d1d1f6.svg?style=flat&labelColor=1C2C2E&color=BEC5C9&label=license&logoColor=BEC5C9" alt="License: MIT"></a>
  <a href="https://deepwiki.com/worldcoin/flamingo"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a>
</p>

<p align="center">
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="docs/api.md">API &amp; client</a> ·
  <a href="docs/development.md">Development</a> ·
  <a href="docs/release.md">Releases</a>
</p>

⚠️ Active development. Not ready for production use. ⚠️

Flamingo is the reference [WIP-201](https://github.com/worldcoin/world-id-protocol/blob/main/docs/WIPs/wip-201.md) Verifier.
It runs a biometric pipeline, such as matching a Credential thumbnail, a live capture and
an optional challenge, inside an AWS Nitro Enclave. If the pipeline passes at the requested
strictness, it returns a signed Flamingo Token. Images and results stay encrypted between the
client and enclave; the host relays them.

This repository includes:

- An HTTP host and enclave service for DeepFace matching.
- A Rust client that verifies enclave attestation, encrypts inputs, and checks signed results.
- A WIP-107 billing log follower in the host that keeps the enclave's billing state current.
- Reproducible OCI and Nitro EIF builds, with PCR measurements for clients to pin.

