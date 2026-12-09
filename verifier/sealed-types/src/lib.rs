//! The sealed client↔enclave match payload. The host relays the ciphertext and does not link this.
//!
//! Requests and responses are WIP-201's own (`world_id_flamingo::Request` and
//! `world_id_flamingo::Response`), sealed over [`CHANNEL_DOMAIN`].

#![deny(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    missing_docs,
    dead_code
)]

#[cfg(feature = "dev")]
pub mod dev;
mod errors;
mod messages;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// The WIP-201 request channel: `info` is `CHANNEL_DOMAIN || direction`, and the channel
/// attestation commits to `SHA-256(CHANNEL_KEY_DOMAIN || channel_key)`.
pub const CHANNEL_DOMAIN: pontifex::ChannelDomain =
    pontifex::ChannelDomain::new("WORLD-ID/WIP-201/CHANNEL")
        .with_key_commitment_domain(world_id_flamingo::CHANNEL_KEY_DOMAIN);

/// WIP-201 `MAX_ATTESTATION_AGE`: the oldest channel or signing-key attestation to accept.
pub const MAX_ATTESTATION_AGE: std::time::Duration =
    std::time::Duration::from_secs(world_id_flamingo::MAX_ATTESTATION_AGE);

pub use errors::{ClaimsError, Error};
pub use messages::{claims, expected_claims};
pub use serde_bytes::ByteBuf;
pub use world_id_flamingo::{
    AatInputs, ENGINE_TIMEOUT, FlamingoAatClaims, FlamingoClaims, FlamingoToken, MAX_DEBUG_REPORT,
    PADDED_RESPONSE_BYTES, Payload, ReleaseManifest, Request, RequestError, Response,
    ResponseError, UNLISTED_ERROR, VerifierErrorCode,
};

/// Bound on sealed match bytes before decryption.
pub use flamingo_verifier_api_types::MAX_MATCH_BODY_BYTES;

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    #[test]
    fn the_host_bounds_fit_the_padded_response() {
        assert_eq!(
            flamingo_verifier_api_types::MATCH_RESPONSE_ENVELOPE_LEN,
            super::PADDED_RESPONSE_BYTES
        );
    }

    #[test]
    fn the_channel_uses_the_wip_201_domains() {
        assert_eq!(
            super::CHANNEL_DOMAIN.public_key_commitment(b"key"),
            <[u8; 32]>::from(Sha256::digest(b"WORLD-ID/WIP-201/CHANNEL-KEY\0key"))
        );
        assert_eq!(
            super::CHANNEL_DOMAIN.public_key_commitment(b"key"),
            world_id_flamingo::channel_key_commitment(b"key")
        );
    }
}
