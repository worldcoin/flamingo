//! Local codec errors and the claims check's failures. Neither travels.

use world_id_flamingo::RequestError;

/// Why a [`crate::dev::DevAttestation`] could not be encoded or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The bytes were not the CBOR this crate writes.
    Malformed,
    /// CBOR encoding failed.
    Encoding,
}

/// Why [`crate::expected_claims`] found no claims for a request.
#[derive(Debug, PartialEq, Eq)]
pub enum ClaimsError {
    /// The payload does not fit the release: no such pipeline, an unlisted `strictness`, or
    /// entries that do not match the pipeline's inputs.
    Fit(RequestError),
    /// The request's AAT failed a WIP-106 §3.8 check.
    Aat(RequestError),
}
