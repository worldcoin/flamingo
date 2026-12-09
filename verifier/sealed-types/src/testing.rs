//! Release manifests for tests. The Verifier and Authenticators do not verify manifest
//! signatures (WIP-201 §4.3.4), so these carry a zero signature.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

/// `iss` of [`manifest`].
pub const TEST_ISS: &str = "https://engines.example.com";

/// `engine_hash` of the bundle [`manifest`] names.
pub const TEST_ENGINE_HASH: [u8; 48] = [0x2a; 48];

/// The Engine error code [`manifest`] lists, as `flamingo-worker` uses it for a match below the
/// strictness level.
pub const TEST_ERROR_CODE: u16 = 0x0004;

/// Response slots of [`manifest`]: the first is immediate, so tests not about timing stay fast.
pub const TEST_SLOTS: &[u64] = &[1, 15, 252, 4000];

/// A release manifest of [`TEST_ENGINE_HASH`] with [`TEST_SLOTS`].
#[must_use]
pub fn manifest(engine_hash: [u8; 48], version: u64) -> String {
    manifest_with_slots(engine_hash, version, TEST_SLOTS)
}

/// The WIP-202 type string of the Orb thumbnail pipelines of [`manifest`].
pub const WIP202_TYPE: &str = "WORLD-ID/WIP-202/FLAMINGO-TYPE/V1<3>(credential_thumbnail#sha256,live_capture#sha256,challenge#sha256?,live_capture_evidence*)";

/// The WIP-202 type string of the Selfie Check Credential's pipeline of [`manifest`].
pub const WIP202_FACE_TYPE: &str = "WORLD-ID/WIP-202/FLAMINGO-FACE-TYPE/V1<3>(credential_image#hvar,live_capture#sha256,challenge#sha256?,live_capture_evidence*)";

/// A release manifest of WIP-202 pipelines whose response slots are `slots`, at every strictness
/// level:
/// - pipeline 1 checks one live frame;
/// - pipelines 2 and 3 check the two frames of a `LightGuard` capture, matching the illuminated
///   and the unilluminated frame respectively;
/// - pipeline 4 is pipeline 1 for the Selfie Check Credential, of [`WIP202_FACE_TYPE`].
///
/// Every pipeline takes the Credential image first and the optional challenge last.
#[must_use]
pub fn manifest_with_slots(engine_hash: [u8; 48], version: u64, slots: &[u64]) -> String {
    let input = |role: &str, label: &str| serde_json::json!({ "role": role, "label": label, "media_types": ["image/jpeg"] });
    let typed = |pipeline_id: u16, ty: &str, credential: (&str, &str), live: &[(&str, &str)]| {
        let mut inputs = vec![input(credential.0, credential.1)];
        inputs.extend(live.iter().map(|(role, label)| input(role, label)));
        inputs.push(input("challenge", "challenge"));
        serde_json::json!({
            "pipeline_id": pipeline_id,
            "type": ty,
            "strictness_levels": [1, 2, 3],
            "inputs": inputs,
            "response_slots": slots,
        })
    };
    let pipeline = |pipeline_id: u16, live: &[(&str, &str)]| {
        typed(
            pipeline_id,
            WIP202_TYPE,
            ("credential_thumbnail", "thumbnail"),
            live,
        )
    };
    let payload = serde_json::json!({
        "iss": TEST_ISS,
        "engine_hash": hex::encode(engine_hash),
        "version": version,
        "pipelines": [
            pipeline(1, &[("live_capture", "live_frame")]),
            pipeline(2, &[
                ("live_capture", "illuminated_frame"),
                ("live_capture_evidence", "unilluminated_frame"),
            ]),
            pipeline(3, &[
                ("live_capture", "unilluminated_frame"),
                ("live_capture_evidence", "illuminated_frame"),
            ]),
            typed(
                4,
                WIP202_FACE_TYPE,
                ("credential_image", "face_image"),
                &[("live_capture", "live_frame")],
            ),
        ],
        "errors": { format!("{TEST_ERROR_CODE:04x}"): "match_rejected" },
    });
    with_payload(&payload)
}

/// A manifest JWS with `payload` and a zero signature.
#[must_use]
pub fn with_payload(payload: &serde_json::Value) -> String {
    let header = r#"{"alg":"ES256","kid":"test","typ":"world-id-engine-manifest"}"#;
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        URL_SAFE_NO_PAD.encode([0u8; 64])
    )
}
