//! Internal Flamingo verifier/engine IPC, carried in Tabernaculum length-prefixed frames.
//!
//! Requests carry an unmodified canonical `world_id_flamingo::Payload` encoding. The caller
//! and engine use that crate directly to validate it; this crate only defines the envelope.
//! Readiness is `FLAMINGO` followed by the version byte. Requests are a nonzero big-endian
//! u64 ID followed by payload bytes. Responses are that ID, one verdict tag (0 = Pass,
//! 1 = Error, 2 = Fault), for an Error its big-endian u16 [`ErrorCode`], a report-presence byte
//! (0/1), then optional UTF-8 report bytes. Version or framing failures are terminal. Ordinary
//! engine rejections are responses.
//!
//! The verdict tags are fixed by [`PROTOCOL_VERSION`]; decoders reject any tag they do not know.
//! Error codes are the release's own (WIP-201 §4.4.3), so the envelope carries any code outside
//! the two the Verifier reserves.

pub mod framing;

/// This application protocol is independent of Tabernaculum's bootstrap protocol.
pub const PROTOCOL_VERSION: u8 = 1;
/// Hard IPC ceiling; the verifier additionally enforces the selected manifest's limits.
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
/// Payload and correlation ID, excluding the frame's four-byte length prefix.
pub const MAX_REQUEST_BYTES: usize = 8 + MAX_PAYLOAD_BYTES;
/// WIP-201 maximum optional report size.
pub const MAX_DEBUG_REPORT_BYTES: usize = 65_536;
/// ID, verdict tag, error code, report-presence flag and bounded report.
pub const MAX_RESPONSE_BYTES: usize = 12 + MAX_DEBUG_REPORT_BYTES;
/// Exact startup message length.
pub const MAX_READY_BYTES: usize = 9;
const READY: &[u8; MAX_READY_BYTES] = b"FLAMINGO\x01";

const TAG_PASS: u8 = 0;
const TAG_ERROR: u8 = 1;
const TAG_FAULT: u8 = 2;

/// An Engine error code from the release manifest's `errors` (WIP-201 §4.4.3).
///
/// `0x0000` and `0xFFFF` are reserved for the Verifier's `EngineError` responses, so an Engine
/// never sends them. Whether the loaded release lists a code is the Verifier's check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ErrorCode(u16);

impl ErrorCode {
    /// The code, unless it is one of the two the Verifier reserves.
    #[must_use]
    pub const fn new(code: u16) -> Option<Self> {
        match code {
            0x0000 | 0xFFFF => None,
            code => Some(Self(code)),
        }
    }

    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Only Pass allows the verifier to issue a Flamingo token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    /// The pipeline did not pass.
    Error(ErrorCode),
    /// Engine fault, e.g. an unexpected model failure; the verifier must retire this instance.
    Fault,
}

impl Verdict {
    /// Whether the engine instance must be retired after this verdict.
    ///
    /// Both sides apply this: the engine exits after sending it and the verifier discards the
    /// response, never producing a verdict from it. Every other verdict leaves the engine usable.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        self == Self::Fault
    }
}

/// One response. Debug deliberately hides report contents.
#[derive(Clone, PartialEq, Eq)]
pub struct Response {
    pub request_id: u64,
    pub verdict: Verdict,
    /// Optional engine report; neither scores nor embeddings belong in the verdict.
    pub debug_report: Option<String>,
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("request_id", &self.request_id)
            .field("verdict", &self.verdict)
            .field("report_bytes", &self.debug_report.as_ref().map(String::len))
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    #[error("malformed engine IPC envelope")]
    Malformed,
    #[error("engine IPC message exceeds its size limit")]
    TooLarge,
}

#[must_use]
pub fn encode_ready() -> Vec<u8> {
    debug_assert_eq!(READY[8], PROTOCOL_VERSION);
    READY.to_vec()
}

#[must_use]
pub fn decode_ready(bytes: &[u8]) -> bool {
    bytes == READY
}

/// Wraps existing payload bytes without parsing, copying fields or re-encoding them.
pub fn encode_request(request_id: u64, payload: &[u8]) -> Result<Vec<u8>, CodecError> {
    if request_id == 0 || payload.is_empty() {
        return Err(CodecError::Malformed);
    }
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(CodecError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(8 + payload.len());
    bytes.extend_from_slice(&request_id.to_be_bytes());
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

pub fn decode_request(bytes: &[u8]) -> Result<(u64, &[u8]), CodecError> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(CodecError::TooLarge);
    }
    let (id, payload) = bytes.split_at_checked(8).ok_or(CodecError::Malformed)?;
    let id = request_id(id)?;
    if payload.is_empty() {
        return Err(CodecError::Malformed);
    }
    Ok((id, payload))
}

pub fn encode_response(response: &Response) -> Result<Vec<u8>, CodecError> {
    if response.request_id == 0 {
        return Err(CodecError::Malformed);
    }
    let report = response
        .debug_report
        .as_deref()
        .unwrap_or_default()
        .as_bytes();
    if report.len() > MAX_DEBUG_REPORT_BYTES {
        return Err(CodecError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(12 + report.len());
    bytes.extend_from_slice(&response.request_id.to_be_bytes());
    match response.verdict {
        Verdict::Pass => bytes.push(TAG_PASS),
        Verdict::Error(code) => {
            bytes.push(TAG_ERROR);
            bytes.extend_from_slice(&code.get().to_be_bytes());
        }
        Verdict::Fault => bytes.push(TAG_FAULT),
    }
    bytes.push(u8::from(response.debug_report.is_some()));
    bytes.extend_from_slice(report);
    Ok(bytes)
}

pub fn decode_response(bytes: &[u8]) -> Result<Response, CodecError> {
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(CodecError::TooLarge);
    }
    let (id, rest) = bytes.split_at_checked(8).ok_or(CodecError::Malformed)?;
    let request_id = request_id(id)?;
    let (&tag, rest) = rest.split_first().ok_or(CodecError::Malformed)?;
    let (verdict, rest) = match tag {
        TAG_PASS => (Verdict::Pass, rest),
        TAG_ERROR => {
            let (code, rest) = rest.split_first_chunk().ok_or(CodecError::Malformed)?;
            let code = ErrorCode::new(u16::from_be_bytes(*code)).ok_or(CodecError::Malformed)?;
            (Verdict::Error(code), rest)
        }
        TAG_FAULT => (Verdict::Fault, rest),
        _ => return Err(CodecError::Malformed),
    };
    let (&has_report, report) = rest.split_first().ok_or(CodecError::Malformed)?;
    let debug_report = match has_report {
        0 if report.is_empty() => None,
        1 => Some(
            std::str::from_utf8(report)
                .map_err(|_| CodecError::Malformed)?
                .to_owned(),
        ),
        _ => return Err(CodecError::Malformed),
    };
    Ok(Response {
        request_id,
        verdict,
        debug_report,
    })
}

fn request_id(bytes: &[u8]) -> Result<u64, CodecError> {
    let id = u64::from_be_bytes(bytes.try_into().map_err(|_| CodecError::Malformed)?);
    if id == 0 {
        Err(CodecError::Malformed)
    } else {
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_rejects_legacy_versions_and_trailing_bytes() {
        assert!(decode_ready(&encode_ready()));
        for bytes in [
            &b"\x08\x01"[..],
            b"FLAMINGO\x00",
            b"FLAMINGO\x02",
            b"FLAMINGO\x01\x00",
        ] {
            assert!(!decode_ready(bytes));
        }
    }

    #[test]
    fn payload_bytes_and_correlation_survive_unchanged() {
        let payload = b"canonical CBOR belongs to world-id-flamingo";
        let wire = encode_request(0x0102030405060708, payload).unwrap();
        assert_eq!(&wire[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            decode_request(&wire).unwrap(),
            (0x0102030405060708, &payload[..])
        );
        assert_eq!(encode_request(0, payload), Err(CodecError::Malformed));
        assert_eq!(encode_request(1, b""), Err(CodecError::Malformed));
        assert_eq!(decode_request(&[0; 9]), Err(CodecError::Malformed));
        assert_eq!(decode_request(&[1; 8]), Err(CodecError::Malformed));
        let payload = vec![1; MAX_PAYLOAD_BYTES];
        assert!(decode_request(&encode_request(1, &payload).unwrap()).is_ok());
        assert_eq!(
            encode_request(1, &vec![0; MAX_PAYLOAD_BYTES + 1]),
            Err(CodecError::TooLarge)
        );
        assert_eq!(
            decode_request(&vec![0; MAX_REQUEST_BYTES + 1]),
            Err(CodecError::TooLarge)
        );
    }

    fn error(code: u16) -> Verdict {
        Verdict::Error(ErrorCode::new(code).unwrap())
    }

    #[test]
    fn verdicts_and_optional_reports_round_trip() {
        for verdict in [
            Verdict::Pass,
            error(0x0001),
            error(0x0102),
            error(0xFFFE),
            Verdict::Fault,
        ] {
            for debug_report in [
                None,
                Some(String::new()),
                Some("{\"status\":\"rejected\"}".into()),
                Some("x".repeat(MAX_DEBUG_REPORT_BYTES)),
            ] {
                let response = Response {
                    request_id: 1,
                    verdict,
                    debug_report,
                };
                let wire = encode_response(&response).unwrap();
                assert!(wire.len() <= MAX_RESPONSE_BYTES);
                assert_eq!(decode_response(&wire).unwrap(), response);
            }
        }
    }

    #[test]
    fn error_codes_are_big_endian_after_the_tag() {
        let wire = encode_response(&Response {
            request_id: 1,
            verdict: error(0x0102),
            debug_report: None,
        })
        .unwrap();
        assert_eq!(&wire[8..], &[TAG_ERROR, 0x01, 0x02, 0]);
    }

    #[test]
    fn the_verifier_reserved_codes_are_not_engine_codes() {
        assert_eq!(ErrorCode::new(0x0000), None);
        assert_eq!(ErrorCode::new(0xFFFF), None);
        assert_eq!(ErrorCode::new(0x0001).map(ErrorCode::get), Some(0x0001));
        for reserved in [[0x00, 0x00], [0xFF, 0xFF]] {
            let mut wire = vec![0, 0, 0, 0, 0, 0, 0, 1, TAG_ERROR];
            wire.extend_from_slice(&reserved);
            wire.push(0);
            assert_eq!(decode_response(&wire), Err(CodecError::Malformed));
        }
    }

    #[test]
    fn invalid_or_oversized_responses_fail_closed() {
        for verdict in [Verdict::Pass, error(0x0001), Verdict::Fault] {
            let wire = encode_response(&Response {
                request_id: 1,
                verdict,
                debug_report: None,
            })
            .unwrap();
            for length in 0..wire.len() {
                assert!(decode_response(&wire[..length]).is_err());
            }
            let mut trailing = wire.clone();
            trailing.push(1);
            assert_eq!(decode_response(&trailing), Err(CodecError::Malformed));
            let flag = wire.len() - 1;
            let mut invalid_utf8 = trailing;
            invalid_utf8[flag] = 1;
            *invalid_utf8.last_mut().unwrap() = 255;
            assert_eq!(decode_response(&invalid_utf8), Err(CodecError::Malformed));
            let mut invalid_flag = wire;
            invalid_flag[flag] = 2;
            assert_eq!(decode_response(&invalid_flag), Err(CodecError::Malformed));
        }
        for tag in [3, 255] {
            let wire = [0, 0, 0, 0, 0, 0, 0, 1, tag, 0];
            assert_eq!(decode_response(&wire), Err(CodecError::Malformed));
        }
        let response = Response {
            request_id: 1,
            verdict: Verdict::Pass,
            debug_report: Some("x".repeat(MAX_DEBUG_REPORT_BYTES + 1)),
        };
        assert_eq!(encode_response(&response), Err(CodecError::TooLarge));
        assert_eq!(
            decode_response(&vec![0; MAX_RESPONSE_BYTES + 1]),
            Err(CodecError::TooLarge)
        );
        assert!(
            encode_response(&Response {
                request_id: 0,
                debug_report: None,
                ..response
            })
            .is_err()
        );
    }

    #[test]
    fn only_faults_are_terminal() {
        assert!(!Verdict::Pass.is_terminal());
        assert!(!error(0x0001).is_terminal());
        assert!(Verdict::Fault.is_terminal());
    }

    #[test]
    fn debug_does_not_expose_report_contents() {
        let response = Response {
            request_id: 1,
            verdict: Verdict::Pass,
            debug_report: Some("private biometric report".into()),
        };
        assert!(!format!("{response:?}").contains("private biometric"));
    }
}
