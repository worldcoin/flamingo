//! Protocol-owned payload bytes cross IPC without changing their canonical encoding.
use flamingo_engine_interface::{MAX_REQUEST_BYTES, decode_request, encode_request, framing};
use world_id_flamingo::Payload;

#[test]
fn published_protocol_payload_survives_worker_framing_unchanged() {
    let payload = Payload {
        pipeline_id: 1,
        strictness: 2,
        entries: vec![Some(vec![0, 1, 255]), Some(vec![4, 5]), None],
    };
    let encoded = payload.encode().unwrap();
    let mut wire = Vec::new();
    framing::write_frame(
        &mut wire,
        &encode_request(7, &encoded).unwrap(),
        MAX_REQUEST_BYTES,
    )
    .unwrap();
    let frame = framing::read_frame(&mut wire.as_slice(), MAX_REQUEST_BYTES)
        .unwrap()
        .unwrap();
    let (request_id, received) = decode_request(&frame).unwrap();
    assert_eq!(request_id, 7);
    assert_eq!(received, encoded);
    assert_eq!(Payload::decode(received).unwrap(), payload);
    assert_eq!(
        flamingo_engine_interface::MAX_DEBUG_REPORT_BYTES,
        world_id_flamingo::MAX_DEBUG_REPORT,
    );
}
