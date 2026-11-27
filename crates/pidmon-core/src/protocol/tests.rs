use std::path::PathBuf;

use proptest::prelude::*;

use crate::domain::{AuthTier, DaemonInfo, DaemonStatus};

use super::*;

#[test]
fn roundtrips_all_client_requests() {
    let requests = [
        ClientRequest::Handshake {
            protocol_version: IPC_PROTOCOL_VERSION,
            client_name: "pidmon-tui".to_string(),
        },
        ClientRequest::Ping {
            nonce: 0xDEAD_BEEF_CAFE_BABE,
        },
        ClientRequest::GetStatus,
    ];

    for req in requests {
        let frame = encode_frame(&req).expect("encode request");
        let decoded: ClientRequest = decode_frame(&frame).expect("decode request");
        assert_eq!(decoded, req);
    }
}

#[test]
fn roundtrips_all_daemon_responses() {
    let responses = [
        DaemonResponse::HandshakeAck {
            protocol_version: IPC_PROTOCOL_VERSION,
            daemon_version: "0.1.0".to_string(),
            auth_tier: AuthTier::Control,
        },
        DaemonResponse::Pong { nonce: 42 },
        DaemonResponse::Status(DaemonStatus {
            info: DaemonInfo {
                version: "0.1.0".to_string(),
                protocol_version: IPC_PROTOCOL_VERSION,
                pid: 1234,
                hostname: "linux-host".to_string(),
            },
            uptime_secs: 900,
            socket_path: PathBuf::from("/run/pidmon/pidmond.sock"),
            auth_tier: AuthTier::ReadOnly,
            active_clients: 2,
        }),
        DaemonResponse::Error {
            code: ErrorCode::Unauthorized,
            message: "control tier required".to_string(),
        },
    ];

    for resp in responses {
        let frame = encode_frame(&resp).expect("encode response");
        let decoded: DaemonResponse = decode_frame(&frame).expect("decode response");
        assert_eq!(decoded, resp);
    }
}

#[test]
fn rejects_oversized_length_headers_without_allocating_payload() {
    let over_by_one = ((MAX_IPC_FRAME_BYTES as u32) + 1).to_be_bytes();
    assert!(matches!(
        decode_frame_length(&over_by_one),
        Err(CoreError::FrameTooLarge { .. })
    ));
    assert!(matches!(
        decode_frame::<ClientRequest>(&over_by_one),
        Err(CoreError::FrameTooLarge { .. })
    ));

    let u32_max = u32::MAX.to_be_bytes();
    assert!(matches!(
        decode_frame_length(&u32_max),
        Err(CoreError::FrameTooLarge { .. })
    ));
}

#[test]
fn rejects_truncated_and_trailing_frames() {
    assert!(matches!(
        decode_frame::<ClientRequest>(&[]),
        Err(CoreError::FrameTruncated {
            expected: 4,
            actual: 0
        })
    ));
    assert!(matches!(
        decode_frame::<ClientRequest>(&[0, 0, 1]),
        Err(CoreError::FrameTruncated {
            expected: 4,
            actual: 3
        })
    ));

    let mut frame = encode_frame(&ClientRequest::GetStatus).expect("encode");
    let truncated = &frame[..frame.len() - 1];
    assert!(matches!(
        decode_frame::<ClientRequest>(truncated),
        Err(CoreError::FrameTruncated { .. })
    ));

    frame.push(0xAA);
    assert!(matches!(
        decode_frame::<ClientRequest>(&frame),
        Err(CoreError::TrailingBytes { extra: 1 })
    ));
}

#[test]
fn rejects_trailing_bytes_inside_payload() {
    let mut payload = postcard::to_stdvec(&ClientRequest::GetStatus).expect("serialize");
    payload.push(0x00);
    assert!(matches!(
        decode_payload::<ClientRequest>(&payload),
        Err(CoreError::TrailingBytes { extra: 1 })
    ));
}

#[test]
fn rejects_invalid_enum_discriminants() {
    let invalid = [0x00, 0x00, 0x00, 0x01, 0xFF];
    assert!(matches!(
        decode_frame::<ClientRequest>(&invalid),
        Err(CoreError::Serialization(_))
    ));
    assert!(matches!(
        decode_frame::<DaemonResponse>(&invalid),
        Err(CoreError::Serialization(_))
    ));
}

proptest! {
    #[test]
    fn decode_frame_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = decode_frame::<ClientRequest>(&bytes);
        let _ = decode_frame::<DaemonResponse>(&bytes);
    }

    #[test]
    fn decode_payload_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = decode_payload::<ClientRequest>(&bytes);
        let _ = decode_payload::<DaemonResponse>(&bytes);
    }

    #[test]
    fn handshake_roundtrip_arbitrary_names(
        protocol_version in any::<u16>(),
        client_name in ".{0,128}"
    ) {
        let req = ClientRequest::Handshake {
            protocol_version,
            client_name,
        };
        let frame = encode_frame(&req).expect("encode");
        let decoded: ClientRequest = decode_frame(&frame).expect("decode");
        prop_assert_eq!(decoded, req);
    }
}
