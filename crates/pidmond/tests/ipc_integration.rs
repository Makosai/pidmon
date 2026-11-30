#![cfg(unix)]
#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use pidmon_core::{
    AuthTier, ClientRequest, DaemonConfig, DaemonResponse, ErrorCode, FRAME_LEN_PREFIX_BYTES,
    IPC_PROTOCOL_VERSION, MAX_IPC_FRAME_BYTES, decode_payload, encode_payload,
};
use pidmond::ipc::bind_server;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

fn start_test_daemon() -> (
    TempDir,
    PathBuf,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let dir = TempDir::new().expect("temp dir");
    let socket_path = dir.path().join("pidmond.sock");
    let cfg = DaemonConfig {
        socket_path: socket_path.clone(),
        ..DaemonConfig::default()
    };

    let server = bind_server(cfg).expect("bind test pidmond");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    (dir, socket_path, shutdown_tx, handle)
}

async fn connect_framed(path: &std::path::Path) -> Framed<UnixStream, LengthDelimitedCodec> {
    let stream = UnixStream::connect(path).await.expect("connect to pidmond");
    let codec = LengthDelimitedCodec::builder()
        .big_endian()
        .length_field_length(FRAME_LEN_PREFIX_BYTES)
        .max_frame_length(MAX_IPC_FRAME_BYTES)
        .new_codec();
    Framed::new(stream, codec)
}

async fn roundtrip(
    framed: &mut Framed<UnixStream, LengthDelimitedCodec>,
    req: &ClientRequest,
) -> DaemonResponse {
    let payload = encode_payload(req).expect("encode request");
    framed.send(Bytes::from(payload)).await.expect("send frame");
    let reply = framed
        .next()
        .await
        .expect("daemon replied")
        .expect("valid frame");
    decode_payload::<DaemonResponse>(&reply).expect("decode response")
}

#[tokio::test]
async fn handshake_ping_status_and_clean_shutdown() {
    let (_dir, socket_path, shutdown_tx, handle) = start_test_daemon();

    let mode = fs::symlink_metadata(&socket_path)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "non-root dev mode must bind socket 0600");

    let mut client = connect_framed(&socket_path).await;

    let ack = roundtrip(
        &mut client,
        &ClientRequest::Handshake {
            protocol_version: IPC_PROTOCOL_VERSION,
            client_name: "integration-test".to_string(),
        },
    )
    .await;
    assert!(matches!(
        ack,
        DaemonResponse::HandshakeAck {
            protocol_version: IPC_PROTOCOL_VERSION,
            auth_tier: AuthTier::Control,
            ..
        }
    ));

    let pong = roundtrip(&mut client, &ClientRequest::Ping { nonce: 999 }).await;
    assert_eq!(pong, DaemonResponse::Pong { nonce: 999 });

    let status = roundtrip(&mut client, &ClientRequest::GetStatus).await;
    match status {
        DaemonResponse::Status(s) => {
            assert_eq!(s.info.protocol_version, IPC_PROTOCOL_VERSION);
            assert_eq!(s.info.pid, std::process::id());
            assert_eq!(s.socket_path, socket_path);
            assert_eq!(s.auth_tier, AuthTier::Control);
            assert!(s.active_clients >= 1);
        }
        other => panic!("expected Status response, got {other:?}"),
    }

    drop(client);
    let _ = shutdown_tx.send(());
    handle.await.expect("daemon task joined");
    assert!(
        !socket_path.exists(),
        "socket must be removed on clean shutdown"
    );
}

#[tokio::test]
async fn rejects_protocol_mismatch_and_pre_handshake_requests() {
    let (_dir, socket_path, shutdown_tx, handle) = start_test_daemon();

    let mut mismatch_client = connect_framed(&socket_path).await;
    let resp = roundtrip(
        &mut mismatch_client,
        &ClientRequest::Handshake {
            protocol_version: IPC_PROTOCOL_VERSION + 99,
            client_name: "bad-proto".to_string(),
        },
    )
    .await;
    assert!(matches!(
        resp,
        DaemonResponse::Error {
            code: ErrorCode::UnsupportedProtocol,
            ..
        }
    ));

    let mut early_client = connect_framed(&socket_path).await;
    let resp = roundtrip(&mut early_client, &ClientRequest::GetStatus).await;
    assert!(matches!(
        resp,
        DaemonResponse::Error {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));

    let _ = shutdown_tx.send(());
    handle.await.expect("daemon task joined");
}

#[tokio::test]
async fn rejects_oversized_and_corrupt_frames_without_crashing_daemon() {
    let (_dir, socket_path, shutdown_tx, handle) = start_test_daemon();

    // Send a header claiming MAX_IPC_FRAME_BYTES + 1 bytes.
    {
        let mut raw = UnixStream::connect(&socket_path)
            .await
            .expect("connect raw");
        let bad_len = ((MAX_IPC_FRAME_BYTES as u32) + 1).to_be_bytes();
        raw.write_all(&bad_len).await.expect("write bad header");
        let _ = raw.shutdown().await;
    }

    // Send a frame with a valid length prefix but corrupt postcard bytes.
    {
        let mut raw = UnixStream::connect(&socket_path)
            .await
            .expect("connect corrupt");
        let payload = [0xFFu8, 0xFE, 0xFD, 0xFC];
        raw.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .expect("write len");
        raw.write_all(&payload).await.expect("write payload");
        let _ = raw.shutdown().await;
    }

    // Verify a legitimate client still completes handshake and ping cleanly.
    let mut healthy = connect_framed(&socket_path).await;
    let ack = roundtrip(
        &mut healthy,
        &ClientRequest::Handshake {
            protocol_version: IPC_PROTOCOL_VERSION,
            client_name: "healthy-after-attack".to_string(),
        },
    )
    .await;
    assert!(matches!(ack, DaemonResponse::HandshakeAck { .. }));

    let pong = roundtrip(&mut healthy, &ClientRequest::Ping { nonce: 7 }).await;
    assert_eq!(pong, DaemonResponse::Pong { nonce: 7 });

    drop(healthy);
    let _ = shutdown_tx.send(());
    handle.await.expect("daemon task joined");
}

#[test]
fn refuses_to_unlink_symlink_or_regular_file_at_socket_path() {
    let dir = TempDir::new().expect("temp dir");

    // Regular file guard
    let regular = dir.path().join("not-a-socket.sock");
    fs::write(&regular, b"keep-me").expect("write regular file");
    let cfg_reg = DaemonConfig {
        socket_path: regular.clone(),
        ..DaemonConfig::default()
    };
    let err = bind_server(cfg_reg)
        .err()
        .expect("must refuse regular file");
    assert!(format!("{err:#}").contains("non-socket"));
    assert_eq!(fs::read(&regular).expect("still intact"), b"keep-me");

    // Symlink guard
    let target = dir.path().join("sensitive-target");
    fs::write(&target, b"do-not-touch").expect("write target");
    let link = dir.path().join("symlink.sock");
    symlink(&target, &link).expect("create symlink");
    let cfg_link = DaemonConfig {
        socket_path: link.clone(),
        ..DaemonConfig::default()
    };
    let err = bind_server(cfg_link).err().expect("must refuse symlink");
    assert!(format!("{err:#}").contains("symlink"));
    assert_eq!(fs::read(&target).expect("target intact"), b"do-not-touch");
}
