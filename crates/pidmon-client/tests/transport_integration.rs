#![cfg(unix)]
#![forbid(unsafe_code)]

use std::path::PathBuf;

use pidmon_client::IpcClient;
use pidmon_core::{AuthTier, DaemonConfig, IPC_PROTOCOL_VERSION};
use pidmond::ipc::bind_server;
use tempfile::TempDir;
use tokio::sync::oneshot;

fn spawn_daemon(socket_path: PathBuf) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let cfg = DaemonConfig {
        socket_path,
        ..DaemonConfig::default()
    };
    let server = bind_server(cfg).expect("bind pidmond");
    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });
    (tx, handle)
}

#[tokio::test]
async fn client_connects_queries_status_and_reconnects_after_daemon_restart() {
    let dir = TempDir::new().expect("temp dir");
    let socket_path = dir.path().join("pidmond.sock");

    let (stop1, handle1) = spawn_daemon(socket_path.clone());

    let (mut client, info) = IpcClient::connect(&socket_path, "pidmon-client-test")
        .await
        .expect("initial connect");
    assert_eq!(info.protocol_version, IPC_PROTOCOL_VERSION);
    assert_eq!(info.auth_tier, AuthTier::Control);

    let rtt = client.ping(12345).await.expect("ping");
    assert!(rtt.as_secs() < 5);

    let status = client.get_status().await.expect("get status");
    assert_eq!(status.socket_path, socket_path);
    assert_eq!(status.auth_tier, AuthTier::Control);
    assert!(status.active_clients >= 1);

    // Stop daemon and verify client observes disconnection on subsequent request.
    let _ = stop1.send(());
    handle1.await.expect("join first daemon");
    assert!(client.ping(1).await.is_err());

    // Restart daemon on the same socket path and verify clean reconnect.
    let (stop2, handle2) = spawn_daemon(socket_path.clone());
    let (mut client2, info2) = IpcClient::connect(&socket_path, "pidmon-client-test")
        .await
        .expect("reconnect after restart");
    assert_eq!(info2.protocol_version, IPC_PROTOCOL_VERSION);
    let _ = client2.ping(67890).await.expect("ping after reconnect");

    drop(client2);
    let _ = stop2.send(());
    handle2.await.expect("join second daemon");
}
