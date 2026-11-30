use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result, bail};
use nix::unistd::{Gid, chown};
use tokio::net::UnixListener;

use crate::ipc::auth::AuthPolicy;

/// Verifies `socket_path`, removes stale Unix sockets safely, binds the listener,
/// and applies least-privilege ownership and permissions.
pub fn bind_unix_socket(socket_path: &Path, auth: &AuthPolicy) -> Result<UnixListener> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(parent)
            .with_context(|| format!("failed to create socket directory '{}'", parent.display()))?;
    }

    remove_stale_socket(socket_path)?;

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind Unix socket '{}'", socket_path.display()))?;

    apply_socket_permissions(socket_path, auth)?;
    Ok(listener)
}

/// Removes an existing file at `socket_path` only if it is a Unix domain socket.
/// Refuses symlinks and regular files to prevent symlink-following attacks.
pub fn remove_stale_socket(socket_path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(socket_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to inspect existing path '{}'",
                    socket_path.display()
                )
            });
        }
    };

    let file_type = meta.file_type();
    if file_type.is_symlink() {
        bail!(
            "refusing to unlink symlink at socket path '{}'",
            socket_path.display()
        );
    }

    if !file_type.is_socket() {
        bail!(
            "refusing to unlink non-socket path '{}'",
            socket_path.display()
        );
    }

    fs::remove_file(socket_path)
        .with_context(|| format!("failed to remove stale socket '{}'", socket_path.display()))?;
    Ok(())
}

fn apply_socket_permissions(socket_path: &Path, auth: &AuthPolicy) -> Result<()> {
    if auth.is_root_mode()
        && let Some(gid) = auth.read_gid()
    {
        chown(socket_path, None, Some(Gid::from_raw(gid))).with_context(|| {
            format!(
                "failed to set group {gid} on socket '{}'",
                socket_path.display()
            )
        })?;
        fs::set_permissions(socket_path, Permissions::from_mode(0o660)).with_context(|| {
            format!("failed to chmod 0660 on socket '{}'", socket_path.display())
        })?;
        return Ok(());
    }

    fs::set_permissions(socket_path, Permissions::from_mode(0o600))
        .with_context(|| format!("failed to chmod 0600 on socket '{}'", socket_path.display()))?;
    Ok(())
}
