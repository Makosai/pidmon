use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;
use pidmon_core::config::{DEFAULT_CONFIG_PATH, MAX_CONFIG_BYTES};
use pidmon_core::{DaemonConfig, LogLevel};

/// Command-line options for the `pidmond` daemon.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "pidmond",
    version,
    about = "Pidmon Linux security monitoring daemon"
)]
pub struct CliArgs {
    /// Path to TOML configuration file (fails fast if explicitly set and missing).
    #[arg(short, long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Override Unix domain socket path for IPC.
    #[arg(short, long, value_name = "PATH")]
    pub socket: Option<PathBuf>,

    /// Override minimum structured log verbosity (error, warn, info, debug, trace).
    #[arg(long, value_name = "LEVEL")]
    pub log_level: Option<LogLevel>,
}

/// Loads daemon configuration with fail-fast explicit paths, optional default path fallback,
/// and CLI override re-validation.
pub fn load_config(
    explicit_config: Option<&Path>,
    socket_override: Option<&Path>,
    log_level_override: Option<LogLevel>,
) -> Result<DaemonConfig> {
    let mut cfg = match explicit_config {
        Some(path) => read_config_file(path)?,
        None => {
            let default_path = Path::new(DEFAULT_CONFIG_PATH);
            match read_config_file(default_path) {
                Ok(cfg) => cfg,
                Err(err) if is_not_found(&err) => DaemonConfig::default(),
                Err(err) => return Err(err),
            }
        }
    };

    if let Some(socket) = socket_override {
        cfg.socket_path = socket.to_path_buf();
    }
    if let Some(level) = log_level_override {
        cfg.log_level = level;
    }

    cfg.validate()
        .context("configuration validation failed after applying CLI overrides")?;
    Ok(cfg)
}

fn read_config_file(path: &Path) -> Result<DaemonConfig> {
    let file = File::open(path)
        .with_context(|| format!("failed to open config file '{}'", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat config file '{}'", path.display()))?;

    if !meta.is_file() {
        bail!("config path '{}' is not a regular file", path.display());
    }

    let max_read = (MAX_CONFIG_BYTES as u64) + 1;
    let mut raw = String::new();
    file.take(max_read)
        .read_to_string(&mut raw)
        .with_context(|| format!("failed to read config file '{}'", path.display()))?;

    DaemonConfig::from_toml_str(&raw)
        .with_context(|| format!("invalid configuration in '{}'", path.display()))
}

fn is_not_found(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::NotFound)
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn explicit_missing_config_fails_fast() {
        let missing = Path::new("/tmp/pidmond-does-not-exist-test-config.toml");
        let err = load_config(Some(missing), None, None).expect_err("must fail fast");
        assert!(err.to_string().contains("failed to open config file"));
    }

    #[test]
    fn explicit_invalid_toml_fails_fast() {
        let mut tmp = NamedTempFile::new().expect("temp file");
        writeln!(tmp, "unknown_key = 123").expect("write");

        let err = load_config(Some(tmp.path()), None, None).expect_err("must reject unknown key");
        assert!(err.to_string().contains("invalid configuration"));
    }

    #[test]
    fn rejects_oversized_config_file() {
        let mut tmp = NamedTempFile::new().expect("temp file");
        let junk = vec![b' '; MAX_CONFIG_BYTES + 16];
        tmp.write_all(&junk).expect("write");

        let err = load_config(Some(tmp.path()), None, None).expect_err("must reject oversized");
        assert!(format!("{err:#}").contains("exceeds maximum size"));
    }

    #[test]
    fn cli_overrides_replace_socket_and_log_level() {
        let mut tmp = NamedTempFile::new().expect("temp file");
        writeln!(tmp, "socket_path = \"/run/pidmon/pidmond.sock\"").expect("write");

        let cfg = load_config(
            Some(tmp.path()),
            Some(Path::new("/tmp/pidmond-override.sock")),
            Some(LogLevel::Debug),
        )
        .expect("valid overrides");

        assert_eq!(cfg.socket_path, PathBuf::from("/tmp/pidmond-override.sock"));
        assert_eq!(cfg.log_level, LogLevel::Debug);
    }

    #[test]
    fn rejects_invalid_cli_socket_override() {
        let err = load_config(None, Some(Path::new("relative.sock")), None)
            .expect_err("relative socket must fail");
        assert!(format!("{err:#}").contains("absolute Linux path"));
    }
}
