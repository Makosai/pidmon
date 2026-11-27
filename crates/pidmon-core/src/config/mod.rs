use std::collections::HashSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::domain::LogLevel;
use crate::error::CoreError;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/pidmon/pidmond.toml";
pub const DEFAULT_SOCKET_PATH: &str = "/run/pidmon/pidmond.sock";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/pidmon";
pub const DEFAULT_DATABASE_PATH: &str = "/var/lib/pidmon/pidmon.db";
pub const DEFAULT_YARA_RULES_DIR: &str = "/var/lib/pidmon/rules";
pub const DEFAULT_READ_GROUP: &str = "pidmon";
pub const DEFAULT_ADMIN_GROUP: &str = "pidmon-admin";

/// Hard size cap on raw TOML configuration text to guard against memory exhaustion.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

const MAX_GROUP_NAME_LEN: usize = 64;

/// Runtime configuration for `pidmond`, deserialized from `/etc/pidmon/pidmond.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
    pub database_path: PathBuf,
    pub yara_rules_dir: PathBuf,
    pub trusted_prefixes: Vec<PathBuf>,
    pub alert_exec_prefixes: Vec<PathBuf>,
    pub read_group: String,
    pub admin_group: String,
    pub log_level: LogLevel,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            database_path: PathBuf::from(DEFAULT_DATABASE_PATH),
            yara_rules_dir: PathBuf::from(DEFAULT_YARA_RULES_DIR),
            trusted_prefixes: vec![
                PathBuf::from("/usr"),
                PathBuf::from("/bin"),
                PathBuf::from("/sbin"),
                PathBuf::from("/lib"),
                PathBuf::from("/lib64"),
                PathBuf::from("/nix/store"),
                PathBuf::from("/gnu/store"),
                PathBuf::from("/ostree"),
            ],
            alert_exec_prefixes: vec![
                PathBuf::from("/tmp"),
                PathBuf::from("/dev/shm"),
                PathBuf::from("/var/tmp"),
                PathBuf::from("/var/lib"),
            ],
            read_group: DEFAULT_READ_GROUP.to_string(),
            admin_group: DEFAULT_ADMIN_GROUP.to_string(),
            log_level: LogLevel::Info,
        }
    }
}

impl DaemonConfig {
    /// Parses a TOML configuration string with strict size and invariant validation.
    pub fn from_toml_str(raw: &str) -> Result<Self, CoreError> {
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(CoreError::ConfigTooLarge {
                len: raw.len(),
                max: MAX_CONFIG_BYTES,
            });
        }
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all filesystem paths, Unix group names, and prefix list invariants.
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_posix_path("socket_path", &self.socket_path, false)?;
        validate_posix_path("state_dir", &self.state_dir, false)?;
        validate_posix_path("database_path", &self.database_path, false)?;
        validate_posix_path("yara_rules_dir", &self.yara_rules_dir, false)?;

        validate_unix_group("read_group", &self.read_group)?;
        validate_unix_group("admin_group", &self.admin_group)?;

        let trusted = validate_prefix_list("trusted_prefixes", &self.trusted_prefixes)?;
        let alert = validate_prefix_list("alert_exec_prefixes", &self.alert_exec_prefixes)?;

        if let Some(conflict) = trusted.intersection(&alert).next() {
            return Err(CoreError::ConfigValidation {
                field: "alert_exec_prefixes",
                reason: format!(
                    "prefix '{conflict}' cannot appear in both trusted and alert lists"
                ),
            });
        }

        Ok(())
    }
}

fn validate_posix_path(
    field: &'static str,
    path: &std::path::Path,
    allow_root: bool,
) -> Result<String, CoreError> {
    let raw = path.to_str().ok_or_else(|| CoreError::ConfigValidation {
        field,
        reason: "path must be valid UTF-8".to_string(),
    })?;

    if raw.is_empty() {
        return Err(CoreError::ConfigValidation {
            field,
            reason: "path must not be empty".to_string(),
        });
    }

    if !raw.starts_with('/') {
        return Err(CoreError::ConfigValidation {
            field,
            reason: "path must be an absolute Linux path starting with '/'".to_string(),
        });
    }

    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err(CoreError::ConfigValidation {
            field,
            reason: "path must not contain NUL or ASCII control characters".to_string(),
        });
    }

    if raw.split('/').any(|segment| segment == "..") {
        return Err(CoreError::ConfigValidation {
            field,
            reason: "path must not contain parent-directory traversal ('..')".to_string(),
        });
    }

    let normalized = normalize_posix_prefix(raw);
    if !allow_root && normalized == "/" {
        return Err(CoreError::ConfigValidation {
            field,
            reason: "path must not be filesystem root '/'".to_string(),
        });
    }

    Ok(normalized)
}

fn validate_prefix_list(
    field: &'static str,
    prefixes: &[PathBuf],
) -> Result<HashSet<String>, CoreError> {
    let mut seen = HashSet::with_capacity(prefixes.len());
    for prefix in prefixes {
        let normalized = validate_posix_path(field, prefix, false)?;
        if !seen.insert(normalized.clone()) {
            return Err(CoreError::ConfigValidation {
                field,
                reason: format!("duplicate prefix '{normalized}'"),
            });
        }
    }
    Ok(seen)
}

fn normalize_posix_prefix(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn validate_unix_group(field: &'static str, name: &str) -> Result<(), CoreError> {
    if name.is_empty() || name.len() > MAX_GROUP_NAME_LEN {
        return Err(CoreError::ConfigValidation {
            field,
            reason: format!("group name length must be 1..={MAX_GROUP_NAME_LEN} bytes"),
        });
    }

    if name.starts_with('-') || name == "." || name == ".." {
        return Err(CoreError::ConfigValidation {
            field,
            reason: "group name must not start with '-' or be '.'/'..'".to_string(),
        });
    }

    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(CoreError::ConfigValidation {
            field,
            reason: "group name must contain only ASCII alphanumeric, '_', '-', or '.'".to_string(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests;
