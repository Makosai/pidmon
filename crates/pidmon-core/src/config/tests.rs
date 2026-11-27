use std::path::PathBuf;

use proptest::prelude::*;

use super::*;

#[test]
fn defaults_are_valid() {
    let cfg = DaemonConfig::default();
    assert!(cfg.validate().is_ok());
    assert_eq!(cfg.socket_path, PathBuf::from(DEFAULT_SOCKET_PATH));
    assert_eq!(cfg.read_group, DEFAULT_READ_GROUP);
    assert_eq!(cfg.admin_group, DEFAULT_ADMIN_GROUP);
}

#[test]
fn parses_standard_linux_config_toml() {
    let raw = r#"
socket_path = "/run/pidmon/pidmond.sock"
state_dir = "/var/lib/pidmon"
database_path = "/var/lib/pidmon/pidmon.db"
yara_rules_dir = "/var/lib/pidmon/rules"
trusted_prefixes = [ "/nix/store", "/usr" ]
alert_exec_prefixes = [ "/tmp", "/dev/shm", "/var/tmp", "/var/lib" ]
"#;
    let cfg = DaemonConfig::from_toml_str(raw).expect("valid config must parse");
    assert_eq!(cfg.trusted_prefixes.len(), 2);
    assert_eq!(cfg.alert_exec_prefixes.len(), 4);
    assert_eq!(cfg.read_group, DEFAULT_READ_GROUP);
    assert_eq!(cfg.log_level, LogLevel::Info);
}

#[test]
fn rejects_unknown_toml_fields() {
    let raw = r#"
socket_path = "/run/pidmon/pidmond.sock"
unexpected_option = true
"#;
    assert!(matches!(
        DaemonConfig::from_toml_str(raw),
        Err(CoreError::ConfigParse(_))
    ));
}

#[test]
fn rejects_oversized_config_input() {
    let oversized = " ".repeat(MAX_CONFIG_BYTES + 1);
    assert!(matches!(
        DaemonConfig::from_toml_str(&oversized),
        Err(CoreError::ConfigTooLarge { .. })
    ));
}

#[test]
fn rejects_hostile_and_invalid_paths() {
    let cases = [
        r#"socket_path = """#,
        r#"socket_path = "relative/pidmond.sock""#,
        r#"socket_path = "/""#,
        r#"socket_path = "/run/pidmon/../etc/shadow""#,
        "socket_path = \"/run/pidmon/bad\\u0000sock\"",
        "socket_path = \"/run/pidmon/bad\\nnewline\"",
        r#"trusted_prefixes = [ "/usr", "/usr/" ]"#,
        r#"trusted_prefixes = [ "/tmp" ]
alert_exec_prefixes = [ "/tmp" ]"#,
    ];

    for raw in cases {
        let res = DaemonConfig::from_toml_str(raw);
        assert!(
            matches!(res, Err(CoreError::ConfigValidation { .. })),
            "expected ConfigValidation error for:\n{raw}\ngot: {res:?}"
        );
    }
}

#[test]
fn rejects_invalid_unix_group_names() {
    let bad_groups = [
        "",
        "-bad",
        ".",
        "..",
        "has space",
        "root:wheel",
        "bad/slash",
    ];
    for group in bad_groups {
        let raw = format!("read_group = \"{group}\"");
        assert!(
            matches!(
                DaemonConfig::from_toml_str(&raw),
                Err(CoreError::ConfigValidation {
                    field: "read_group",
                    ..
                })
            ),
            "expected invalid group rejection for '{group}'"
        );
    }
}

proptest! {
    #[test]
    fn from_toml_str_never_panics_on_arbitrary_input(raw in any::<String>()) {
        if let Ok(cfg) = DaemonConfig::from_toml_str(&raw) {
            prop_assert!(cfg.validate().is_ok());
            prop_assert!(cfg.socket_path.to_str().is_some_and(|s| s.starts_with('/')));
        }
    }

    #[test]
    fn from_toml_str_never_panics_on_arbitrary_utf8_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let raw = String::from_utf8_lossy(&bytes);
        let _ = DaemonConfig::from_toml_str(&raw);
    }
}
