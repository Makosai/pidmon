{ config, lib, pkgs, ... }:

let
  cfg = config.services.pidmon;
  tomlList = items: "[ " + lib.concatMapStringsSep ", " (x: ''"${x}"'') items + " ]";
in {
  options.services.pidmon = {
    enable = lib.mkEnableOption "Pidmon host security monitoring daemon";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.pidmon;
      description = "Headless Pidmon package providing pidmond, pidmon-tui, and pidmon.";
    };

    socketPath = lib.mkOption {
      type = lib.types.str;
      default = "/run/pidmon/pidmond.sock";
      description = "Unix domain socket path exposed as root:pidmon (0660).";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/pidmon";
      description = "State directory for Pidmon runtime state and database (0700).";
    };

    readGroup = lib.mkOption {
      type = lib.types.str;
      default = "pidmon";
      description = "Unix group granted read-only telemetry access over SO_PEERCRED.";
    };

    adminGroup = lib.mkOption {
      type = lib.types.str;
      default = "pidmon-admin";
      description = "Unix group granted control-tier access over SO_PEERCRED.";
    };

    trustedPrefixes = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "/usr"
        "/bin"
        "/sbin"
        "/lib"
        "/lib64"
        "/nix/store"
      ];
      description = "Trusted executable path prefixes.";
    };

    alertExecPrefixes = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "/tmp"
        "/dev/shm"
        "/var/tmp"
        "/var/lib"
      ];
      description = "Writable path prefixes that raise high-priority alerts on execution.";
    };

    logLevel = lib.mkOption {
      type = lib.types.enum [ "error" "warn" "info" "debug" "trace" ];
      default = "info";
      description = "Minimum structured log level emitted by pidmond.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.${cfg.readGroup} = { };
    users.groups.${cfg.adminGroup} = { };

    environment.systemPackages = [ cfg.package ];

    environment.etc."pidmon/pidmond.toml" = {
      mode = "0640";
      group = cfg.readGroup;
      text = ''
        socket_path = "${cfg.socketPath}"
        state_dir = "${cfg.stateDir}"
        database_path = "${cfg.stateDir}/pidmon.db"
        yara_rules_dir = "${cfg.stateDir}/rules"
        read_group = "${cfg.readGroup}"
        admin_group = "${cfg.adminGroup}"
        log_level = "${cfg.logLevel}"
        trusted_prefixes = ${tomlList cfg.trustedPrefixes}
        alert_exec_prefixes = ${tomlList cfg.alertExecPrefixes}
      '';
    };

    systemd.services.pidmond = {
      description = "Pidmon host security monitoring daemon";
      after = [ "local-fs.target" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "simple";
        User = "root";
        Group = cfg.readGroup;
        UMask = "0007";
        StateDirectory = "pidmon";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "pidmon";
        RuntimeDirectoryMode = "0750";
        ExecStart = "${cfg.package}/bin/pidmond --config /etc/pidmon/pidmond.toml";
        Restart = "always";
        RestartSec = "5s";
        LimitCORE = 0;

        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        SystemCallArchitectures = "native";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_NETLINK" ];
        ReadWritePaths = [
          cfg.stateDir
          "/run/pidmon"
        ];
      };
    };
  };
}
