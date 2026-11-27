# Pidmon

Pidmon is a local-first, distro-independent Linux security monitoring and response application written in Rust (`x86_64` and `aarch64`).

## Architecture Overview

- **Strict Privilege Separation:** The privileged daemon (`pidmond`) communicates exclusively over local Unix domain sockets (`/run/pidmon/pidmond.sock`) and Netlink with zero TCP/UDP listeners, zero embedded scripting interpreters, and zero C FFI in the daemon core.
- **Unprivileged Consumers:** Terminal (`pidmon-tui`), CLI (`pidmon`), desktop GUI (`pidmon-gui`), and ecosystem consumers connect over `pidmon-client` using a length-delimited `postcard` binary protocol gated by two-tier `SO_PEERCRED` peer authorization.
- **Distro- and Init-Agnostic:** Built on standard Linux primitives across systemd, OpenRC, runit, and sysvinit hosts, supporting standard FHS paths alongside immutable package stores (`/nix/store`, `/gnu/store`, `/ostree`).

## Development

Enter the reproducible Linux development shell with Nix:

```sh
nix develop
```

Run formatting, linting, and tests:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Pidmon is dual-licensed under `MIT` or `Apache-2.0` at your option. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
