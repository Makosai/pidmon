{ lib
, rustPlatform
, src ? ../..
}:

rustPlatform.buildRustPackage {
  pname = "pidmon";
  version = "0.1.0";

  inherit src;

  cargoLock.lockFile = ../../Cargo.lock;

  meta = {
    description = "Local-first Linux security monitoring and response daemon and CLI/TUI";
    homepage = "https://github.com/Makosai/pidmon";
    license = with lib.licenses; [ mit asl20 ];
    platforms = lib.platforms.linux;
  };
}
