{ mkShell
, cargo
, clippy
, minisign
, nfpm
, rustc
, rustfmt
}:

mkShell {
  packages = [
    cargo
    clippy
    minisign
    nfpm
    rustc
    rustfmt
  ];
}
