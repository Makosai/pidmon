{
  description = "Pidmon - Local-first Linux security monitoring and response application";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in {
          pidmon = pkgs.callPackage ./packaging/nix/default.nix {
            src = self;
          };
          default = self.packages.${system}.pidmon;
        });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.callPackage ./packaging/nix/shell.nix { };
        });

      nixosModules = {
        pidmon = import ./packaging/nix/module.nix;
        default = self.nixosModules.pidmon;
      };
    };
}
