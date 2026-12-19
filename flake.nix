{
  description = "nsproxy-flow — Linux namespace proxy with isolated SOCKS5 UDP flows";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      forLinux = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ];
    in {
      packages = forLinux (system: let
        pkgs = nixpkgs.legacyPackages.${system};
        nsproxy-flow = pkgs.callPackage ./package.nix { };
      in {
        inherit nsproxy-flow;
        default = nsproxy-flow;
      });

      devShells = forLinux (system: let
        pkgs = nixpkgs.legacyPackages.${system};
      in {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${system}.default ];
          packages = [
            (pkgs.python3.withPackages (ps: [ ps.pytest ]))
            pkgs.bubblewrap
            pkgs.strace
          ];
        };
      });
    };
}
