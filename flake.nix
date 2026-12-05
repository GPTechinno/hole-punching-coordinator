{
  description = "hole-punching-coordinator: pairs peers behind NATs for TCP hole punching, as a Cloudflare Worker";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # The Rust toolchain of rust-toolchain.toml (stable, with the wasm32 target of the Worker).
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      workspace = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package;
      # the sources of the native crates
      src =
        lib:
        lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./crates
          ];
        };
    in
    {
      # `pkgs.hpc`, the native coordinator, STUN server and test client, built with the nixpkgs
      # the overlay is applied to.
      overlays.default = final: _prev: {
        hpc = final.rustPlatform.buildRustPackage {
          pname = "hpc";
          inherit (workspace) version;
          src = src final.lib;
          cargoLock.lockFile = ./Cargo.lock;
          # the TLS of wss:// URLs: rustls over aws-lc, which nixpkgs links from its own package
          nativeBuildInputs = [ final.pkg-config ];
          buildInputs = [ final.aws-lc ];
          # the native crates only: the Worker's builds for wasm32 through worker-build
          cargoBuildFlags = [ "--package=hpc" ];
          cargoTestFlags = [
            "--package=hpc-protocol"
            "--package=hpc-core"
            "--package=hpc"
          ];
          meta = {
            description = "The hole-punching coordinator, natively: its server, a STUN server and a test client";
            license = final.lib.licenses.gpl3Plus;
            mainProgram = "hpc";
          };
        };
      };

      packages = forAllSystems (pkgs: {
        default = (self.overlays.default pkgs pkgs).hpc;
      });

      checks = forAllSystems (pkgs: {
        hpc = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      });

      devShells = forAllSystems (
        pkgs:
        let
          rust = (rust-overlay.lib.mkRustBin { } pkgs).fromRustupToolchainFile ./rust-toolchain.toml;
        in
        {
          default = pkgs.mkShell {
            packages = [
              rust
              # the Worker: built by worker-build (wasm-bindgen of the version wasm-bindgen's
              # crate has in Cargo.lock), deployed and run locally by wrangler
              pkgs.worker-build
              pkgs.wasm-bindgen-cli_0_2_130
              pkgs.binaryen
              pkgs.esbuild
              pkgs.wrangler
              pkgs.rust-analyzer
            ];
          };
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
