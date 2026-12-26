{
  description = "Handfest — Executable Ricardian mandates for humans, organizations, and AI agents";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      version = "0.1.1";
      # Updated deterministically from release SHA256SUMS by `packaging/bump-from-sums.sh`
      # (wired at the bench — ready for first tagged release).
      sources = {
        x86_64-linux = {
          url = "https://github.com/feedback-loop-ai/handfest/releases/download/v${version}/handfest-linux-x86_64.tar.gz";
          sha256 = "de2b0ccf333f0c74f4106f613f3dc809350c4a7d56769771e49dae4c8aef04fd";
        };
        aarch64-linux = {
          url = "https://github.com/feedback-loop-ai/handfest/releases/download/v${version}/handfest-linux-aarch64.tar.gz";
          sha256 = "0bac388d604bb63f8c9f2f335000140894a946a7e359cca2d47d355586481930";
        };
        x86_64-darwin = {
          url = "https://github.com/feedback-loop-ai/handfest/releases/download/v${version}/handfest-macos-x86_64.tar.gz";
          sha256 = "5f8e8c3d639ed92bf2890b2e5a4ec27932001811487140c1fdd8760a897a84a7";
        };
        aarch64-darwin = {
          url = "https://github.com/feedback-loop-ai/handfest/releases/download/v${version}/handfest-macos-arm64.tar.gz";
          sha256 = "6201a298d0b491ac74ed78f5057c802d0d505b9feb52991853c6afebca525da9";
        };
      };
      supportedSystems = builtins.attrNames sources;
      forAllSystems = f: nixpkgs.lib.genAttrs supportedSystems f;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          srcInfo = sources.${system};
          handfest = pkgs.stdenvNoCC.mkDerivation {
            pname = "handfest";
            inherit version;

            src = pkgs.fetchurl {
              inherit (srcInfo) url sha256;
            };

            dontUnpack = true;
            dontBuild = true;
            dontStrip = true;

            # fetchurl verifies the exact attested tarball SHA-256 prior to unpacking.
            # On NixOS Linux, autoPatchelfHook then patches only the ELF dynamic linker
            # interpreter/RPATH for Nix store compatibility (not raw post-patchelf byte identity).
            nativeBuildInputs = pkgs.lib.optionals pkgs.stdenv.isLinux [
              pkgs.autoPatchelfHook
            ];

            buildInputs = pkgs.lib.optionals pkgs.stdenv.isLinux [
              pkgs.stdenv.cc.cc.lib
            ];

            installPhase = ''
              runHook preInstall
              mkdir -p "$TMPDIR/unpacked" "$out/bin" "$out/share/licenses/handfest"
              tar -xzf "$src" -C "$TMPDIR/unpacked"
              for bin in handfest handfest-approver handfest-mcp handfest-exec handfest-http; do
                install -m755 "$TMPDIR/unpacked/$bin" "$out/bin/$bin"
              done
              install -m644 "$TMPDIR/unpacked/LICENSE-MIT" "$out/share/licenses/handfest/LICENSE-MIT"
              install -m644 "$TMPDIR/unpacked/LICENSE-APACHE" "$out/share/licenses/handfest/LICENSE-APACHE"
              runHook postInstall
            '';

            meta = with pkgs.lib; {
              description = "Executable Ricardian mandates for humans, organizations, and AI agents";
              homepage = "https://github.com/feedback-loop-ai/handfest";
              license = with licenses; [ mit asl20 ];
              platforms = supportedSystems;
              mainProgram = "handfest";
            };
          };
        in
        {
          inherit handfest;
          default = handfest;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.handfest}/bin/handfest";
        };
      });
    };
}
