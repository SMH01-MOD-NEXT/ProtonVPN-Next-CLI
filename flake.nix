{
  description = "Next-generation CLI for PVPN";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    # The engine is built from the Throne submodule (third_party/Throne).
    self.submodules = true;
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
      pkgsFor = system: import nixpkgs { inherit system; };
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = pkgsFor system;
          # Keep in sync with requirements.txt: sentry.py imports the Flask
          # integration and api.py serves the GUI REST API with Flask.
          pythonEnv = pkgs.python3.withPackages (ps: with ps; [
            cryptography
            babel
            bcrypt
            psutil
            flask
            flask-cors
            setuptools
            sentry-sdk
          ]);
          
          # ThroneCore's go.mod requires Go >= 1.27.
          engine = (pkgs.buildGoModule.override { go = pkgs.go_1_27; }) {
            pname = "pvpn-engine";
            version = "1.1.0";
            src = ./.;
            # Built inside Throne's core module, see scripts/engine-go.sh.
            modRoot = "third_party/Throne/core";
            # The engine imports packages Throne itself does not, so a
            # `go mod vendor` of ThroneCore would miss them; ship whole modules.
            proxyVendor = true;
            vendorHash = "sha256-yxxFd0nuotwRC8AXuBjcc3X8/Q8gdd9BCpSQqX6b4PE=";
            nativeBuildInputs = [ pkgs.bash ];
            doCheck = false;
            buildPhase = ''
              runHook preBuild
              bash ../../../scripts/engine-go.sh build "$PWD/pvpn-engine"
              runHook postBuild
            '';
            installPhase = ''
              mkdir -p $out/bin
              cp pvpn-engine $out/bin/
            '';
          };
          
        in
        {
          default = pkgs.stdenv.mkDerivation {
            pname = "pvpn-next-cli";
            version = "1.1.0";

            src = ./.;

            buildInputs = [ pythonEnv pkgs.makeWrapper ];

            buildPhase = ''
              runHook preBuild
              # ciadpi for the ByeDPI API bypass; the engine has its own derivation.
              bash scripts/byedpi.sh build engine/ciadpi
              runHook postBuild
            '';

            installPhase = ''
              install -d $out/lib/pvpn-next
              install -d $out/lib/pvpn-next/engine
              install -d $out/lib/pvpn-next/pvpn_cli
              install -d $out/bin

              install -m 755 pvpn-next $out/lib/pvpn-next/pvpn-next
              cp -r pvpn_cli/* $out/lib/pvpn-next/pvpn_cli/

              install -m 755 ${engine}/bin/pvpn-engine $out/lib/pvpn-next/engine/pvpn-engine
              install -m 755 engine/ciadpi $out/lib/pvpn-next/engine/ciadpi
              install -m 644 engine/ciadpi.LICENSE $out/lib/pvpn-next/engine/ciadpi.LICENSE
              
              ln -sf $out/lib/pvpn-next/pvpn-next $out/bin/pvpn-next

              # ip, nft and iptables are called by name for routes, the kill
              # switch and split tunneling; --suffix lets system versions win.
              wrapProgram $out/lib/pvpn-next/pvpn-next \
                --prefix PATH : ${nixpkgs.lib.makeBinPath [ pkgs.sudo ]} \
                --suffix PATH : ${nixpkgs.lib.makeBinPath [ pkgs.iproute2 pkgs.nftables pkgs.iptables ]} \
                --set PYTHONPATH "${pythonEnv}/${pkgs.python3.sitePackages}"
            '';

            meta = {
              mainProgram = "pvpn-next";
            };
          };
        });

      nixosModules.default = import ./nix/module.nix { inherit self; };
    };
}
