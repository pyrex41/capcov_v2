{
  description = "CapCov v2 with a pinned Shen/JIT worker";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/34ab99075ac4f7e40cf037eef32cb1c360bb85e9";

  inputs.capcov-v1.url = "github:millstonehq/capcov/1130bc00439e99959aff562e12725e8fb438e8ac";

  outputs = { self, nixpkgs, capcov-v1 }:
    let
      platforms = {
        aarch64-darwin = {
          asset = "macos-arm64";
          sha256 = "476de0b3c5b106f87d9d4e79c7c66f160b38cd3147ad13d6c86e3a71fa23bb0b";
        };
        x86_64-linux = {
          asset = "linux-x86_64-static";
          sha256 = "957aeba97d6678c4d2fc8c331a9bd34a467c2aef8e12d11a738c9887e255e643";
        };
      };
      forSystems = nixpkgs.lib.genAttrs (builtins.attrNames platforms);
    in {
      packages = forSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          platform = platforms.${system};
          goGrammar = pkgs.python313Packages.buildPythonPackage {
            pname = "tree-sitter-go";
            version = "0.25.0";
            pyproject = true;
            src = pkgs.fetchPypi {
              pname = "tree_sitter_go";
              version = "0.25.0";
              sha256 = "a7466e9b8d94dda94cae8d91629f26edb2d26166fd454d4831c3bf6dfa2e8d68";
            };
            build-system = [ pkgs.python313Packages.setuptools ];
            pythonImportsCheck = [ "tree_sitter_go" ];
          };
          python = pkgs.python313.withPackages (ps: [ ps.tree-sitter ps.tree-sitter-language-pack goGrammar ]);
          shen-jit = pkgs.stdenvNoCC.mkDerivation {
            pname = "shen-jit";
            version = "0.13";
            src = pkgs.fetchurl {
              url = "https://github.com/tizoc/shen-jit/releases/download/v0.13/shen-jit-0.13-${platform.asset}.tar.gz";
              inherit (platform) sha256;
            };
            dontBuild = true;
            dontStrip = true;
            dontFixup = true;
            installPhase = ''
              mkdir -p "$out/bin" "$out/share"
              install -m755 shen-jit "$out/bin/shen-jit"
              cp -r lib "$out/share/shen-jit"
            '';
          };
          worker = pkgs.runCommand "capcov-worker" {
            nativeBuildInputs = [ shen-jit ];
            SHEN_JIT_PATH = "${shen-jit}/share/shen-jit";
          } ''
            mkdir -p "$out/bin"
            shen-jit build ${./kernel}/worker.shenmod -o "$out/bin/capcov-worker"
          '';
          hostSource = nixpkgs.lib.fileset.toSource {
            root = ./.;
            fileset = ./capcov;
          };
          capcov = pkgs.writeShellApplication {
            name = "capcov";
            text = ''
              export PYTHONPATH=${hostSource}
              export CAPCOV_WORKER=${worker}/bin/capcov-worker
              exec ${python}/bin/python -P -m capcov "$@"
            '';
          };
        in { default = capcov; inherit python shen-jit worker; });
      apps = forSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/capcov";
          meta.description = "Run the CapCov v2 command";
        };
        capcov-v1 = capcov-v1.apps.${system}.default;
      });
      checks = forSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          packages = self.packages.${system};
        in {
          integration = pkgs.runCommand "capcov-integration" {
            nativeBuildInputs = [ pkgs.go ];
          } ''
            export HOME="$TMPDIR"
            export GOCACHE="$TMPDIR/go-cache"
            capcov=${packages.default}/bin/capcov
            example=${self}/examples/go-har
            work=$(mktemp -d)
            "$capcov" --version
            "$capcov" --config "$example/capcov.toml" --work "$work" discover
            "$capcov" --config "$example/capcov.toml" --work "$work" observe --har "$example/e2e/run.har"
            gate_status=0
            "$capcov" --config "$example/capcov.toml" --work "$work" gate > gate.json || gate_status=$?
            if [ "$gate_status" -ne 1 ]; then
              echo "Expected the reference gate to exit 1, got $gate_status" >&2
              cat gate.json >&2
              exit 1
            fi
            ${packages.python}/bin/python - <<'PY'
            import json

            with open("gate.json") as gate:
                report = json.load(gate)
            assert report["verdict"] == "fail", report
            assert {row["surface"]: row["cell"] for row in report["findings"]} == {
                "GET /notes": "both",
                "POST /notes": "both",
                "POST /notes/{param}/archive": "static_only",
            }, report
            PY

            cd ${self}
            CAPCOV_WORKER=${packages.worker}/bin/capcov-worker \
              ${packages.python}/bin/python -m unittest discover -s tests -v
            touch "$out"
          '';
        });
    };
}
