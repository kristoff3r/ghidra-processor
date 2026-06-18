{
  description = "iRISC Ghidra processor module — reproducible dev env (Ghidra + GhidraMCP + ConnectX-5 firmware tooling)";

  inputs = {
    # Pinned to a rev that ships Ghidra 12.0.4 (newest packaged; the bethington
    # fork targets 12.1.2 which is not in nixpkgs yet, so we build the extension
    # from source against 12.0.4).
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";

    # GhidraMCP fork — actively developed. Not a flake; we build its Gradle
    # extension from source against our pinned Ghidra.
    ghidra-mcp = {
      url = "github:bethington/ghidra-mcp";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, flake-utils, ghidra-mcp }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };

        ghidra = pkgs.ghidra;
        ghidraInstallDir = "${ghidra}/lib/ghidra";
        jdk = pkgs.temurin-bin-21;

        # Python for RE scripting / firmware work (pwntools-based disassembler etc.)
        pyEnv = pkgs.python3.withPackages (ps: with ps; [
          pwntools
          requests
        ]);

        # ---- helper scripts -------------------------------------------------

        # Deploy the iRISC processor module into Ghidra's writable user
        # extensions dir (symlink, so slaspec edits are live; Ghidra
        # auto-recompiles the .sla on language load).
        irisc-deploy = pkgs.writeShellApplication {
          name = "irisc-deploy";
          runtimeInputs = [ pkgs.gnugrep pkgs.coreutils ];
          text = ''
            repo="''${IRISC_REPO:-$PWD}"
            if [ ! -f "$repo/data/languages/iRISC.slaspec" ]; then
              echo "error: run from the ghidra-processor repo root (no data/languages/iRISC.slaspec under $repo)" >&2
              exit 1
            fi
            props="${ghidraInstallDir}/Ghidra/application.properties"
            ver=$(grep -E '^application.version=' "$props" | cut -d= -f2)
            rel=$(grep -E '^application.release.name=' "$props" | cut -d= -f2)
            userdir="''${XDG_CONFIG_HOME:-$HOME/.config}/ghidra/ghidra_''${ver}_''${rel}"
            extdir="$userdir/Extensions"
            mkdir -p "$extdir"

            # Generate extension.properties with the matching Ghidra version so
            # the module is accepted as a compatible installed extension.
            cat > "$repo/extension.properties" <<EOF
name=iRISC
description=iRISC processor (NVIDIA/Mellanox ConnectX-5 SmartNIC embedded CPU)
author=irisc-research-syndicate
createdOn=
version=$ver
EOF

            ln -sfn "$repo" "$extdir/iRISC"
            echo "Linked iRISC module -> $extdir/iRISC (Ghidra $ver $rel)"
            echo "Restart Ghidra; the iRISC language will appear (slaspec auto-compiles on load)."
          '';
        };

        # Compile the slaspec manually (sanity check / pre-build the .sla).
        irisc-sleigh = pkgs.writeShellApplication {
          name = "irisc-sleigh";
          runtimeInputs = [ jdk ];
          text = ''
            repo="''${IRISC_REPO:-$PWD}"
            "${ghidraInstallDir}/support/sleigh" \
              "$repo/data/languages/iRISC.slaspec" "$repo/data/languages/iRISC.sla"
          '';
        };

        # Materialize, build and install the GhidraMCP extension + its Python
        # bridge venv into a gitignored .ghidra-mcp/ working dir.
        ghidra-mcp-deploy = pkgs.writeShellApplication {
          name = "ghidra-mcp-deploy";
          runtimeInputs = [ pkgs.gradle jdk pkgs.uv pkgs.coreutils pkgs.rsync ];
          text = ''
            repo="''${IRISC_REPO:-$PWD}"
            work="$repo/.ghidra-mcp"
            src="$work/src"
            mkdir -p "$src"

            echo "==> syncing GhidraMCP source from the pinned input"
            rsync -a --delete --chmod=u+w "${ghidra-mcp}/" "$src/"
            chmod -R u+w "$src"

            echo "==> building + installing the Ghidra extension (against Ghidra at $GHIDRA_INSTALL_DIR)"
            ( cd "$src" && gradle --no-daemon \
                -Dorg.gradle.java.installations.auto-download=false \
                -Dorg.gradle.java.home="${jdk}" \
                -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR" \
                buildExtension installUserExtension )

            echo "==> creating the Python bridge venv (mcp + requests)"
            uv venv --python "${pyEnv}/bin/python" "$work/venv"
            uv pip install --python "$work/venv/bin/python" -r "$src/requirements.txt"

            echo
            echo "Done. Next:"
            echo "  1. (re)start Ghidra, open the CodeBrowser, File > Configure > enable 'GhidraMCP'"
            echo "  2. confirm the GhidraMCP HTTP server is on port 8089 (Edit > Tool Options)"
            echo "  3. the 'ghidra-mcp' MCP server (.mcp.json) talks to it via the venv bridge"
          '';
        };
      in {
        devShells.default = pkgs.mkShell {
          packages = [
            ghidra
            jdk
            pkgs.gradle
            pyEnv
            pkgs.uv
            pkgs.mstflint
            pkgs.unzip
            pkgs.curl
            pkgs.rsync
            irisc-deploy
            irisc-sleigh
            ghidra-mcp-deploy
          ];

          GHIDRA_INSTALL_DIR = ghidraInstallDir;
          GHIDRA_MCP_SRC = "${ghidra-mcp}";

          shellHook = ''
            export IRISC_REPO="$PWD"
            export JAVA_HOME="${jdk}"
            export GHIDRA_MCP_PYTHON="$PWD/.ghidra-mcp/venv/bin/python"
            export GHIDRA_MCP_BRIDGE="$PWD/.ghidra-mcp/src/bridge_mcp_ghidra.py"
          '';
        };
      });
}
