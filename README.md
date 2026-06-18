Ghidra iRISC processor module
=============================

Reverse-engineering the **iRISC** CPU embedded in NVIDIA/Mellanox ConnectX-5
SmartNICs (continuing https://irisc-research-syndicate.github.io/).

Symlink this directory into your Ghidra Processors directory
```shell
ln -s . /path/to/ghidra/Ghidra/Processors/iRISC
```

NixOS / reproducible dev environment
------------------------------------

On NixOS the Ghidra install lives in the read-only Nix store, so the symlink
above does not work. Use the flake instead — it pins Ghidra, builds the
[bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp) extension from
source against it, and installs this processor module into Ghidra's *writable
user-extensions* directory (where Ghidra auto-recompiles the slaspec on load,
so you can iterate).

```shell
direnv allow            # or: nix develop
irisc-deploy            # symlink this module into ~/.config/ghidra/<ver>/Extensions
ghidra-mcp-deploy       # build+install GhidraMCP extension + bridge venv (.ghidra-mcp/)
ghidra                  # launch the pinned Ghidra
```

In Ghidra: open the CodeBrowser, `File > Configure` and enable **GhidraMCP**;
confirm its HTTP server port is **8089** (`Edit > Tool Options > GhidraMCP`).
The `ghidra-mcp` MCP server (`.mcp.json`) connects an MCP client to that server
via the Python bridge in `.ghidra-mcp/venv`. After running `ghidra-mcp-deploy`,
restart your MCP client (e.g. Claude Code) so it picks up `.mcp.json`.

Dev-shell commands:

| command            | purpose                                                       |
|--------------------|---------------------------------------------------------------|
| `irisc-deploy`     | symlink this module into the Ghidra user-extensions dir       |
| `irisc-sleigh`     | compile `data/languages/iRISC.slaspec` → `.sla` (sanity check)|
| `ghidra-mcp-deploy`| build/install the GhidraMCP extension + create the bridge venv|
| `ghidra`           | launch the pinned Ghidra (12.0.4)                             |
| `mstflint`, `dd`, `python` (pwntools) | ConnectX-5 firmware extraction / disassembly |

Firmware extraction (see `firmware/`, gitignored):
```shell
mstflint -i <fw.bin> v                     # list FS4 sections
dd if=<fw.bin> of=IRON_PREP_CODE bs=1 \
   skip=$((0x7000)) count=$((0x015624))    # carve the iRISC code section
```
