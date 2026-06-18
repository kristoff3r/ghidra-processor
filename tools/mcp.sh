#!/usr/bin/env bash
# Headless GhidraMCP control for the iRISC project. Run inside the dev shell
# (needs GHIDRA_INSTALL_DIR, irisc-sleigh, ghidra-analyzeHeadless, java):
#
#   nix develop --command bash tools/mcp.sh <cmd>
#
#   reload  recompile slaspec, re-bake the project, (re)start the server [run backgrounded]
#   serve   (re)start the server only                                    [run backgrounded]
#   wait    block until the server is up with the program loaded, print READY/TIMEOUT
#
# Decompiling/querying is just curl to http://127.0.0.1:8089 (see tools/mcp-q.sh).
set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${MCP_PORT:-8089}"
PROJECT_DIR="${MCP_PROJECT_DIR:-$REPO/firmware/mcp-project}"
PROGRAM="${MCP_PROGRAM:-/IRON_PREP_CODE}"
PROJECT_NAME="$(basename "$PROJECT_DIR" | sed 's/-project$//')"
URL="http://127.0.0.1:${PORT}"
cd "$REPO"

free_port() {
    pkill -9 -f -- "GhidraMCPHeadlessServer.*--port ${PORT}\b" 2>/dev/null || true
    for _ in $(seq 1 40); do
        curl -sf "${URL}/check_connection" >/dev/null 2>&1 || return 0
        sleep 0.5
    done
}

bake() {
    irisc-sleigh || { echo "sleigh compile FAILED"; exit 11; }
    rm -rf firmware/mcp-project && mkdir -p firmware/mcp-project
    ghidra-analyzeHeadless firmware/mcp-project irisc -import firmware/IRON_PREP_CODE \
        -processor iRISC:BE:32:default -loader BinaryLoader -noanalysis \
        -scriptPath ghidra-scripts -postScript IriscPrep.java >/tmp/irisc-bake.log 2>&1 \
        || { echo "bake FAILED (see /tmp/irisc-bake.log)"; exit 12; }
    grep -E "IriscPrep:|Save succeeded" /tmp/irisc-bake.log || true
}

serve() {
    free_port
    local jar cp
    jar=$(ls "$HOME"/.config/ghidra/ghidra_*/Extensions/GhidraMCP/lib/GhidraMCP-*.jar 2>/dev/null | head -1)
    [ -n "$jar" ] || { echo "GhidraMCP jar not found (run ghidra-mcp-deploy)"; exit 13; }
    cp="$jar"
    for d in Framework Features Processors; do
        for j in "$GHIDRA_INSTALL_DIR/Ghidra/$d"/*/lib/*.jar; do cp="$cp:$j"; done
    done
    exec java -Dghidra.home="$GHIDRA_INSTALL_DIR" -Dapplication.name=GhidraMCP -Xmx4g -cp "$cp" \
        com.xebyte.headless.GhidraMCPHeadlessServer \
        --project "$PROJECT_DIR" --program "$PROGRAM" \
        --port "$PORT" --bind 127.0.0.1
}

wait_ready() {
    for _ in $(seq 1 180); do
        if curl -sf "${URL}/list_open_programs" 2>/dev/null | grep -qE '"count":[1-9]'; then
            echo "READY $(curl -s ${URL}/list_open_programs)"; exit 0
        fi
        sleep 1
    done
    echo "TIMEOUT: server on port ${PORT} not ready after 180s"; exit 1
}

case "${1:-}" in
    reload) bake; serve ;;
    serve)  serve ;;
    wait)   wait_ready ;;
    *) echo "usage: $0 {reload|serve|wait}"; exit 2 ;;
esac
