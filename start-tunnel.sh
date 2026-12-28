#!/usr/bin/env bash
set -euo pipefail

mkdir -p "$HOME/.config/nemo-gate"
TOKEN_FILE="$HOME/.config/nemo-gate/token"
if [ ! -f "$TOKEN_FILE" ]; then
  openssl rand -hex 32 > "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
fi
export NEMO_GATE_TOKEN="$(cat "$TOKEN_FILE")"

cd "$HOME/Proyectos/nemo-gate"
./target/release/nemo-gate --http 127.0.0.1:8788 &
NEMO_PID=$!

cleanup() {
  echo ""
  echo "Cerrando nemo-gate y túnel..."
  kill "$NEMO_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

sleep 1
echo "=================================================="
echo "Token Bearer guardado en: $TOKEN_FILE"
echo "Endpoint MCP: <URL_DE_ABAJO>/mcp"
echo "Presiona Ctrl+C para apagar todo al instante."
echo "=================================================="
/usr/local/bin/cloudflared tunnel --url http://127.0.0.1:8788
