#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"

case "${1:-}" in
  --down)
    echo "=== Encerrando WhatsApp Forensic Web ==="
    docker compose -f "$COMPOSE_FILE" down
    exit 0
    ;;
  --build)
    echo "=== Construindo imagem Docker (wa-viewer-web:latest) ==="
    docker compose -f "$COMPOSE_FILE" build wa-forensic-web
    exit 0
    ;;
esac

EVIDENCE_DIR="${1:-${SCRIPT_DIR}/evidence}"
PORT="${2:-8080}"

mkdir -p "$EVIDENCE_DIR"
EVIDENCE_DIR="$(cd "$EVIDENCE_DIR" && pwd)"

export WA_EVIDENCE_DIR="$EVIDENCE_DIR"
export WA_WEB_PORT="$PORT"

echo "=== Subindo WhatsApp Forensic Web (evidencia em :ro) ==="
echo "    Evidencia : ${WA_EVIDENCE_DIR}"
echo "    URL Local : http://127.0.0.1:${PORT}"

docker compose -f "$COMPOSE_FILE" up -d --build wa-forensic-web
