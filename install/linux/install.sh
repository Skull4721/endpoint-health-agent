#!/usr/bin/env bash
# Install the endpoint health agent on a systemd-based Linux machine.
#
# Usage (as root, from a checkout of this repository):
#   sudo ./install/linux/install.sh --server https://health.example.internal --code ABCD-EFGH-JKLM-NPQR
#   [--ca-bundle /path/to/internal-ca.pem]
set -euo pipefail

SERVER=""
CODE=""
CA_BUNDLE=""
PREFIX=/opt/endpoint-health-agent
CONFIG=/etc/endpoint-health-agent/agent.json
QUEUE=/var/lib/endpoint-health-agent/queue

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --code) CODE="$2"; shift 2 ;;
    --ca-bundle) CA_BUNDLE="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi
if [[ -z "$SERVER" || -z "$CODE" ]]; then
  echo "usage: $0 --server URL --code ENROLLMENT_CODE [--ca-bundle PATH]" >&2
  exit 2
fi

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

echo "Creating virtual environment in $PREFIX"
install -d -m 0755 "$PREFIX"
python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --quiet --upgrade pip
# Installs only the agent (psutil); the server extras are not needed on endpoints.
"$PREFIX/venv/bin/pip" install --quiet "$SOURCE_DIR"

install -d -m 0700 "$(dirname "$CONFIG")" "$QUEUE"

ENROLL_ARGS=(--server "$SERVER" --code "$CODE" --config "$CONFIG" --queue-dir "$QUEUE")
if [[ -n "$CA_BUNDLE" ]]; then
  ENROLL_ARGS+=(--ca-bundle "$CA_BUNDLE")
fi
"$PREFIX/venv/bin/python" -m eha_agent enroll "${ENROLL_ARGS[@]}"

install -m 0644 "$SOURCE_DIR/install/linux/endpoint-health-agent.service" /etc/systemd/system/
install -m 0644 "$SOURCE_DIR/install/linux/endpoint-health-agent.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now endpoint-health-agent.timer
systemctl start endpoint-health-agent.service

echo "Installed. Check status with: systemctl status endpoint-health-agent.timer"
echo "Last run output:           journalctl -u endpoint-health-agent.service -n 20"
