#!/bin/bash
# Run from an administrator-controlled release directory. See README for wheel verification.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset PYTHONPATH PYTHONHOME
SERVER=""
WHEEL=""
DIGEST=""
CA_BUNDLE=""
PREFIX=/opt/endpoint-health-agent
CONFIG=/etc/endpoint-health-agent/agent.json
QUEUE=/var/lib/endpoint-health-agent/queue
ENROLL_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --wheel) WHEEL="$2"; shift 2 ;;
    --sha256) DIGEST="$2"; shift 2 ;;
    --code-stdin) ENROLL_ARGS+=(--code-stdin); shift ;;
    --ca-bundle) CA_BUNDLE="$2"; shift 2 ;;
    *) echo "unknown option" >&2; exit 2 ;;
  esac
done
if [[ $EUID -ne 0 || "$SERVER" != https://* || ! "$DIGEST" =~ ^[[:xdigit:]]{64}$ || ! -f "$WHEEL" ]]; then
  echo "as root: $0 --server HTTPS_URL --wheel FILE --sha256 HASH [--ca-bundle PEM] [--code-stdin]" >&2
  exit 2
fi
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
python3 -I - "$PREFIX" "$(dirname "$CONFIG")" "$QUEUE" "$SOURCE_DIR" "${CA_BUNDLE:-/}" <<'PY'
import os, pathlib, stat, sys
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11 or later is required")
for value in sys.argv[1:]:
    path = pathlib.Path(os.path.abspath(value))
    for part in (path, *path.parents):
        try:
            st = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise SystemExit(f"Untrusted installation path: {part}")
PY

# Start with a new environment. Never execute a pre-existing venv as root.
install -d -m 0700 "$PREFIX" "$(dirname "$CONFIG")" "$QUEUE"
stage=$(mktemp -d "$PREFIX/stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
name=$(basename "$WHEEL")
[[ "$name" =~ ^endpoint_health_agent-[a-zA-Z0-9._-]+\.whl$ ]] || exit 2
cp -- "$WHEEL" "$stage/$name"
printf '%s  %s\n' "$DIGEST" "$stage/$name" | sha256sum --check --status
mkdir -m 0700 "$PREFIX/venv"
python3 -I -m venv "$PREFIX/venv"
PYTHON="$PREFIX/venv/bin/python"
"$PYTHON" -I -m pip --isolated install --no-cache-dir --only-binary=:all: --require-hashes -r "$SOURCE_DIR/requirements-agent.lock"
"$PYTHON" -I -m pip --isolated install --no-index --no-deps "$stage/$name"
"$PYTHON" -I -m pip --isolated check

if [[ -n "$CA_BUNDLE" ]]; then
  install -m 0600 "$CA_BUNDLE" "$PREFIX/ca.pem"
  ENROLL_ARGS+=(--ca-bundle "$PREFIX/ca.pem")
fi
"$PYTHON" -I -m eha_agent enroll --server "$SERVER" --config "$CONFIG" --queue-dir "$QUEUE" "${ENROLL_ARGS[@]}"
install -m 0644 "$SOURCE_DIR/install/linux/endpoint-health-agent.service" /etc/systemd/system/
install -m 0644 "$SOURCE_DIR/install/linux/endpoint-health-agent.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now endpoint-health-agent.timer
systemctl start endpoint-health-agent.service
echo "Installed. Check status with systemctl status endpoint-health-agent.timer"
