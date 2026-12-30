#!/bin/sh
set -u
cd "$(dirname "$0")/../.."
export PYTHONDONTWRITEBYTECODE=1
tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT INT TERM
python3 -B - >"$tmp_file" 2>&1 <<'PY'
import subprocess, sys, tempfile
with tempfile.TemporaryDirectory() as tmp:
    proc = subprocess.run([sys.executable, '-B', 'audit/scan_compliance.py', '--out-dir', tmp])
    raise SystemExit(proc.returncode)
PY
code=$?
cat "$tmp_file"
if [ "$code" -ne 0 ]; then
  echo "m6 verify failed exit_code=$code"
  exit 1
fi
echo "m6 verify ok"
