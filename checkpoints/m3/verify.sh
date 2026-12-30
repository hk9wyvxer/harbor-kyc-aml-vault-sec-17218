#!/bin/sh
set -u
cd "$(dirname "$0")/../.."
export PYTHONDONTWRITEBYTECODE=1
tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT INT TERM
python3 -B - >"$tmp_file" 2>&1 <<'PY'
import sys; sys.path.insert(0, 'environment')
from app import aes_gcm
ct, tag = aes_gcm.encrypt(bytes(32), bytes(12), bytes(16))
assert ct.hex() == 'cea7403d4d606b6e074ec5d3baf39d18', ct.hex()
assert tag.hex() == 'd0d1c8a799996bf0265b98b5d48ab919', tag.hex()
assert aes_gcm.decrypt(bytes(32), bytes(12), ct, tag) == bytes(16)
print('m3 aes vector ok')
PY
code=$?
cat "$tmp_file"
if [ "$code" -ne 0 ]; then
  echo "m3 verify failed exit_code=$code"
  exit 1
fi
echo "m3 verify ok"
