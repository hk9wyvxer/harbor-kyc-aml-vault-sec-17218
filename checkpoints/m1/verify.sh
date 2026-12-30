#!/bin/sh
set -u
cd "$(dirname "$0")/../.."
export PYTHONDONTWRITEBYTECODE=1
tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT INT TERM
python3 -B - >"$tmp_file" 2>&1 <<'PY'
import sys; sys.path.insert(0, 'environment')
from app.store import Store
store = Store().seed(n=240, seed=417218)
counts = store.table_counts()
assert counts['partners'] == 4, counts
assert counts['dossiers'] == 240, counts
assert counts['subjects'] == 240, counts
print('m1 seed counts', counts)
store.close()
PY
code=$?
cat "$tmp_file"
if [ "$code" -ne 0 ]; then
  echo "m1 verify failed exit_code=$code"
  exit 1
fi
echo "m1 verify ok"
