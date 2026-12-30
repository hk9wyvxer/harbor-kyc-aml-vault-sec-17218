#!/bin/sh
set -u
cd "$(dirname "$0")/../.."
export PYTHONDONTWRITEBYTECODE=1
tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT INT TERM
python3 -B - >"$tmp_file" 2>&1 <<'PY'
import sys; sys.path.insert(0, 'environment')
from app import sar_chain
from app.store import Store
store = Store().seed(n=32, seed=417218)
digest = sar_chain.append_event(store, 'review', 3, 'analyst', {'step': 'm4'})
assert len(digest) == 64
assert sar_chain.verify_chain(store) is True
print('m4 chain head', digest[:16])
store.close()
PY
code=$?
cat "$tmp_file"
if [ "$code" -ne 0 ]; then
  echo "m4 verify failed exit_code=$code"
  exit 1
fi
echo "m4 verify ok"
