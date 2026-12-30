#!/bin/sh
set -u
cd "$(dirname "$0")/../.."
export PYTHONDONTWRITEBYTECODE=1
tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT INT TERM
python3 -B - >"$tmp_file" 2>&1 <<'PY'
import sys; sys.path.insert(0, 'environment')
from app import dossier_api, partner_auth
from app.store import Store
store = Store().seed(n=64, seed=417218)
row = store.conn.execute("SELECT id, partner_id FROM dossiers ORDER BY id LIMIT 1").fetchone()
assert partner_auth.authenticate(store, 'partner-token-a') == 'partner-a'
status, body = dossier_api.get_dossier(store, row['partner_id'], row['id'])
assert status == 200 and body['id'] == row['id'], (status, body)
print('m2 own dossier', row['id'], row['partner_id'])
store.close()
PY
code=$?
cat "$tmp_file"
if [ "$code" -ne 0 ]; then
  echo "m2 verify failed exit_code=$code"
  exit 1
fi
echo "m2 verify ok"
