#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
PY="${PYTHON:-python3}"
export PYTHONDONTWRITEBYTECODE=1
fail=0

run_variant() {
  local label="$1" patch="$2" out="$3" expect="$4"
  local tree
  tree="$(mktemp -d)"
  cp -r "$ROOT/." "$tree/"
  rm -rf "$tree/.git"
  find "$tree" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
  if [ "$patch" != "none" ]; then
    (cd "$tree" && patch -p1 -s --forward < "$patch") || fail=1
  fi
  local start end code
  start="$("$PY" -B -c 'import time; print(time.time())')"
  (cd "$tree" && env -u PGHOST -u REDIS_HOST -u REQUIRE_LIVE_INFRA -u API_BASE_URL "$PY" -B -m unittest discover -s tests > run.log 2>&1)
  code=$?
  end="$("$PY" -B -c 'import time; print(time.time())')"
  {
    echo "variant=$label patch=$patch exit_code=$code"
    "$PY" -B -c "print('seconds=%.3f' % ($end - $start))"
    grep -E "^(Ran|OK|FAILED)" "$tree/run.log" || true
    tail -n 3 "$tree/run.log"
  } > "$out"
  cat "$out"
  if [ "$expect" = "zero" ] && [ "$code" -ne 0 ]; then fail=1; fi
  if [ "$expect" = "nonzero" ] && [ "$code" -eq 0 ]; then fail=1; fi
  rm -rf "$tree"
}

echo "== nop baseline must fail"
run_variant nop none audit/nop_result.txt nonzero
echo "== reference oracle must pass"
run_variant reference solution/reference.patch audit/oracle_result.txt zero
echo "== alternate implementation must pass"
run_variant alt_impl solution/alt_impl.patch audit/alt_impl_result.txt zero

echo "== negative controls must be rejected"
"$PY" -B audit/run_negative_controls.py || fail=1
echo "== mutation testing"
"$PY" -B audit/run_mutants.py || fail=1
echo "== milestone checkpoint replay"
"$PY" -B audit/verify_milestones.py || fail=1
echo "== SPDX and compliance scan"
"$PY" -B audit/scan_compliance.py || fail=1

echo "== reproducibility: seed 417218 twice"
db1="$(mktemp -u).db"
db2="$(mktemp -u).db"
{
  "$PY" -B environment/seed_kyb.py --db "$db1" --rows 2400 --seed 417218
  "$PY" -B environment/seed_kyb.py --db "$db2" --rows 2400 --seed 417218
} > audit/repro_hashes.txt
rm -f "$db1" "$db2"
cat audit/repro_hashes.txt
first="$(sed -n 1p audit/repro_hashes.txt)"
second="$(sed -n 2p audit/repro_hashes.txt)"
if [ "$first" = "$second" ]; then
  echo "repro_identical=true" >> audit/repro_hashes.txt
else
  echo "repro_identical=false" >> audit/repro_hashes.txt
  fail=1
fi

echo "== SAR verifier CLI on tampered database"
tree="$(mktemp -d)"
cp -r "$ROOT/." "$tree/"
rm -rf "$tree/.git"
(cd "$tree" && patch -p1 -s --forward < solution/reference.patch) || fail=1
"$PY" -B "$tree/environment/seed_kyb.py" --db "$tree/kyb.db" --rows 48 --seed 417218
PYTHONPATH="$tree/environment" "$PY" -B -m app.sar_chain verify "$tree/kyb.db" || fail=1
"$PY" -B -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DELETE FROM audit_chain WHERE seq = 2'); c.commit()" "$tree/kyb.db"
if PYTHONPATH="$tree/environment" "$PY" -B -m app.sar_chain verify "$tree/kyb.db"; then
  echo "tampered chain was not detected"
  fail=1
else
  echo "tampered chain detected with non-zero exit"
fi
rm -rf "$tree"

echo "== SHA256SUMS"
"$PY" -B audit/write_sha256sums.py || fail=1
"$PY" -B audit/write_sha256sums.py --check || fail=1

if [ "$fail" -ne 0 ]; then
  echo "verify_all=FAIL"
  exit 1
fi
echo "verify_all=PASS"
