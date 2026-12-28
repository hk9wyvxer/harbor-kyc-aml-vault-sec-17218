#!/usr/bin/env bash
# Full audit replay. Local path needs no Docker: python3.12 stdlib only.
# Writes real measured outputs into audit/ and exits non-zero on any
# failed gate. Container path: docker compose run oracle, then tests.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
PY="${PYTHON:-python3}"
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
  start="$("$PY" -c 'import time; print(time.time())')"
  (cd "$tree" && "$PY" -m unittest discover -s tests > run.log 2>&1)
  code=$?
  end="$("$PY" -c 'import time; print(time.time())')"
  {
    echo "variant=$label patch=$patch exit_code=$code"
    "$PY" -c "print('seconds=%.3f' % ($end - $start))"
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
"$PY" audit/run_negative_controls.py || fail=1
echo "== mutation testing"
"$PY" audit/run_mutants.py || fail=1
echo "== milestone checkpoint replay"
"$PY" audit/verify_milestones.py || fail=1
echo "== isolated model trial"
"$PY" audit/run_model_trial.py || fail=1
echo "== SPDX and compliance scan"
"$PY" audit/scan_compliance.py || fail=1

echo "== reproducibility: seed 417218 twice"
db1="$(mktemp -u).db"
db2="$(mktemp -u).db"
{
  "$PY" environment/seed_kyb.py --db "$db1" --rows 2400 --seed 417218
  "$PY" environment/seed_kyb.py --db "$db2" --rows 2400 --seed 417218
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
"$PY" "$tree/environment/seed_kyb.py" --db "$tree/kyb.db" --rows 48 --seed 417218
PYTHONPATH="$tree/environment" "$PY" -m app.sar_chain verify "$tree/kyb.db" || fail=1
"$PY" -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DELETE FROM audit_chain WHERE seq = 2'); c.commit()" "$tree/kyb.db"
if PYTHONPATH="$tree/environment" "$PY" -m app.sar_chain verify "$tree/kyb.db"; then
  echo "tampered chain was not detected"
  fail=1
else
  echo "tampered chain detected with non-zero exit"
fi
rm -rf "$tree"

echo "== SHA256SUMS"
find . -type f -not -path "./.git/*" -not -name SHA256SUMS \
  -not -path "*/__pycache__/*" -not -name "*.pyc" -not -name "*.db" \
  | sort | sed "s|^\./||" | xargs sha256sum > audit/SHA256SUMS
if sha256sum -c audit/SHA256SUMS > /tmp/kyb-sha-check.txt; then
  echo "sha256_files=$(wc -l < audit/SHA256SUMS) sha256_ok=true"
else
  echo "sha256 check failed"
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "verify_all=FAIL"
  exit 1
fi
echo "verify_all=PASS"
