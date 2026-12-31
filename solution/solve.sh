#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
PATCH_NAME="reference.patch"
if [ "${ALT:-0}" = "1" ]; then
  PATCH_NAME="alt_impl.patch"
fi
if grep -q "authorize_partner" environment/app/partner_auth.py \
   && grep -q "compare_digest" environment/app/partner_auth.py; then
  echo "solution patch already applied"
  exit 0
fi
python3 -B solution/apply_patch.py "solution/$PATCH_NAME"
echo "$PATCH_NAME applied"
