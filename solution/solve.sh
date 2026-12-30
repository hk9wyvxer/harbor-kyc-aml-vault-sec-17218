#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
if grep -q "authorize_partner" environment/app/partner_auth.py \
   && grep -q "compare_digest" environment/app/partner_auth.py; then
  echo "reference patch already applied"
  exit 0
fi
python3 -B solution/apply_patch.py solution/reference.patch
echo "reference patch applied"
