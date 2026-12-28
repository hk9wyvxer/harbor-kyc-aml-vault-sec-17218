#!/usr/bin/env bash
# Apply the reference hardening patch to environment/app.
# Idempotent: a second run detects the applied state and exits 0.
set -euo pipefail
cd "$(dirname "$0")/.."
if grep -q "authorize_partner" environment/app/partner_auth.py \
   && grep -q "compare_digest" environment/app/partner_auth.py; then
  echo "reference patch already applied"
  exit 0
fi
patch -p1 --forward < solution/reference.patch
echo "reference patch applied"
