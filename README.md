# harbor_kyc_aml_vault_sec_17218

Scope: one Harbor task. Harden a merchant KYB/KYC and AML gateway
against partner BOLA, filter SQLi, plaintext PII with flag-only GDPR
erasure, webhook replay and SSRF, and a mutable SAR audit chain,
while AML tier rollups stay exact.

Dependencies: Python 3.12 standard library only at runtime. Zero
third party packages. Container path uses python:3.12-slim plus
postgres:16-alpine for schema parity. Local path uses sqlite.

Timeline from the winning bid: 54 hours. M1 baseline 0 to 10h,
M2 to M4 hardening 10 to 26h, tests and negative controls 26 to 38h,
mutation, trial and audit 38 to 54h.

Non-goals: real PII, live KYC bureaus, legal sign-off, production
KMS, hosting.

## Run locally, no Docker needed

    python3 -m unittest discover -s tests -v

The baseline fails that suite. Apply the reference fix in a scratch
copy, or run the oracle in place:

    bash solution/solve.sh
    python3 -m unittest discover -s tests -v

The alternate implementation is solution/alt_impl.patch and passes
the same suite with different mechanisms: existence-hiding 404s,
Python-side search filtering, salt-derived subject keys with
ciphertext overwrite, atomic nonce insert, and a JSON-list SAR
digest with a named genesis.

## Audit

    bash audit/verify_all.sh

That replays nop, reference, alternate, negative controls, mutants,
milestone checkpoints, SPDX and compliance scans, reproducibility
hashes and SHA256SUMS, writing real measured outputs into audit/.

Docker was not available in the authoring sandbox, so container
builds were not timed locally. Dockerfile and docker-compose.yml are
provided for container runs; every number in audit/ comes from the
offline local path.
