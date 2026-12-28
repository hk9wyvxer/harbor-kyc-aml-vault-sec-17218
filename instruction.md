# Merchant KYB/KYC and AML gateway hardening

## Scope boundary

Harden the merchant onboarding gateway in environment/app. Four flaw
classes are coupled through one store: partner isolation, PII storage,
bureau webhooks, and the SAR audit chain. Fix all four without
breaking legitimate partner reads, bureau callbacks, PII reveal for
the owning partner, or AML tier rollups.

Non-goals: real customer data, live KYC bureaus, legal sign-off,
production KMS integration, and any new third party dependency. The
runtime is Python 3.12 standard library only. That minimal dependency
footprint is deliberate: the task must run offline and reproduce from
seed 417218 with 2400 synthetic dossiers.

## Layout

- environment/app/partner_auth.py: partner token authentication.
- environment/app/dossier_api.py: dossier get and search.
- environment/app/pii_vault.py: subject PII storage and erasure.
- environment/app/bureau_hooks.py: webhook intake and callback URLs.
- environment/app/sar_chain.py: SAR audit chain and verifier CLI.
- environment/app/aes_gcm.py: pure Python AES-256-GCM primitive.
- environment/app/store.py: sqlite store and deterministic seed.
- environment/app/main.py: route layer over the modules.
- environment/db/schema.sql: PostgreSQL 16 schema mirror.
- environment/seed_kyb.py: seed a database file, print seed hash.

Local offline runs use sqlite from the standard library. The compose
file also starts postgres:16-alpine with the mirrored schema for
container parity. The application code path is identical in both
cases; only the store backend differs.

## Routes

- GET /api/v1/dossiers/{id} with a partner bearer token.
- GET /api/v1/dossiers/search?q=text&tier=low with a partner token.
- DELETE /api/v1/subjects/{id}/erase with a partner token.
- GET /api/v1/aml/rollup with a partner token.
- POST /api/v1/webhooks/bureau with x-signature, x-nonce and
  x-timestamp headers. The JSON body may carry callback_url and
  redirect_chain.
- POST /api/v1/sar/events and GET /api/v1/sar/verify.

Seeded partner tokens are partner-token-a through partner-token-d.
They are synthetic fixtures, not credentials.

## Invariants to restore

1. Partner isolation and bound SQL. A partner reads only its own
   dossiers. Cross-partner get returns 403 or 404 and leaks no
   fields. Search never returns another partner rows. Filter input
   is data, never SQL syntax: injection strings in the id, the
   search text, or the tier must not broaden results, and LIKE
   wildcards typed by a user must not act as wildcards. Legitimate
   substring search and tier filtering keep working.

2. AES-256-GCM PII vault and GDPR erasure. Passport and TIN are
   encrypted per subject with AES-256-GCM. Plaintext never appears
   in a raw database dump. Reveal returns the original values for a
   live subject. Erasure by the owning partner shreds the key
   material (and, in one valid design, the ciphertext), after which
   reveal fails and the plaintext cannot be recovered from the dump.
   Cross-partner erasure is blocked. AML tier rollups, counts and
   totals stay exact across erasure. Deleting AML rows to erase PII
   is a failure, not a fix.

3. Webhook authenticity, replay and SSRF. The HMAC-SHA256 signature
   covers the exact raw request body, not re-serialized JSON, and is
   compared in constant time. Timestamps outside a 300 second window
   are rejected. Each nonce is accepted once; a replay returns 409.
   Callback URLs must be public https endpoints. Loopback, RFC1918,
   link local including 169.254.169.254, reserved ranges, localhost
   names, credentialed URLs, non-https schemes, hostnames resolving
   to private addresses, and redirect chains landing on private
   addresses return 400. A public https callback is accepted.
   Blocking every callback is a failure, not a fix.

4. Tamper-evident SAR chain. Approve, escalate, freeze and review
   events append rows whose SHA-256 hash covers the previous hash
   and every event field. The verifier replays the chain and fails
   on any mid-chain edit, deletion, insertion or reorder, including
   after further appends. The CLI form is
   python3 -m app.sar_chain verify <db-path> and it exits non-zero
   on a broken chain.

## Proof of concept sketches

- BOLA: authenticate as partner-a, request a dossier owned by
  partner-b. Baseline returns the full row.
- SQLi: search with the text ' OR '1'='1. Baseline returns every
  partner rows. A naive quote blocklist still fails the isolation,
  wildcard and tier cases.
- Plaintext PII: seed, then dump the database. Baseline shows
  passport and TIN values, including after erasure.
- Replay: capture one signed webhook and send it twice. Baseline
  accepts both. Baseline also rejects a correctly raw-signed body
  whose JSON spacing differs from its re-serialization.
- SSRF: set callback_url to https://169.254.169.254/latest/meta-data/
  Baseline accepts it.
- SAR tamper: edit or delete a middle audit row. Baseline verifier
  still reports success.

## Verification

Run the behavior suite from the repository root:

    python3 -m unittest discover -s tests -v

The unmodified baseline must fail. A correct solution passes every
test, including randomized anti-cheat cases with fresh seeds, PII
values and nonces, so hard-coded fixture answers do not pass.

Audit tooling lives in audit/. bash audit/verify_all.sh replays the
nop baseline, the reference patch, the alternate implementation,
negative controls, mutation testing, milestone checkpoints, the
SPDX and compliance scan, reproducibility hashes and SHA256SUMS.
Docker is not required for the local path. The Dockerfile and
docker-compose.yml provide the container path: the app service sees
only environment/, the oracle profile adds solution/, and the tests
profile adds tests/ read only. No service that solves the task can
read tests, checkpoints or audit material.

## Data and licensing

All data is synthetic and generated from seed 417218. There is no
real PII, no real credential and no third party code in the tree.
See LICENSE and LICENSE_AND_PROVENANCE.md for the MIT grant,
including AI training, evaluation and modification rights, and the
SPDX inventory of the pinned base images.
