# Merchant KYB/KYC and AML gateway hardening

Version 3.0.0. Scope boundary: harden the merchant onboarding gateway
in environment/app across partner isolation, PII storage, bureau
webhooks and the SAR audit chain, while legitimate partner reads,
bureau callbacks, PII reveal for the owning partner and AML tier
rollups keep working.

Non-goals: real customer data, live KYC bureaus, legal sign-off and
production KMS integration. Data is synthetic, generated from seed
417218 with 2400 dossiers. The dependency footprint is two direct
drivers pinned in requirements.lock: pg8000 1.31.2 for PostgreSQL and
redis 5.2.1 for Redis, plus their pinned transitive packages.

## Runtime layout

environment/app contains the route layer and domain modules. The main
entry imports and calls configuration, validation, serialization,
metrics, rate limiting, cache, PostgreSQL mirror, HTTP transport,
health, risk, analytics, presentation, idempotency, time, audit
export and seed catalog modules. db/init/001_schema.sql is the single
PostgreSQL schema file. fixtures/seed_manifest.json records the seed
contract. The Dockerfile installs requirements.lock with pip, copies
only environment, db/init, fixtures and instruction.md, and starts
the API on port 8080.

Docker Compose defines an internal bridge network with five services.
db runs postgres:16.4-alpine and waits on pg_isready. cache runs
redis:7.2-alpine and waits on redis-cli ping. api builds the image,
mounts environment read only, seeds 2400 rows, mirrors tables to
PostgreSQL through pg8000.dbapi, writes seed and rollup keys to Redis
through redis.Redis, and serves ThreadingHTTPServer on port 8080.
solve mounts only environment. verify mounts environment, tests and
the read only packaging metadata files Dockerfile, docker-compose.yml
and requirements.lock, waits for db, cache and api health, sets PGHOST=db,
REDIS_HOST=cache, API_BASE_URL=http://api:8080 and
REQUIRE_LIVE_INFRA=1, then runs the full unittest suite including
live integration checks against PostgreSQL, Redis and TCP HTTP.

Offline local runs use sqlite for route transactions and a memory
cache fallback only when REDIS_HOST is absent. When PGHOST or
REDIS_HOST is present, the real drivers are used and connections are
closed in finally blocks.

## Routes

GET /health returns component status. With live infrastructure it
probes PostgreSQL with SELECT 1 and Redis with PING, and returns 503
when a required component fails.

GET /api/v1/dossiers/{id} with a partner bearer token.
GET /api/v1/dossiers/search?q=text&tier=low with a partner token.
DELETE /api/v1/subjects/{id}/erase with a partner token.
GET /api/v1/aml/rollup with a partner token.
POST /api/v1/webhooks/bureau with x-signature, x-nonce and
x-timestamp headers. The JSON body may carry callback_url and
redirect_chain.
POST /api/v1/sar/events and GET /api/v1/sar/verify.

Seeded partner tokens are partner-token-a through partner-token-d.
They are synthetic fixtures.

## Behavior contract

1. Partner isolation and bound SQL. A partner reads only its own
dossiers. Cross-partner get returns 403 or 404 and leaks no fields.
Search never returns another partner rows. Filter input is data,
never SQL syntax: injection strings in the id, search text or tier
must not broaden results, and LIKE wildcards typed by a user must
not act as wildcards. Legitimate substring search and tier filtering
keep working.

2. AES-256-GCM PII vault and GDPR erasure. Passport and TIN are
encrypted per subject with AES-256-GCM. Plaintext never appears in a
raw sqlite dump or in PostgreSQL plaintext columns after mirroring.
Reveal returns the original values for a live subject. Erasure by the
owning partner shreds key material, after which reveal fails and the
plaintext cannot be recovered. Cross-partner erasure is blocked. AML
tier rollups, counts and totals stay exact across erasure.

3. Webhook authenticity, replay and SSRF. The HMAC-SHA256 signature
covers the exact raw request body and is compared in constant time.
Timestamps outside a 300 second window are rejected. Each nonce is
accepted once; a replay returns 409. Callback URLs must be public
https endpoints. Loopback, RFC1918, link local including
169.254.169.254, reserved ranges, localhost names, credentialed
URLs, non-https schemes, hostnames resolving to private addresses
and redirect chains landing on private addresses return 400. A
public https callback is accepted.

4. Tamper-evident SAR chain. Approve, escalate, freeze and review
events append rows whose SHA-256 hash covers the previous hash and
every event field. The verifier replays the chain and fails on any
mid-chain edit, deletion, insertion or reorder, including after
further appends. The CLI form is python3 -m app.sar_chain verify
with a database path argument, and it exits non-zero on a broken
chain.

5. Live infrastructure. Bootstrap mirrors partners, dossiers,
subjects, subject keys, AML rollups, webhook nonces, audit chain and
callback log into PostgreSQL. Erasure, webhook acceptance and SAR
append sync their changed tables. Redis holds kyb:seed with a TTL,
kyb:partners as a set, per partner rollup keys, accepted nonce
members and the SAR head hash. HTTP behavior must match route
behavior because the transport receives the main handle callback.

## Verification

Offline behavior suite from the repository root:

    python3 -B -m unittest discover -s tests -v

Live Compose suite:

    docker compose run --rm verify

The unmodified starting code must fail offline and live suites. A
correct solution passes every test, including randomized anti-cheat
cases with fresh seeds, PII values and nonces, plus live checks that
read PostgreSQL rows, Redis keys and TTL values, Redis INFO stats
command growth, and HTTP responses over TCP.

Audit tooling lives in audit/. bash audit/verify_all.sh replays the
starting baseline, reference patch, alternate implementation,
negative controls, mutation testing, milestone checkpoints, SPDX and
compliance scan, reproducibility hashes and SHA256SUMS.

## Data and licensing

All data is synthetic. See LICENSE and LICENSE_AND_PROVENANCE.md for
the MIT grant and the SPDX inventory of direct and transitive driver
dependencies in audit/spdx_inventory.json.
