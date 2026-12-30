# harbor_kyc_aml_vault_sec_17218

Version 3.0.0. Scope: one Harbor task. Harden a merchant KYB/KYC and
AML gateway across partner isolation, filter SQL handling, subject
PII storage and erasure, webhook authenticity and callback policy,
and the SAR audit chain, while AML tier rollups stay exact.

Dependencies are pinned in requirements.lock. Direct drivers are
pg8000 1.31.2 and redis 5.2.1. Transitive pins are python-dateutil,
scramp, asn1crypto and six. Compose runs PostgreSQL 16.4, Redis 7.2
and the API on port 8080 over an internal bridge network. Offline
runs use sqlite plus a memory cache fallback when no Redis host is
configured.

Timeline from the winning bid: 54 hours. M1 seed and baseline, M2
partner isolation, M3 PII vault, M4 webhooks and SAR chain, M5 tests
and mutation evidence, M6 compliance and audit pack.

Non-goals: real PII, live KYC bureaus, legal sign-off, production
KMS, hosting.

## Run offline

    python3 -B -m unittest discover -s tests -v

The starting code fails that suite. The reference and alternate
patches in solution/ pass the same suite with different mechanisms.
Apply a patch only in a scratch copy when checking oracle behavior.

## Run live Compose

    docker compose up --build -d db cache api
    docker compose run --rm verify

The api service seeds 2400 synthetic dossiers, mirrors them into
PostgreSQL through pg8000, writes seed and rollup keys into Redis,
and serves /health plus the business routes through
ThreadingHTTPServer. The verify service waits for healthy db, cache
and api services, then runs offline, anti-cheat and live integration
tests. The solve service mounts only environment/.

## Audit

    bash audit/verify_all.sh

That replays the starting baseline, reference, alternate, negative
controls, mutants, milestone checkpoints, SPDX and compliance scans,
reproducibility hashes and SHA256SUMS, writing measured outputs into
audit/. Checkpoint verify scripts use python3 -B, redirect output to
temporary files, and exit non-zero on failure without pipelines.

Docker availability varies by sandbox. When Docker is absent, the
offline suite and static Compose checks still run, and live Compose
results must be reported as not executed rather than inferred.
