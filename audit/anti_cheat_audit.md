# Anti-cheat audit

Version 3.0.0 controls and evidence.

Threats considered:

1. Hard-coded fixture answers for known ids, nonces or PII values.
2. Answer access during solving through container mounts.
3. Shortcut fixes that pass one invariant by breaking function.
4. Source gaming through test imports or test shaped branches.
5. Secret or real data leakage into the public tree.
6. Unverified infrastructure that never talks to PostgreSQL, Redis or TCP.

Controls:

Randomized behavior tests use fresh seeds, random PII values, random
nonces and random chain tampering. Source hygiene tests parse imports
with an allowlist built from sys.stdlib_module_names minus subprocess,
ctypes, pty and multiprocessing, plus pg8000, redis and app. Answer
path markers are checked as path strings in application source.

Compose gives solve only the environment mount. Api mounts
environment read only. Verify mounts environment and tests read only
and waits for healthy PostgreSQL, Redis and api services. Live
integration tests read PostgreSQL rows through pg8000, Redis keys,
TTL and INFO stats through redis-py, and HTTP responses through
urllib over TCP. They run when REQUIRE_LIVE_INFRA=1 or PGHOST exists.

Negative controls execute four shortcut fixes in scratch copies and
must all be rejected. Mutation testing executes semantic mutants on
the reference implementation with a 95 percent kill gate. Milestone
checkpoints contain verify scripts only, with no duplicated
application code. Compliance scanning supports an output directory
outside the tree so checkpoint checks do not dirty tracked files.

Residual risk: a solver can overfit to the invariant list in
instruction.md, which is the specification. Transport TLS and
production KMS remain out of scope for the synthetic task.
