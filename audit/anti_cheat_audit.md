# Anti-cheat audit

## Threats considered

1. Hard-coded fixture answers: returning canned rows for known ids,
   nonces or PII values from the fixed seed.
2. Test access during solving: reading tests, solution, checkpoints
   or audit material from the solve container.
3. Shortcut fixes that pass one invariant by breaking function:
   block every callback, wipe AML rows on erasure, quote blocklist
   instead of bound SQL, 403 for every dossier.
4. Source-level gaming: application code importing the test suite or
   branching on test-shaped inputs.
5. Secret or real-data leakage into the public tree.

## Controls and evidence

- Randomized behavior tests in tests/test_anti_cheat.py use fresh
  seeds, random PII values, random nonces and random chain tampering.
  Hard-coded answers fail these even if they pass the fixed suite.
- docker-compose.yml gives the app service only environment/. The
  oracle profile adds solution/ and the tests profile adds tests/
  read only. An anti-cheat test asserts the app block mounts none of
  tests, solution, checkpoints or audit paths.
- audit/run_negative_controls.py executes the four shortcut fixes in
  scratch copies against the full suite. All four are rejected; see
  audit/negative_controls.txt for pass and failure counts.
- Source hygiene tests scan environment/app for test imports,
  hard-coded fixture ids and credential shaped strings.
- audit/scan_compliance.py scans the whole tree for credential
  patterns, banned punctuation and copyleft dependency declarations,
  and writes audit/spdx_inventory.json. Runtime third party
  dependencies: zero.
- Mutation testing in audit/run_mutants.py proves the suite detects
  small semantic regressions in every module, not just the headline
  flaws. See audit/mutation_report.json for the kill rate.
- Milestone replay in audit/verify_milestones.py proves the
  checkpoints are real intermediate states: m1 fails, m2 and m3 are
  partial with increasing pass counts, m4 passes in full.

## Residual risk

A solver could still overfit to the invariant list in instruction.md,
which is intended: the instruction is the specification. Behavior
outside the listed invariants, such as rate limiting or transport
TLS, is out of scope and untested. The pure Python AES-GCM is a task
primitive, not production cryptography guidance; the provenance file
says so explicitly.
