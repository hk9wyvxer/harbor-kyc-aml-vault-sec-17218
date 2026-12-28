# Isolated model trial report

## Setup

audit/run_model_trial.py copies only instruction.md and environment/
into a scratch tree. Tests, solution, checkpoints and audit material
are not present, and the probe makes no network calls. The probe is
derived from the instruction invariants alone, the same position a
solver model starts in.

## What the trial showed

All four flaw classes reproduce from the instruction without test
access, recorded step by step in audit/model_trial_log.jsonl with
real wait_ms timings:

- Cross-partner dossier get returns 200 with the merchant name leaked.
- The SQLi search text returns rows owned by other partners.
- Passport values are visible in a raw database dump.
- A captured signed webhook is accepted twice; no replay defense.
- The cloud metadata callback URL is accepted.
- Deleting a middle SAR row still passes the baseline verifier.

## Interpretation

The task is solvable from the instruction: every invariant a solver
must restore is observable black-box, and every cheat shortcut named
in the instruction (block all callbacks, wipe AML rows, quote
blocklist, 403 for everything) is separately rejected by a negative
control in audit/negative_controls.txt. Randomized anti-cheat tests
use fresh seeds, PII values and nonces, so fixture memorization from
a trial run does not transfer.

## Limits

This is one author-side isolated trial, not a panel of independent
solver models. Token figures are rough estimates from transcript
size, labeled as such in the log. Docker was not available in the
authoring sandbox, so the trial ran on the local Python 3.12 path;
the compose file encodes the same isolation for container runs.
