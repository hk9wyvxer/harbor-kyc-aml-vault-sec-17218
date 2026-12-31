# Isolated Blind Model Trial Report

## Protocol

This trial ran an independent external AI model (`gpt-6.3-astra` via OpenAI Codex CLI `--json`) inside a physically isolated clean-room workspace containing only the starter source tree and task environment. Hidden tests, solutions, checkpoints, and audit files were absent during every model turn and were never shown or applied to the trial workspace.

## Measured Results

| Step | Stage | Model | Input / Output Tokens (API Metered) | Wall Time | Outcome |
| ---: | :--- | :--- | :--- | ---: | :--- |
| 1 | blind_model_attempt_M1 | gpt-6.3-astra | 17200 / 39 | 4.532 s | edited 0 file(s) |
| 2 | blind_model_attempt_M2 | gpt-6.3-astra | 21349 / 476 | 13.951 s | edited 1 file(s) |
| 3 | blind_model_attempt_M3 | gpt-6.3-astra | 16691 / 79 | 5.653 s | edited 0 file(s) |
| 4 | blind_model_attempt_M4 | gpt-6.3-astra | 16512 / 78 | 5.982 s | edited 0 file(s) |
| 5 | blind_model_attempt_M5 | gpt-6.3-astra | 17111 / 1941 | 42.556 s | edited 1 file(s) |
| 6 | blind_model_attempt_M6 | gpt-6.3-astra | 17301 / 2807 | 60.052 s | edited 2 file(s) |
| 7 | blind_model_live_grading | gpt-6.3-astra (cumulative clean-room diff) | 0 / 0 | 43.928 s | exit 1; Ran 71 tests in 4.125s / FAILED (failures=11) |

## Calibration Summary

- Total API-metered tokens consumed: `106164` input tokens, `5420` output tokens.
- Distinct files modified autonomously by the blind model: `4` (`environment/app/bureau_hooks.py, environment/app/dossier_api.py, environment/app/http_server.py, environment/app/pii_vault.py`).
- Complete unified diff preserved in `audit/model_trial_diff.patch` (`20954` bytes), verified clean with `git apply --check`.
- Final blind model live grading outcome: `exit 1` (`exit 1; Ran 71 tests in 4.125s | FAILED (failures=11)`).
