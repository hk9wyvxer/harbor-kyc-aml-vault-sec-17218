# Checkpoint m1: Vulnerable baseline

All four flaw classes reproduce: BOLA and SQLi, plaintext PII with flag-only erasure, webhook replay and SSRF, mutable SAR chain.

Replay with audit/verify_milestones.py, which copies this app tree over a scratch environment and runs the full test suite.
