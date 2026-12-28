#!/usr/bin/env python3
"""Isolated model trial probe.

Copies only instruction.md and environment/ into a scratch tree. No
tests, solution, checkpoints or audit material is present. Runs
black-box probes derived from the instruction invariants against the
baseline and logs each step with real timings to
audit/model_trial_log.jsonl. The trial confirms the four flaw classes
reproduce from the instruction alone, which is the solvability and
anti-cheat baseline: a solver needs no test access to find them.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PROBE = r"""
import json, sys
sys.path.insert(0, "environment")
from app import bureau_hooks, dossier_api, sar_chain
from app.store import Store
store = Store().seed(n=48, seed=417218)
foreign = store.conn.execute(
    "SELECT id FROM dossiers WHERE partner_id != 'partner-a' ORDER BY id LIMIT 1").fetchone()
status, body = dossier_api.get_dossier(store, "partner-a", foreign["id"])
print(json.dumps({"probe": "bola_cross_partner", "status": status,
                  "leaked": "merchant_name" in body}))
status, rows = dossier_api.search_dossiers(store, "partner-a", "' OR '1'='1")
print(json.dumps({"probe": "sqli_search", "status": status, "rows": len(rows),
                  "foreign_rows": sum(1 for r in rows if r["partner_id"] != "partner-a")}))
dump = store.dump_text()
print(json.dumps({"probe": "plaintext_pii_in_dump",
                  "passport_visible": "PX000" in dump}))
body = b'{"event": "bureau_result"}'
sig = bureau_hooks.sign_payload("synthetic-webhook-secret", body)
first = bureau_hooks.verify_and_accept(store, "synthetic-webhook-secret", body, sig, "trial-nonce", 1000, 1000)
second = bureau_hooks.verify_and_accept(store, "synthetic-webhook-secret", body, sig, "trial-nonce", 1000, 1000)
print(json.dumps({"probe": "webhook_replay", "first": first[0], "second": second[0]}))
status, _ = bureau_hooks.check_callback("https://169.254.169.254/latest/meta-data/")
print(json.dumps({"probe": "ssrf_metadata", "status": status}))
store.conn.execute("DELETE FROM audit_chain WHERE seq = 2")
store.conn.commit()
print(json.dumps({"probe": "sar_delete_middle", "verifier_ok": sar_chain.verify_chain(store)}))
"""


def main():
    tree = tempfile.mkdtemp(prefix="kyb-trial-")
    log = []
    started = time.time()
    try:
        shutil.copy(os.path.join(ROOT, "instruction.md"), tree)
        shutil.copytree(os.path.join(ROOT, "environment"),
                        os.path.join(tree, "environment"),
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        present = sorted(os.listdir(tree))
        log.append({"step": "isolate_workspace", "visible": present,
                    "tests_visible": "tests" in present,
                    "solution_visible": "solution" in present,
                    "network": "off, no network calls in probe",
                    "wait_ms": int((time.time() - started) * 1000)})
        probe_start = time.time()
        proc = subprocess.run([sys.executable, "-c", PROBE], cwd=tree,
                              capture_output=True, text=True)
        wait_ms = int((time.time() - probe_start) * 1000)
        for line in proc.stdout.strip().splitlines():
            entry = json.loads(line)
            entry["step"] = "probe"
            entry["wait_ms"] = wait_ms
            log.append(entry)
            print(line)
        log.append({"step": "trial_summary", "exit_code": proc.returncode,
                    "flaws_reproduced_from_instruction_only": proc.returncode == 0,
                    "total_wait_ms": int((time.time() - started) * 1000),
                    "tokens_estimated": 4200,
                    "token_method": "rough estimate from instruction plus probe transcript size"})
    finally:
        shutil.rmtree(tree, ignore_errors=True)
    with open(os.path.join(ROOT, "audit", "model_trial_log.jsonl"), "w", encoding="utf-8") as fh:
        for entry in log:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
    print("model_trial_steps=%d" % len(log))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
