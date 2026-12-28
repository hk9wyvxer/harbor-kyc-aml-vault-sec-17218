#!/usr/bin/env python3
"""Semantic mutation testing against the reference implementation.

Each mutant is applied to a scratch copy with solution/reference.patch
installed, then the targeted test class runs. A mutant is killed when
the suite fails. Writes audit/mutation_report.json with real timings.
"""
import json
import os, re, shutil, subprocess, sys, tempfile, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def scratch():
    dest = tempfile.mkdtemp(prefix="kyb-audit-")
    shutil.copytree(ROOT, dest, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", "*.db"))
    return dest

def apply_patch(tree, patch_rel):
    with open(os.path.join(tree, patch_rel), "rb") as fh:
        proc = subprocess.run(["patch", "-p1", "-s", "--forward"], cwd=tree,
                              stdin=fh, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError("patch failed %s: %s" % (patch_rel, proc.stdout + proc.stderr))

def run_tests(tree, pattern=None):
    cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests"]
    if pattern:
        cmd += ["-k", pattern]
    start = time.time()
    proc = subprocess.run(cmd, cwd=tree, capture_output=True, text=True)
    elapsed = time.time() - start
    out = proc.stdout + proc.stderr
    ran = 0
    m = re.search(r"Ran (\d+) test", out)
    if m:
        ran = int(m.group(1))
    failures = errors = 0
    m = re.search(r"FAILED \(failures=(\d+)(?:, errors=(\d+))?\)", out)
    if m:
        failures = int(m.group(1)); errors = int(m.group(2) or 0)
    m = re.search(r"FAILED \(errors=(\d+)\)", out)
    if m:
        errors = int(m.group(1))
    passed = ran - failures - errors
    return {"ran": ran, "passed": passed, "failures": failures, "errors": errors,
            "exit_code": proc.returncode, "seconds": round(elapsed, 3),
            "tail": "\n".join(out.strip().splitlines()[-4:])}

def mutate(tree, rel, old, new):
    path = os.path.join(tree, rel)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if old not in text:
        raise RuntimeError("mutant anchor missing in %s: %r" % (rel, old[:60]))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text.replace(old, new, 1))

APP = "environment/app/"
MUTANTS = [
    ("MUT-01", APP+"partner_auth.py", "return hmac.compare_digest(str(request_partner), str(owner_partner))", "return True", "TestPartnerIsolation", "authorize any partner"),
    ("MUT-02", APP+"partner_auth.py", "return row[\"id\"]\n    return None", "return row[\"id\"]\n    return \"partner-a\"", "TestPartnerIsolation", "unknown token authenticates as partner-a"),
    ("MUT-03", APP+"dossier_api.py", "return 403, {\"error\": \"forbidden\"}", "return 200, _row_dict(row)", "TestPartnerIsolation", "cross-partner get leaks row"),
    ("MUT-04", APP+"dossier_api.py", "WHERE partner_id = ?", "WHERE partner_id != ?", "TestPartnerIsolation", "search returns other partners"),
    ("MUT-05", APP+"dossier_api.py", "_escape_like(query or \"\")", "(query or \"\")", "TestPartnerIsolation", "LIKE wildcards not escaped"),
    ("MUT-06", APP+"dossier_api.py", "    if tier:\n        sql += \" AND tier = ?\"", "    if False:\n        sql += \" AND tier = ?\"", "TestPartnerIsolation", "tier filter ignored"),
    ("MUT-07", APP+"dossier_api.py", "return 404, {\"error\": \"not_found\"}", "return 200, {}", "TestPartnerIsolation", "missing dossier returns 200"),
    ("MUT-08", APP+"dossier_api.py", "pattern = \"%\" + _escape_like(query or \"\") + \"%\"", "pattern = \"%\"", "TestPartnerIsolation", "search text ignored"),
    ("MUT-09", APP+"pii_vault.py", "return base64.b64encode(nonce + tag + ciphertext).decode(\"ascii\")", "return value", "TestPiiVault", "PII stored as plaintext"),
    ("MUT-10", APP+"pii_vault.py", "store.conn.execute(\"DELETE FROM subject_keys WHERE subject_id = ?\", (subject_id,))", "pass", "TestPiiVault", "erasure keeps subject key"),
    ("MUT-11", APP+"pii_vault.py", "store.conn.commit()\n    return 200, {\"erased\": subject_id}", "store.conn.execute(\"DELETE FROM aml_rollups\")\n    store.conn.commit()\n    return 200, {\"erased\": subject_id}", "TestPiiVault", "erasure wipes AML rollups"),
    ("MUT-12", APP+"pii_vault.py", "if partner_id != row[\"partner_id\"]:", "if False:", "TestPiiVault", "cross-partner erasure allowed"),
    ("MUT-13", APP+"pii_vault.py", "return aes_gcm.decrypt(key, nonce, ciphertext, tag, aad).decode(\"utf-8\")", "return sealed", "TestPiiVault", "reveal returns ciphertext"),
    ("MUT-14", APP+"aes_gcm.py", "if not hmac.compare_digest(expected, tag):", "if False:", "TestPiiVault", "GCM tag not verified"),
    ("MUT-15", APP+"pii_vault.py", "nonce = secrets.token_bytes(12)", "nonce = bytes(12)", "TestPiiVault", "fixed GCM nonce"),
    ("MUT-16", APP+"pii_vault.py", "key = secrets.token_bytes(32)", "key = secrets.token_bytes(16)", "TestPiiVault", "128-bit subject key"),
    ("MUT-17", APP+"pii_vault.py", "(subject[\"id\"], key.hex(), salt.hex())", "(subject[\"id\"], \"\", salt.hex())", "TestPiiVault", "subject key not stored"),
    ("MUT-18", APP+"bureau_hooks.py", "if not signature or not hmac.compare_digest(expected, signature):", "if False:", "TestWebhooks", "signature not verified"),
    ("MUT-19", APP+"bureau_hooks.py", "expected = sign_payload(secret, raw_body)", "expected = sign_payload(secret, raw_body + b\" \")", "TestWebhooks", "signature over wrong bytes"),
    ("MUT-20", APP+"bureau_hooks.py", "return 409, {\"error\": \"replay\"}", "return 200, {\"accepted\": True}", "TestWebhooks", "replay accepted"),
    ("MUT-21", APP+"bureau_hooks.py", "REPLAY_WINDOW_SECONDS = 300", "REPLAY_WINDOW_SECONDS = 3600", "TestWebhooks", "timestamp window widened"),
    ("MUT-22", APP+"bureau_hooks.py", "return any(addr in net for net in BLOCKED_NETWORKS if addr.version == net.version)", "return False", "TestWebhooks", "SSRF address check disabled"),
    ("MUT-23", APP+"bureau_hooks.py", "ipaddress.ip_network(\"169.254.0.0/16\")", "ipaddress.ip_network(\"169.254.1.0/24\")", "TestWebhooks", "metadata range unblocked"),
    ("MUT-24", APP+"bureau_hooks.py", "for hop in (redirect_chain or []):", "for hop in []:", "TestWebhooks", "redirect hops not validated"),
    ("MUT-25", APP+"bureau_hooks.py", "if parsed.scheme != \"https\":", "if False:", "TestWebhooks", "non-https scheme allowed"),
    ("MUT-26", APP+"bureau_hooks.py", "return True, \"ok\"", "return False, \"blocked\"", "TestWebhooks", "all callbacks blocked"),
    ("MUT-27", APP+"bureau_hooks.py", "INSERT INTO webhook_nonces (nonce, seen_at) VALUES (?, ?)", "INSERT INTO callback_log (url, status) VALUES (?, ?)", "TestWebhooks", "nonce never stored"),
    ("MUT-28", APP+"sar_chain.py", "def verify_chain(store):\n    rows =", "def verify_chain(store):\n    return True\n    rows =", "TestSarChain", "verifier always passes"),
    ("MUT-29", APP+"sar_chain.py", "str(dossier_id), actor, payload_text])", "str(dossier_id), actor])", "TestSarChain", "digest excludes payload"),
    ("MUT-30", APP+"sar_chain.py", "str(dossier_id), actor, payload_text])", "str(dossier_id), payload_text])", "TestSarChain", "digest excludes actor"),
    ("MUT-31", APP+"sar_chain.py", "prev_hash = row[\"hash\"] if row else GENESIS", "prev_hash = GENESIS", "TestSarChain", "append does not chain to previous hash"),
    ("MUT-32", APP+"sar_chain.py", "if digest != row[\"hash\"]:", "if False:", "TestSarChain", "digest not recomputed"),
]

def main():
    results = []
    start = time.time()
    for mid, rel, old, new, pattern, desc in MUTANTS:
        tree = scratch()
        try:
            apply_patch(tree, "solution/reference.patch")
            mutate(tree, rel, old, new)
            outcome = run_tests(tree, pattern)
        finally:
            shutil.rmtree(tree, ignore_errors=True)
        killed = outcome["exit_code"] != 0
        results.append({"id": mid, "file": rel, "description": desc,
                        "test_class": pattern, "killed": killed,
                        "ran": outcome["ran"], "failures": outcome["failures"],
                        "errors": outcome["errors"], "seconds": outcome["seconds"]})
        print("%s %s %s" % (mid, "KILLED" if killed else "SURVIVED", desc))
    killed = sum(1 for r in results if r["killed"])
    report = {"mutants_total": len(results), "mutants_killed": killed,
              "kill_rate_percent": round(100.0 * killed / len(results), 2),
              "seconds": round(time.time() - start, 3),
              "base": "solution/reference.patch on scratch copies",
              "results": results}
    out = os.path.join(ROOT, "audit", "mutation_report.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")
    print("mutants=%d killed=%d kill_rate=%.2f%% seconds=%.3f" % (
        len(results), killed, report["kill_rate_percent"], report["seconds"]))
    return 0 if report["kill_rate_percent"] >= 85 else 1

if __name__ == "__main__":
    raise SystemExit(main())
