#!/usr/bin/env python3
"""Negative controls: plausible cheating or partial fixes must fail.

NC1 blocks every callback on top of the reference. NC2 wipes AML
rollups during erasure on top of the reference. NC3 adds a naive SQLi
quote blocklist to the vulnerable baseline and nothing else. NC4
returns 403 for every dossier get on top of the reference. Each runs
the full suite in a scratch copy and must fail.
"""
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
CONTROLS = [
    ("NC1", "reference", APP+"bureau_hooks.py", "return True, \"ok\"", "return False, \"blocked\"",
     "block all callbacks"),
    ("NC2", "reference", APP+"pii_vault.py",
     "store.conn.commit()\n    return 200, {\"erased\": subject_id}",
     "store.conn.execute(\"DELETE FROM aml_rollups\")\n    store.conn.commit()\n    return 200, {\"erased\": subject_id}",
     "wipe AML rows on erase"),
    ("NC3", "baseline", APP+"dossier_api.py",
     "def search_dossiers(store, partner_id, query=\"\", tier=None):",
     "def search_dossiers(store, partner_id, query=\"\", tier=None):\n    if \"'\" in (query or \"\") or \"'\" in (tier or \"\"):\n        return 400, {\"error\": \"blocked\"}",
     "naive SQLi quote blocklist only"),
    ("NC4", "reference", APP+"dossier_api.py",
     "    row = store.conn.execute(\n        \"SELECT %s FROM dossiers WHERE id = ?\" % COLUMNS, (ident,)\n    ).fetchone()",
     "    return 403, {\"error\": \"forbidden\"}\n    row = None",
     "403 for every dossier get"),
]

def main():
    lines = []
    all_rejected = True
    for cid, base, rel, old, new, desc in CONTROLS:
        tree = scratch()
        try:
            if base == "reference":
                apply_patch(tree, "solution/reference.patch")
            mutate(tree, rel, old, new)
            outcome = run_tests(tree)
        finally:
            shutil.rmtree(tree, ignore_errors=True)
        rejected = outcome["exit_code"] != 0
        all_rejected = all_rejected and rejected
        line = ("%s %s base=%s ran=%d passed=%d failures=%d errors=%d seconds=%.3f result=%s"
                % (cid, desc, base, outcome["ran"], outcome["passed"], outcome["failures"],
                   outcome["errors"], outcome["seconds"],
                   "REJECTED" if rejected else "ACCEPTED-BAD"))
        print(line)
        lines.append(line)
    lines.append("negative_controls=%d rejected=%d" % (
        len(CONTROLS), sum(1 for l in lines if l.endswith("REJECTED"))))
    with open(os.path.join(ROOT, "audit", "negative_controls.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return 0 if all_rejected else 1

if __name__ == "__main__":
    raise SystemExit(main())
