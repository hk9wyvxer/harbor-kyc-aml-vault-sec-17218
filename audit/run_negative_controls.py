#!/usr/bin/env python3
"""Negative controls: plausible shortcut fixes must fail the suite."""
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import ROOT, apply_patch, mutate, run_tests, scratch  # noqa: E402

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
        line = ("%s %s base=%s ran=%d passed=%d failures=%d errors=%d "
                "skipped=%d seconds=%.3f result=%s" % (
                    cid, desc, base, outcome["ran"], outcome["passed"],
                    outcome["failures"], outcome["errors"], outcome["skipped"],
                    outcome["seconds"], "REJECTED" if rejected else "ACCEPTED-BAD"))
        print(line, flush=True)
        lines.append(line)
    lines.append("negative_controls=%d rejected=%d" % (
        len(CONTROLS), sum(1 for line in lines if line.endswith("REJECTED"))))
    with open(os.path.join(ROOT, "audit", "negative_controls.txt"), "w",
              encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return 0 if all_rejected else 1


if __name__ == "__main__":
    raise SystemExit(main())
