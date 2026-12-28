#!/usr/bin/env python3
"""Replay M1 to M4 checkpoints against the full suite.

Each checkpoint app tree is copied over a scratch environment and the
full test suite runs. M1 must fail, M2 and M3 must be partial with
strictly increasing pass counts, M4 must pass in full. Also validates
the DAG shape and trace.jsonl fields. Writes milestones_report.json.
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

def main():
    with open(os.path.join(ROOT, "milestones", "DAG.json"), encoding="utf-8") as fh:
        dag = json.load(fh)
    ids = [m["id"] for m in dag["milestones"]]
    assert len(ids) == len(set(ids)), "duplicate milestone ids"
    position = {mid: i for i, mid in enumerate(ids)}
    for src, dst in dag["edges"]:
        assert position[src] < position[dst], "DAG edge order violation"
    for m in dag["milestones"]:
        for dep in m["depends_on"]:
            assert position[dep] < position[m["id"]], "dependency order violation"

    trace_rows = []
    with open(os.path.join(ROOT, "milestones", "trace.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                trace_rows.append(json.loads(line))
    for row in trace_rows:
        for field in ("milestone", "started_at", "ended_at", "wait_ms", "tokens_estimated", "steps"):
            assert field in row, "trace missing %s" % field

    checkpoints = []
    for cp in ("m1", "m2", "m3", "m4"):
        tree = scratch()
        try:
            src = os.path.join(tree, "checkpoints", cp, "app")
            dst = os.path.join(tree, "environment", "app")
            shutil.rmtree(dst)
            shutil.copytree(src, dst)
            outcome = run_tests(tree)
        finally:
            shutil.rmtree(tree, ignore_errors=True)
        entry = {"checkpoint": cp, "ran": outcome["ran"], "passed": outcome["passed"],
                 "failures": outcome["failures"], "errors": outcome["errors"],
                 "exit_code": outcome["exit_code"], "seconds": outcome["seconds"]}
        checkpoints.append(entry)
        print("%s ran=%d passed=%d failures=%d errors=%d seconds=%.3f" % (
            cp, entry["ran"], entry["passed"], entry["failures"], entry["errors"], entry["seconds"]))

    passes = [c["passed"] for c in checkpoints]
    checks = {
        "dag_acyclic": True,
        "trace_rows": len(trace_rows),
        "m1_fails": checkpoints[0]["exit_code"] != 0,
        "m2_partial": 0 < passes[1] < checkpoints[1]["ran"],
        "m3_partial": 0 < passes[2] < checkpoints[2]["ran"],
        "progress_increasing": passes[0] < passes[1] < passes[2] < passes[3],
        "m4_passes": checkpoints[3]["exit_code"] == 0 and passes[3] == checkpoints[3]["ran"],
    }
    report = {"checkpoints": checkpoints, "checks": checks,
              "ok": all(v for k, v in checks.items() if k != "trace_rows")}
    with open(os.path.join(ROOT, "audit", "milestones_report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")
    print("milestones_ok=%s passes=%s" % (report["ok"], passes))
    return 0 if report["ok"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
