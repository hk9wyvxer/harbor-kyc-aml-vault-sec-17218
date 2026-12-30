#!/usr/bin/env python3
"""Validate the milestone DAG and run every checkpoint verify script."""
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    with open(os.path.join(ROOT, "milestones", "DAG.json"), encoding="utf-8") as handle:
        dag = json.load(handle)
    milestones = dag["milestones"]
    ids = [item["id"] for item in milestones]
    assert len(ids) == len(set(ids)), "duplicate milestone ids"
    position = {mid: index for index, mid in enumerate(ids)}
    for src, dst in dag["edges"]:
        assert position[src] < position[dst], "DAG edge order violation"
    for item in milestones:
        for dep in item["depends_on"]:
            assert position[dep] < position[item["id"]], "dependency order violation"
        checkpoint = item.get("checkpoint")
        assert checkpoint, "milestone checkpoint is required"
        assert os.path.isdir(os.path.join(ROOT, checkpoint)), checkpoint
        assert os.path.isfile(os.path.join(ROOT, checkpoint, "verify.sh")), checkpoint

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for key in ("PGHOST", "REDIS_HOST", "REQUIRE_LIVE_INFRA", "API_BASE_URL"):
        env.pop(key, None)
    results = []
    for item in milestones:
        script = os.path.join(ROOT, item["checkpoint"], "verify.sh")
        start = time.time()
        proc = subprocess.run(
            ["sh", script], cwd=ROOT, capture_output=True, text=True, env=env)
        elapsed = round(time.time() - start, 3)
        entry = {"id": item["id"], "checkpoint": item["checkpoint"],
                 "exit_code": proc.returncode, "seconds": elapsed,
                 "output_tail": "\n".join(
                     (proc.stdout + proc.stderr).strip().splitlines()[-3:])}
        results.append(entry)
        print("%s checkpoint=%s exit_code=%d seconds=%.3f" % (
            item["id"], item["checkpoint"], proc.returncode, elapsed), flush=True)
    checks = {
        "dag_acyclic": True,
        "checkpoint_count": len(results),
        "all_verify_scripts_pass": all(item["exit_code"] == 0 for item in results),
    }
    report = {"milestones": results, "checks": checks,
              "ok": checks["all_verify_scripts_pass"]}
    with open(os.path.join(ROOT, "audit", "milestones_report.json"), "w",
              encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print("milestones_ok=%s" % report["ok"])
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
