"""Shared scratch-copy harness for audit replay scripts."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIVE_ENV_KEYS = ("PGHOST", "REDIS_HOST", "REQUIRE_LIVE_INFRA", "API_BASE_URL")


def clean_env():
    env = dict(os.environ)
    for key in LIVE_ENV_KEYS:
        env.pop(key, None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def scratch():
    dest = tempfile.mkdtemp(prefix="kyb-audit-")
    shutil.copytree(
        ROOT, dest, dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "*.pyc", "*.db", ".ruff_cache"))
    return dest


def apply_patch(tree, patch_rel):
    with open(os.path.join(tree, patch_rel), "rb") as handle:
        proc = subprocess.run(
            ["patch", "-p1", "-s", "--forward"], cwd=tree, stdin=handle,
            capture_output=True, text=True, env=clean_env())
    if proc.returncode != 0:
        raise RuntimeError("patch failed %s: %s" % (patch_rel, proc.stdout + proc.stderr))


def run_tests(tree, pattern=None):
    cmd = [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests"]
    if pattern:
        cmd += ["-k", pattern]
    start = time.time()
    proc = subprocess.run(cmd, cwd=tree, capture_output=True, text=True, env=clean_env())
    elapsed = time.time() - start
    out = proc.stdout + proc.stderr
    ran = 0
    match = re.search(r"Ran (\d+) test", out)
    if match:
        ran = int(match.group(1))
    failures = errors = skipped = 0
    match = re.search(
        r"FAILED \(failures=(\d+)(?:, errors=(\d+))?(?:, skipped=(\d+))?\)", out)
    if match:
        failures = int(match.group(1))
        errors = int(match.group(2) or 0)
        skipped = int(match.group(3) or 0)
    match = re.search(r"FAILED \(errors=(\d+)(?:, skipped=(\d+))?\)", out)
    if match:
        errors = int(match.group(1))
        skipped = int(match.group(2) or skipped)
    match = re.search(r"OK \(skipped=(\d+)\)", out)
    if match:
        skipped = int(match.group(1))
    passed = ran - failures - errors - skipped
    return {"ran": ran, "passed": passed, "failures": failures,
            "errors": errors, "skipped": skipped,
            "exit_code": proc.returncode, "seconds": round(elapsed, 3),
            "tail": "\n".join(out.strip().splitlines()[-4:])}


def mutate(tree, rel, old, new):
    path = os.path.join(tree, rel)
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    if old not in text:
        raise RuntimeError("mutant anchor missing in %s: %r" % (rel, old[:60]))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text.replace(old, new, 1))
