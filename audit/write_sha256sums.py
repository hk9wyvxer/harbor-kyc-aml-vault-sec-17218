#!/usr/bin/env python3
"""Write or check audit/SHA256SUMS over the repository tree."""
import argparse
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "audit", "SHA256SUMS")
SKIP_DIRS = {".git", "__pycache__", ".ruff_cache", ".venv", "node_modules"}


def repo_files():
    out = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            path = os.path.join(base, name)
            rel = os.path.relpath(path, ROOT)
            if rel == os.path.join("audit", "SHA256SUMS"):
                continue
            if name.endswith((".pyc", ".db")):
                continue
            out.append(rel)
    return sorted(out)


def digest(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def manifest_lines():
    return ["%s  %s" % (digest(os.path.join(ROOT, rel)), rel)
            for rel in repo_files()]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    lines = manifest_lines()
    if args.check:
        try:
            current = open(MANIFEST, encoding="utf-8").read().splitlines()
        except OSError:
            current = []
        ok = current == lines
        print("sha256_files=%d sha256_ok=%s" % (len(lines), ok))
        return 0 if ok else 1
    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    with open(MANIFEST, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    print("sha256_files=%d sha256_written=true" % len(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
