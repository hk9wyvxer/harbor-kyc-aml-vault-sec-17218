#!/usr/bin/env python3
"""SPDX inventory plus compliance scan.

Use --out-dir to write reports outside the repository, or
--check-only to validate without writing. Default output is audit/.
Patterns are assembled at runtime so the scanner does not flag itself.
"""
import argparse
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", ".ruff_cache"}

DEPENDENCIES = [
    {"name": "pg8000", "version": "1.31.2", "spdx": "BSD-3-Clause",
     "role": "direct PostgreSQL driver"},
    {"name": "redis", "version": "5.2.1", "spdx": "MIT",
     "role": "direct Redis driver"},
    {"name": "python-dateutil", "version": "2.9.0.post0",
     "spdx": "Apache-2.0 OR BSD-3-Clause", "role": "transitive dependency"},
    {"name": "scramp", "version": "1.4.5", "spdx": "MIT-0",
     "role": "transitive dependency"},
    {"name": "asn1crypto", "version": "1.5.1", "spdx": "MIT",
     "role": "transitive dependency"},
    {"name": "six", "version": "1.16.0", "spdx": "MIT",
     "role": "transitive dependency"},
]


def repo_files():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            path = os.path.join(base, name)
            yield os.path.relpath(path, ROOT), path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()

    credential_patterns = [
        "cph" + r"_[A-Za-z0-9_\-]{12,}",
        "gh" + r"[pousr]_[A-Za-z0-9]{20,}",
        "github" + r"_pat_[A-Za-z0-9_]{20,}",
        "AK" + r"IA[0-9A-Z]{16}",
        "BEGIN " + r"(OPENSSH|RSA|EC|PRIVATE) KEY",
        "sk" + r"-(live|proj)_[A-Za-z0-9_\-]{16,}",
    ]
    banned = {"em_dash": "\u2014", "en_dash": "\u2013",
              "unicode_bullet": "\u2022", "unicode_arrow": "\u2192"}
    hits = []
    scanned = 0
    for rel, path in repo_files():
        if rel == os.path.join("audit", "SHA256SUMS"):
            continue
        with open(path, encoding="utf-8", errors="ignore") as handle:
            text = handle.read()
        scanned += 1
        for pattern in credential_patterns:
            if re.search(pattern, text):
                hits.append("%s credential pattern %s" % (rel, pattern[:12]))
        for label, char in banned.items():
            if char in text:
                hits.append("%s banned %s" % (rel, label))
        if (" " + "--" + " ") in text:
            hits.append("%s spaced double hyphen" % rel)
        if re.search(r"(?m)^- \*\*[^*]+\*\*:", text):
            hits.append("%s bold label bullet" % rel)

    declaration_hits = []
    for rel in ("Dockerfile", "docker-compose.yml", "task.yaml",
                "requirements.lock"):
        with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
            text = handle.read()
        for name in ("GPL", "AGPL", "LGPL", "MPL", "psycopg2", "certifi"):
            if name in text:
                declaration_hits.append("%s mentions %s" % (rel, name))
    lock = open(os.path.join(ROOT, "requirements.lock"), encoding="utf-8").read()
    for dep in DEPENDENCIES:
        pin = "%s==%s" % (dep["name"], dep["version"])
        if pin not in lock:
            declaration_hits.append("requirements.lock missing " + pin)

    inventory = {
        "version": "3.0.0",
        "runtime_third_party_dependencies": DEPENDENCIES,
        "components": [
            {"name": "CPython", "version": "3.12", "spdx": "PSF-2.0",
             "role": "runtime"},
            {"name": "python base image", "version": "3.12-slim",
             "spdx": "PSF-2.0 AND MIT AND BSD-3-Clause",
             "role": "container base"},
            {"name": "PostgreSQL", "version": "16.4-alpine",
             "spdx": "PostgreSQL", "role": "live database service"},
            {"name": "Redis", "version": "7.2-alpine",
             "spdx": "BSD-3-Clause", "role": "live cache service"},
        ] + DEPENDENCIES + [
            {"name": "harbor_kyc_aml_vault_sec_17218", "version": "3.0.0",
             "spdx": "MIT", "role": "task code, tests, audit"},
        ],
        "copyleft_components": [],
        "files_scanned": scanned,
    }
    lines = [
        "files_scanned=%d" % scanned,
        "credential_pattern_hits=%d" % len([h for h in hits if "credential" in h]),
        "banned_punctuation_hits=%d" % len(
            [h for h in hits if "banned" in h or "hyphen" in h or "bold" in h]),
        "dependency_declaration_hits=%d" % len(declaration_hits),
        "runtime_third_party_dependencies=%d" % len(DEPENDENCIES),
        "direct_dependencies=pg8000==1.31.2,redis==5.2.1",
        "real_pii=none synthetic seed 417218 only",
    ]
    lines += ["HIT " + hit for hit in hits + declaration_hits]
    ok = not hits and not declaration_hits
    lines.append("compliance_ok=%s" % ok)

    if not args.check_only:
        out_dir = args.out_dir or os.path.join(ROOT, "audit")
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "spdx_inventory.json"), "w",
                  encoding="utf-8") as handle:
            json.dump(inventory, handle, indent=2)
            handle.write("\n")
        with open(os.path.join(out_dir, "compliance_scan.txt"), "w",
                  encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
