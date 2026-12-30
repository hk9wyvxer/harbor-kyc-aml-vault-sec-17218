#!/usr/bin/env python3
"""Apply a unified diff with only the Python standard library."""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def parse_patch(text):
    files = []
    current = None
    hunk = None
    for line in text.splitlines(keepends=True):
        if line.startswith("--- a/"):
            current = {"path": line[6:].strip(), "hunks": []}
            files.append(current)
            hunk = None
        elif line.startswith("+++ b/"):
            continue
        elif line.startswith("@@"):
            match = re.search(r"\+(\d+)", line)
            hunk = {"new_start": int(match.group(1)) if match else 1, "lines": []}
            current["hunks"].append(hunk)
        elif hunk is not None and line[:1] in (" ", "+", "-"):
            hunk["lines"].append(line)
    return files


def apply_file(entry):
    path = os.path.join(ROOT, entry["path"])
    original = open(path, encoding="utf-8").read().splitlines(keepends=True)
    output = []
    cursor = 0
    for hunk in entry["hunks"]:
        context = [line[1:] for line in hunk["lines"] if line[0] in (" ", "-")]
        found = None
        for start in range(cursor, len(original) - len(context) + 1):
            if original[start:start + len(context)] == context:
                found = start
                break
        if found is None:
            raise RuntimeError("context not found in " + entry["path"])
        output.extend(original[cursor:found])
        for line in hunk["lines"]:
            if line[0] in (" ", "+"):
                output.append(line[1:])
        cursor = found + len(context)
    output.extend(original[cursor:])
    with open(path, "w", encoding="utf-8") as handle:
        handle.writelines(output)
    return entry["path"]


def main(argv):
    if len(argv) != 2:
        print("usage: apply_patch.py <patch-file>")
        return 2
    patch_path = argv[1]
    if not os.path.isabs(patch_path):
        patch_path = os.path.join(ROOT, patch_path)
    text = open(patch_path, encoding="utf-8").read()
    for entry in parse_patch(text):
        print("patched " + apply_file(entry))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
