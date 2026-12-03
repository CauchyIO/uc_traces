#!/usr/bin/env python3
"""Release audit of the public working tree; reports file, line and rule, never the matched value.

Scans `git ls-files` plus untracked, nonignored additions for private identifiers (e-mail principals,
workspace hosts, GUIDs, long numeric IDs, cluster IDs, MLflow trace IDs), private source paths and
credential-shaped tokens. There are no exemptions beyond documentation placeholders: the example.com
family, the all-zero GUID and /Users/example. This checks the working tree; it is not a substitute for
reviewing Git history.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ZERO_GUID = "00000000-0000-0000-0000-000000000000"
EMAIL_OK = ("@example.com", "@example.invalid", "@example.dfs.core.windows.net")
PATTERNS = {
    "recorded secret fingerprint": re.compile(r"(?<![\w-])[0-9a-f]{12}(?![\w-])"),
    "cluster identifier": re.compile(r"\b[0-9]{4}-[0-9]{6}-[a-z0-9]{8}\b"),
    "non-placeholder GUID": re.compile(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b"),
    "opaque numeric identifier": re.compile(r"(?<![\w.])[0-9]{12,}(?![\w.])"),
    "workspace hostname": re.compile(r"\b(?:adb-[0-9]+\.[0-9]+\.azuredatabricks\.net|dbc-[0-9a-f-]+\.cloud\.databricks\.com|[a-z0-9-]+\.gcp\.databricks\.com)\b"),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"),
    "private hostname": re.compile(r"\b(?:[\w-]+\.)+(?:internal|local|corp)\b", re.I),
    "private source path": re.compile(r"(?:/Users|/home)/(?!example\b|example/|<)[A-Za-z0-9._-]+/"),
    "MLflow source trace id": re.compile(r"\btr-[0-9a-f]{32}\b"),
    "credential-like token": re.compile(
        r"\b(?:dapi[a-f0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
        r"xox[baprs]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"),
}


def placeholder(kind, value, path):
    """The documentation placeholders that are not findings."""
    if kind == "non-placeholder GUID":
        return value == ZERO_GUID
    if kind == "email":
        return value.endswith(EMAIL_OK)
    if kind in ("opaque numeric identifier", "recorded secret fingerprint"):  # round numbers; provider hashes
        return bool(re.fullmatch(r"1?0+", value)) or (kind.endswith("fingerprint") and path.endswith(".terraform.lock.hcl"))
    return False


def text_findings(path, text):
    for number, line in enumerate(text.splitlines(), 1):
        for kind, pattern in PATTERNS.items():
            if any(not placeholder(kind, match.group(), path) for match in pattern.finditer(line)):
                yield f"{path}:{number}: {kind}"


def audit(paths):
    hits = []
    for name in paths:
        path = ROOT / name
        if not path.is_file() or path.is_symlink():
            continue
        try:
            hits.extend(text_findings(name, path.read_text()))
        except UnicodeDecodeError:
            hits.append(f"{name}: binary file requires manual review")
    return hits


def main():
    raw = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT)
    paths = sorted(set(filter(None, raw.decode().split("\0"))))
    hits = audit(paths)
    for hit in hits:
        print(hit)
    print(f"Public-file audit: {len(paths)} files, {len(hits)} findings (matched values suppressed).")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
