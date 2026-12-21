#!/usr/bin/env python3
"""Scan tracked repository files for public-boundary violations.

Unlike ``git grep -I``, this scans binary files, symlink targets, and
normalized URL forms (case, default ports, trailing DNS dots, percent
encoding, and duplicate slashes).
"""

from __future__ import annotations

import argparse
import os
import stat
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.report_schema import find_forbidden_urls

FORBIDDEN_PATTERNS = (
    "libwaf" + "/src",
    "modules/" + "nginx/",
    "tools/" + "waf-eval.c",
    "tools/" + "waf-pack-check.c",
    "/" + "home/" + "admin",
    "waf" + "analysis",
    "github." + "com/0waf/" + "libwaf",
    "github." + "com/0waf/" + "waf-rule-manager",
    "opencode" + ".json",
    "GeoLite2-" + "Country",
    "仅供" + "内部使用",
    "内部使用、" + "不对外分发",
)


def scan_text(text: str, label: str) -> list[str]:
    findings: list[str] = []
    normalized = text.replace("\x00", "\n")
    for pattern in FORBIDDEN_PATTERNS:
        index = normalized.find(pattern)
        if index >= 0:
            line = normalized.count("\n", 0, index) + 1
            findings.append(f"{label}:{line}: forbidden pattern {pattern!r}")
    for url in find_forbidden_urls(normalized):
        index = normalized.find(url)
        line = normalized.count("\n", 0, index) + 1 if index >= 0 else 1
        findings.append(
            f"{label}:{line}: private/non-public 0waf repository URL {url!r}"
        )
    return findings


def _git(repo_root: Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo_root), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ).stdout


def tracked_entries(repo_root: Path) -> list[tuple[str, str, str]]:
    raw = _git(repo_root, "ls-files", "-z", "--stage")
    entries: list[tuple[str, str, str]] = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, sep, path_bytes = record.partition(b"\t")
        if not sep:
            continue
        parts = meta.decode("ascii", errors="replace").split()
        if len(parts) < 2:
            continue
        mode, object_id = parts[0], parts[1]
        path = path_bytes.decode("utf-8", errors="surrogateescape")
        entries.append((mode, object_id, path))
    return entries


def _index_blob(repo_root: Path, object_id: str) -> bytes:
    return _git(repo_root, "cat-file", "blob", object_id)


def _decode_bytes(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def scan_repository(repo_root: Path) -> list[str]:
    root = Path(repo_root).resolve()
    findings: list[str] = []
    for mode, object_id, rel in tracked_entries(root):
        path = root / rel
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            info = None
        except OSError as exc:
            findings.append(f"{rel}: cannot inspect tracked path: {exc}")
            continue
        if mode == "120000" or (info is not None and stat.S_ISLNK(info.st_mode)):
            if info is not None and stat.S_ISLNK(info.st_mode):
                target = os.readlink(path)
            else:
                target = _decode_bytes(_index_blob(root, object_id))
            findings.extend(scan_text(target, rel))
            link_path = Path(target)
            if not link_path.is_absolute():
                link_path = path.parent / link_path
            resolved = link_path.resolve()
            if resolved != root and root not in resolved.parents:
                findings.append(
                    f"{rel}: symlink target escapes the repository: {target}"
                )
            continue
        if info is not None and stat.S_ISREG(info.st_mode):
            try:
                data = path.read_bytes()
            except OSError as exc:
                findings.append(f"{rel}: cannot read tracked file: {exc}")
                continue
        else:
            data = _index_blob(root, object_id)
        findings.extend(scan_text(_decode_bytes(data), rel))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan tracked files for public-boundary violations."
    )
    parser.add_argument("repo", nargs="?", default=".", help="Git repository root")
    args = parser.parse_args(argv)
    try:
        findings = scan_repository(Path(args.repo))
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: public-boundary scan failed: {exc}", file=sys.stderr)
        return 2
    for finding in findings:
        print(finding)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
