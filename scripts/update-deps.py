#!/usr/bin/env python3
"""Update waf-bench's pinned 0waf Go module and libwaf-tools image references."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ZERO_WAF_MODULE = "github.com/0waf/" + "0waf"

TEXT_FILES = (
    "README.md",
    "docs/architecture.md",
    "docs/limitations.md",
    "docs/running.md",
    "harness/targets.py",
    "harness/bench_blazehttp.py",
    "harness/bench_performance.py",
    "targets/0waf/target.json",
    "targets/0waf/README.md",
    "tests/test_targets.py",
    ".github/workflows/ci.yml",
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Update waf-bench 0waf module and libwaf-tools image pins.")
    parser.add_argument("--0waf-version", dest="zero_waf_version", required=True)
    parser.add_argument("--libwaf-tools-version", required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-go", action="store_true")
    args = parser.parse_args(argv)
    for value, flag in ((args.zero_waf_version, "--0waf-version"), (args.libwaf_tools_version, "--libwaf-tools-version")):
        if not re.fullmatch(r"v\d+\.\d+\.\d+", value):
            parser.error(f"{flag} must look like vX.Y.Z, got {value!r}")
    return args


def replacements(zero_version: str, tools_version: str) -> list[tuple[re.Pattern[str], str]]:
    return [
        (re.compile(r"github\.com/0waf/0waf v\d+\.\d+\.\d+"), f"github.com/0waf/0waf {zero_version}"),
        (re.compile(r"--0waf-image 0waf/0waf:v\d+\.\d+\.\d+"), f"--0waf-image 0waf/0waf:{zero_version}"),
        (re.compile(r"0waf/libwaf-tools:v\d+\.\d+\.\d+"), f"0waf/libwaf-tools:{tools_version}"),
    ]


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    planned: list[tuple[Path, str]] = []
    for relative in TEXT_FILES:
        path = ROOT / relative
        text = path.read_text(encoding="utf-8")
        updated = text
        for pattern, replacement in replacements(args.zero_waf_version, args.libwaf_tools_version):
            updated = pattern.sub(replacement, updated)
        if updated != text:
            planned.append((path, updated))

    go_commands = []
    if not args.skip_go:
        go_commands = [
            ["go", "get", f"{ZERO_WAF_MODULE}@{args.zero_waf_version}"],
            ["go", "mod", "tidy"],
        ]
    env = dict(os.environ)
    env["GOWORK"] = "off"
    print(f"0waf module -> {args.zero_waf_version}; libwaf-tools -> {args.libwaf_tools_version}")
    for command in go_commands:
        print(f"run: {' '.join(shlex.quote(part) for part in command)}")
    for path, _ in planned:
        print(f"update: {path.relative_to(ROOT)}")
    if args.dry_run:
        print("dry-run: no files changed")
        return 0
    if not args.skip_go:
        for command in go_commands:
            subprocess.run(command, cwd=ROOT, env=env, check=True)
    for path, updated in planned:
        path.write_text(updated, encoding="utf-8")
    print(f"updated {len(planned)} file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
