#!/usr/bin/env python3
"""Check whether the five non-0waf matrix targets have upstream updates."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.upstream_check import run_upstream_checks  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/check-upstreams.py",
        description=(
            "Check SecVec, SafeLine CE, Baota aaWAF, ModSecurity + OWASP CRS, "
            "and native Nginx against their pinned versions before a matrix run."
        ),
    )
    parser.add_argument("--reports-dir", default=str(REPO_ROOT / "reports"))
    parser.add_argument("--allow-updates", action="store_true")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--json", action="store_true")
    return parser


def _print_text(result: dict[str, object]) -> None:
    print(f"upstream status: {result.get('status')}")
    targets = result.get("targets")
    if not isinstance(targets, dict):
        return
    for target_id, item in targets.items():
        if not isinstance(item, dict):
            continue
        detail = ""
        if item.get("latest"):
            detail = f" current={item.get('current')} latest={item.get('latest')}"
        elif item.get("latest_stable"):
            detail = (
                f" current={item.get('current_version')} "
                f"latest={item.get('latest_stable')}"
            )
        elif item.get("latest_sha256"):
            detail = (
                f" current={str(item.get('current_sha256') or '')[:12]} "
                f"latest={str(item.get('latest_sha256') or '')[:12]}"
            )
        elif item.get("latest_digest"):
            detail = (
                f" current={str(item.get('current_digest') or '')[:19]} "
                f"latest={str(item.get('latest_digest') or '')[:19]}"
            )
        elif item.get("error"):
            detail = f" error={item.get('error')}"
        print(f"  {target_id}: {item.get('status')}{detail}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    result = run_upstream_checks(reports_dir=Path(args.reports_dir))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        _print_text(result)
    if result["updates_available"] and not args.allow_updates:
        return 2
    if args.strict and result["incomplete"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
