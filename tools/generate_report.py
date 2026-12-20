#!/usr/bin/env python3
"""Generate summary.json, report.md, manifest.json, and optional site entry."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.report import collect_environment, write_report_bundle


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tools/generate_report.py",
        description=(
            "Finalize a waf-bench report input into summary.json, report.md, "
            "manifest.json, and (only when complete) site-entry.json. The "
            "completeness fields are recomputed; an incomplete input can never "
            "be written as complete or as a site import."
        ),
    )
    parser.add_argument(
        "--input",
        required=True,
        metavar="PATH",
        help="JSON input with environment, targets, ruleset, datasets, metrics, provenance, and hashes",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        metavar="DIR",
        help="output report directory (summary.json, report.md, manifest.json, optional site-entry.json)",
    )
    parser.add_argument(
        "--report-path",
        metavar="REL",
        default=None,
        help="safe relative reportPath for the generated site-entry.json",
    )
    parser.add_argument(
        "--collect-environment",
        action="store_true",
        help="fill missing/None environment fields from the local host and Docker",
    )
    parser.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 1 when the generated report is partial",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    input_path = Path(args.input).expanduser().resolve()
    try:
        payload = json.loads(input_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"FAIL: cannot read report input {input_path}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(payload, dict):
        print("FAIL: report input must be a JSON object", file=sys.stderr)
        return 1

    if args.collect_environment:
        existing_env = payload.get("environment")
        existing_env = existing_env if isinstance(existing_env, dict) else {}
        collect_kwargs: dict[str, object] = {
            "origin": existing_env.get("origin"),
            "upstream": existing_env.get("upstream"),
        }
        if existing_env.get("docker"):
            collect_kwargs["docker_version"] = existing_env["docker"]
        collected = collect_environment(**collect_kwargs)
        collected.update(
            {
                key: value
                for key, value in existing_env.items()
                if value is not None and value != ""
            }
        )
        payload["environment"] = collected

    try:
        result = write_report_bundle(
            payload,
            Path(args.output_dir),
            report_path=args.report_path,
            generator_command=[sys.executable, "tools/generate_report.py", *sys.argv[1:]],
        )
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(
        f"status: {'complete' if result['complete'] else 'partial'}\n"
        f"summary: {result['summary_path']}\n"
        f"report: {result['report_md_path']}\n"
        f"manifest: {result['manifest_path']}"
    )
    if result["site_entry_path"]:
        print(f"site-entry: {result['site_entry_path']}")
    else:
        print("site-entry: not generated (report is partial)")
    validation = result["validation"]
    for warning in validation.warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    if args.require_complete and not result["complete"]:
        print(
            "FAIL: --require-complete was set but the report is partial: "
            + "; ".join(validation.incomplete),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
