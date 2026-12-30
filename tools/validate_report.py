#!/usr/bin/env python3
"""Validate a waf-bench report bundle and optionally emit a site index entry.

Both legacy four-target BlazeHTTP reports and unified six-target matrix
reports are supported.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness import REPO_ROOT as HARNESS_REPO_ROOT
from harness.matrix import (
    MATRIX_KIND,
    build_matrix_site_entry,
    validate_matrix_bundle,
)
from harness.report import validate_report_path
from harness.report_schema import (
    build_site_entry,
    validate_site_index,
)


def default_report_path(summary_path: Path, run_id: str) -> str:
    resolved = summary_path.resolve()
    repo = HARNESS_REPO_ROOT.resolve()
    if resolved == repo or repo in resolved.parents:
        relative = resolved.relative_to(repo)
        return relative.as_posix()
    return f"reports/{run_id}/summary.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tools/validate_report.py",
        description=(
            "Validate waf-bench summary.json, manifest.json, report.md, and "
            "site-entry.json. Supports legacy four-target reports and unified "
            "six-target matrix reports."
        ),
        epilog=(
            "Exit codes: 0 valid (and complete unless --allow-incomplete), "
            "1 invalid or incomplete, 2 usage error."
        ),
    )
    parser.add_argument(
        "report",
        metavar="REPORT",
        help="report directory containing summary.json/manifest.json/report.md, "
        "or a summary.json/manifest.json path",
    )
    parser.add_argument(
        "--manifest",
        metavar="PATH",
        default=None,
        help="explicit manifest.json path (optional; siblings are auto-detected)",
    )
    parser.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="accept a structurally valid partial report (still not site-importable)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--emit-site-entry",
        metavar="PATH",
        default=None,
        help="write a 0waf-site reports.json-compatible array for a complete report",
    )
    parser.add_argument(
        "--report-path",
        metavar="REL",
        default=None,
        help="safe relative reportPath to embed in the emitted site entry",
    )
    return parser


def _write_site_entry(
    result: object,
    destination: Path,
    report_path: str | None,
) -> list[dict[str, object]]:
    summary = getattr(result, "summary", None)
    summary_bytes = getattr(result, "summary_bytes", None)
    if not isinstance(summary, dict) or not isinstance(summary_bytes, bytes):
        raise ValueError("summary data is unavailable")
    chosen = report_path
    if chosen is None:
        existing = getattr(result, "site_entries", None)
        if (
            isinstance(existing, list)
            and len(existing) == 1
            and isinstance(existing[0], dict)
            and isinstance(existing[0].get("reportPath"), str)
        ):
            chosen = existing[0]["reportPath"]
        else:
            summary_path = getattr(result, "summary_path", None) or Path("summary.json")
            chosen = default_report_path(Path(summary_path), str(summary.get("run_id")))
    digest = hashlib.sha256(summary_bytes).hexdigest()
    entry = build_site_entry(summary, digest, report_path=chosen)
    entries = [entry]
    errors = validate_site_index(entries)
    if errors:
        raise ValueError("site entry validation failed: " + "; ".join(errors))
    destination = destination.expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(entries, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return entries


def _summary_path(report_arg: str) -> Path:
    candidate = Path(report_arg).expanduser().resolve()
    if candidate.is_dir():
        return candidate / "summary.json"
    if candidate.name == "manifest.json":
        return candidate.parent / "summary.json"
    return candidate


def _report_kind(report_arg: str) -> str | None:
    path = _summary_path(report_arg)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if isinstance(payload, dict) and isinstance(payload.get("kind"), str):
        return payload["kind"]
    return None


def _write_matrix_site_entry(
    result: dict[str, object],
    destination: Path,
    report_path: str | None,
) -> list[dict[str, object]]:
    summary = result.get("summary")
    summary_bytes = result.get("summary_bytes")
    if not isinstance(summary, dict) or not isinstance(summary_bytes, bytes):
        raise ValueError("matrix summary data is unavailable")
    chosen = report_path
    if chosen is None:
        existing = result.get("site_entries")
        if (
            isinstance(existing, list)
            and len(existing) == 1
            and isinstance(existing[0], dict)
            and isinstance(existing[0].get("reportPath"), str)
        ):
            chosen = existing[0]["reportPath"]
        else:
            summary_path = result.get("summary_path")
            chosen = default_report_path(
                Path(summary_path) if summary_path is not None else Path("summary.json"),
                str(summary.get("run_id")),
            )
    digest = hashlib.sha256(summary_bytes).hexdigest()
    entry = build_matrix_site_entry(summary, digest, report_path=chosen)
    entries = [entry]
    destination = destination.expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(entries, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return entries


def _validate_matrix_cli(
    args: argparse.Namespace,
) -> int:
    result = validate_matrix_bundle(
        args.report,
        manifest_path=args.manifest,
    )
    errors = list(result["errors"])
    complete = bool(result["complete"])
    emitted = None
    emit_error: str | None = None
    if args.emit_site_entry:
        if not complete or errors:
            emit_error = "cannot emit a site entry for an invalid or incomplete report"
        else:
            try:
                emitted = _write_matrix_site_entry(
                    result,
                    Path(args.emit_site_entry),
                    args.report_path,
                )
            except (OSError, ValueError) as exc:
                emit_error = str(exc)
    ok = not errors and (complete or args.allow_incomplete) and emit_error is None
    if args.format == "json":
        payload: dict[str, object] = {
            "valid": not errors,
            "complete": complete,
            "importable": complete and not errors,
            "errors": errors,
            "incomplete": [],
            "warnings": [],
            "summary_path": str(result["summary_path"]),
            "manifest_path": (
                str(result["manifest_path"])
                if result.get("manifest_path")
                else None
            ),
            "site_entry_path": args.emit_site_entry if emitted is not None else None,
            "site_entries": emitted,
        }
        if emit_error:
            payload["emit_error"] = emit_error
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if errors:
            print("INVALID: matrix report validation failed:", file=sys.stderr)
            for error in errors:
                print(f"  - {error}", file=sys.stderr)
        if not complete and not errors:
            stream = sys.stdout if args.allow_incomplete else sys.stderr
            label = (
                "VALID PARTIAL (not complete; not importable)"
                if args.allow_incomplete
                else "INCOMPLETE: matrix report is not complete"
            )
            print(label, file=stream)
        elif complete and not errors:
            print(
                f"VALID: complete six-target matrix report ({result['summary_path']})"
            )
        if emit_error:
            print(f"EMIT FAILED: {emit_error}", file=sys.stderr)
        elif emitted is not None:
            print(
                f"Wrote site import entry array to {args.emit_site_entry} "
                f"({len(emitted)} entry)"
            )
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if _report_kind(args.report) == MATRIX_KIND:
        return _validate_matrix_cli(args)
    result = validate_report_path(args.report, manifest_path=args.manifest)
    validation = result.validation
    emitted = None
    emit_error: str | None = None
    if args.emit_site_entry:
        if not validation.complete or validation.errors:
            emit_error = "cannot emit a site entry for an invalid or incomplete report"
        else:
            try:
                emitted = _write_site_entry(
                    result,
                    Path(args.emit_site_entry),
                    args.report_path,
                )
            except (OSError, ValueError) as exc:
                emit_error = str(exc)

    ok = (
        not validation.errors
        and (validation.complete or args.allow_incomplete)
        and emit_error is None
    )
    if args.format == "json":
        payload: dict[str, object] = {
            "valid": not validation.errors,
            "complete": validation.complete,
            "importable": validation.complete and not validation.errors,
            "errors": validation.errors,
            "incomplete": validation.incomplete,
            "warnings": validation.warnings,
            "summary_path": str(result.summary_path) if result.summary_path else None,
            "manifest_path": str(result.manifest_path) if result.manifest_path else None,
            "site_entry_path": args.emit_site_entry if emitted is not None else None,
            "site_entries": emitted,
        }
        if emit_error:
            payload["emit_error"] = emit_error
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if validation.errors:
            print("INVALID: report validation failed:", file=sys.stderr)
            for error in validation.errors:
                print(f"  - {error}", file=sys.stderr)
        if not validation.complete and not validation.errors:
            stream = sys.stdout if args.allow_incomplete else sys.stderr
            label = (
                "VALID PARTIAL (not complete; not importable)"
                if args.allow_incomplete
                else "INCOMPLETE: report is not a complete four-target report"
            )
            print(label, file=stream)
            for reason in validation.incomplete:
                print(f"  - {reason}", file=stream)
        elif validation.complete and not validation.errors:
            print(
                f"VALID: complete four-target report ({result.summary_path})"
            )
        if validation.warnings:
            for warning in validation.warnings:
                print(f"WARNING: {warning}", file=sys.stderr)
        if emit_error:
            print(f"EMIT FAILED: {emit_error}", file=sys.stderr)
        elif emitted is not None:
            print(
                f"Wrote site import entry array to {args.emit_site_entry} "
                f"({len(emitted)} entry)"
            )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
