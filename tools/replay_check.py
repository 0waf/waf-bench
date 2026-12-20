#!/usr/bin/env python3
"""Validate BlazeHTTP replay JSON reports."""

import sys

try:
    from .bench_common import load_json, require_args, usage_error
except ImportError:
    from bench_common import load_json, require_args, usage_error


def check_fresh_report(report, expected_runs, expected_warmup):
    if report.get("mode") not in ("keepalive_full_corpus", "fresh_connection"):
        raise SystemExit("unexpected replay mode")
    if report.get("measured_runs") != int(expected_runs):
        raise SystemExit("measured run count mismatch")
    if report.get("warmup_runs") != int(expected_warmup):
        raise SystemExit("warmup run count mismatch")
    if len(report.get("runs", [])) != int(expected_runs):
        raise SystemExit("measured runs array length mismatch")
    if len(report.get("warmup", [])) != int(expected_warmup):
        raise SystemExit("warmup runs array length mismatch")
    for index, run in enumerate(report["runs"], start=1):
        if run.get("completed", 0) <= 0:
            raise SystemExit(
                f"measured run {index} completed no valid HTTP responses"
            )


def check_keepalive_report(report):
    if report.get("mode") != "keepalive":
        raise SystemExit("unexpected mode")
    runs = report.get("runs") or []
    if len(runs) != 1 or runs[0].get("completed", 0) <= 0:
        raise SystemExit("keep-alive scenario completed no valid responses")


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        usage_error("expected subcommand: full | fresh | keepalive")
    command = args[0]
    rest = args[1:]
    if command in ("full", "fresh"):
        require_args(
            rest, 3, "replay_check.py full REPORT_JSON RUNS WARMUP_RUNS"
        )
        check_fresh_report(load_json(rest[0]), rest[1], rest[2])
    elif command == "keepalive":
        require_args(rest, 1, "replay_check.py keepalive REPORT_JSON")
        check_keepalive_report(load_json(rest[0]))
    else:
        usage_error(f"unknown subcommand: {command}")


if __name__ == "__main__":
    main()
