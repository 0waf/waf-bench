#!/usr/bin/env python3
"""One-command release benchmark: four targets + native Nginx + validation.

Runs bench-four-targets.py with a locally pinned SafeLine compose file and
cache, attaches the native Nginx baseline, validates the report, checks for
obvious anomaly values, and writes a small manifest with report hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from harness.release_check import (  # noqa: E402
    check_summary,
    compare_with_baseline,
    find_previous_summary,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the release four-target benchmark with pinned SafeLine compose, native Nginx baseline, validation and anomaly checks."
    )
    parser.add_argument("--0waf-image", dest="zero_waf_image", default=os.environ.get("WAF_BENCH_0WAF_IMAGE", ""))
    parser.add_argument("--rules", default=os.environ.get("WAF_BENCH_RULES", ""))
    parser.add_argument("--rules-source", default=os.environ.get("WAF_BENCH_RULES_SOURCE", ""))
    parser.add_argument("--corpus", default=os.environ.get("WAF_CORPUS_DIR", str(ROOT / ".data/blazehttp/testcases")))
    parser.add_argument(
        "--extra-corpus",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="repeatable supplementary .wbcorpus test set forwarded to bench-four-targets.py",
    )
    parser.add_argument(
        "--extra-limit",
        default="",
        help="optional proportional limit per extra corpus forwarded to bench-four-targets.py",
    )
    parser.add_argument("--run-id", default="")
    parser.add_argument("--output-dir", default="")
    parser.add_argument("--raw-dir", default="")
    parser.add_argument("--native-raw-dir", default="")
    parser.add_argument("--concurrency", type=int, default=64)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--nginx-workers", type=int, default=12)
    parser.add_argument("--synthetic-concurrency", type=int, default=64)
    parser.add_argument("--synthetic-warmup", default="2s")
    parser.add_argument("--synthetic-duration", default="10s")
    parser.add_argument("--safeline-compose-path", default=str(ROOT / ".data/cache/safeline/compose.yaml"))
    parser.add_argument("--safeline-compose-sha256", default="")
    parser.add_argument("--refresh-cache", action="store_true")
    parser.add_argument("--skip-native", action="store_true")
    parser.add_argument("--min-detection", type=float, default=0.01)
    parser.add_argument("--max-deviation", type=float, default=0.35)
    parser.add_argument("--allow-deviation", action="store_true",
                        help="warn instead of failing when target metrics deviate sharply from the previous report")
    parser.add_argument("--baseline-report", default="",
                        help="path to a previous report summary.json (default: latest complete report)")
    parser.add_argument("--prewarm-cache", action="store_true",
                        help="resolve the pinned SafeLine compose file when the local cache is missing")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if not args.zero_waf_image:
        parser.error("--0waf-image (or WAF_BENCH_0WAF_IMAGE) is required")
    if args.zero_waf_image.endswith(":latest"):
        parser.error("--0waf-image must be an exact version tag or digest, not :latest")
    if not args.rules:
        parser.error("--rules (or WAF_BENCH_RULES) is required")
    if not args.rules_source:
        args.rules_source = "external rules catalog"
    if not args.run_id:
        date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        tag = args.zero_waf_image.rsplit(":", 1)[-1] if "@" not in args.zero_waf_image else "run"
        args.run_id = f"{date}-{tag}-four-target"
    if not args.output_dir:
        args.output_dir = str(ROOT / "reports" / args.run_id)
    if not args.raw_dir:
        args.raw_dir = str(ROOT / ".data/raw" / args.run_id)
    if not args.native_raw_dir:
        args.native_raw_dir = str(ROOT / ".data/raw" / f"{args.run_id}-native-nginx")
    return args


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_command(label: str, command: list[str], env: dict[str, str], dry_run: bool) -> None:
    print(f"==> {label}", flush=True)
    print(f"    {shlex.join(command)}", flush=True)
    if dry_run:
        return
    subprocess.run(command, cwd=ROOT, env=env, check=True)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    output_dir = Path(args.output_dir)
    raw_dir = Path(args.raw_dir)
    native_raw_dir = Path(args.native_raw_dir)
    corpus = Path(args.corpus)
    rules = Path(args.rules)
    compose_path = Path(args.safeline_compose_path)
    if output_dir.exists():
        print(
            f"bench-release: output directory already exists: {output_dir}\n"
            "Remove it or choose a new --run-id/--output-dir to avoid overwriting a reviewed report.",
            file=sys.stderr,
        )
        return 2
    if not corpus.is_dir():
        print(f"bench-release: corpus directory not found: {corpus}", file=sys.stderr)
        return 2
    if not rules.is_file():
        print(f"bench-release: rules file not found: {rules}", file=sys.stderr)
        return 2
    if not compose_path.is_file() and args.prewarm_cache and not args.dry_run:
        run_command(
            "prewarm SafeLine compose cache",
            [sys.executable, str(ROOT / "scripts/targetctl.py"), "resolve", "safeline"],
            dict(os.environ),
            False,
        )
    if not compose_path.is_file():
        print(
            f"bench-release: pinned SafeLine compose file not found: {compose_path}\n"
            "Warm the cache once before a release benchmark, then pin its SHA-256:\n"
            "  python3 scripts/targetctl.py resolve safeline\n"
            "  sha256sum .data/cache/safeline/compose.yaml\n"
            "Or re-run with --prewarm-cache to perform the first step automatically.",
            file=sys.stderr,
        )
        return 2
    compose_sha = args.safeline_compose_sha256.strip() or sha256_file(compose_path)

    env = dict(os.environ)
    env["WAF_BENCH_SAFELINE_TLS_INSECURE"] = "1"
    env["WAF_BENCH_MODSECURITY_REQ_BODY_NOFILES_LIMIT"] = "2097152"

    four_cmd = [
        sys.executable, str(ROOT / "scripts/bench-four-targets.py"),
        "--corpus", str(corpus),
        "--rules", str(rules),
        "--rules-source", args.rules_source,
        "--run-id", args.run_id,
        "--0waf-image", args.zero_waf_image,
        "--safeline-compose-path", str(compose_path),
        "--safeline-compose-sha256", compose_sha,
        "--raw-dir", str(raw_dir),
        "--output-dir", str(output_dir),
        "--concurrency", str(args.concurrency),
        "--runs", str(args.runs),
        "--nginx-workers", str(args.nginx_workers),
        "--synthetic-concurrency", str(args.synthetic_concurrency),
        "--synthetic-warmup", args.synthetic_warmup,
        "--synthetic-duration", args.synthetic_duration,
    ]
    if not args.refresh_cache:
        four_cmd.append("--use-cache")
    for extra_corpus in args.extra_corpus:
        four_cmd.extend(["--extra-corpus", extra_corpus])
    if args.extra_limit.strip():
        four_cmd.extend(["--extra-limit", args.extra_limit.strip()])
    run_command("four-target benchmark", four_cmd, env, args.dry_run)

    if not args.skip_native:
        native_cmd = [
            sys.executable, str(ROOT / "scripts/bench-native-nginx.py"),
            "--corpus", str(corpus),
            "--concurrency", str(args.concurrency),
            "--runs", str(args.runs),
            "--nginx-workers", str(args.nginx_workers),
            "--synthetic-concurrency", str(args.synthetic_concurrency),
            "--synthetic-warmup", args.synthetic_warmup,
            "--synthetic-duration", args.synthetic_duration,
            "--raw-dir", str(native_raw_dir),
            "--report-dir", str(output_dir),
        ]
        run_command("native Nginx baseline", native_cmd, env, args.dry_run)

    validate_cmd = [sys.executable, str(ROOT / "tools/validate_report.py"), str(output_dir)]
    run_command("validate report", validate_cmd, env, args.dry_run)
    if args.dry_run:
        print("dry-run complete; no benchmark was executed.")
        return 0

    summary_path = output_dir / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    anomalies = check_summary(summary, min_detection=args.min_detection)
    if anomalies:
        print("bench-release: report anomaly gate FAILED:", file=sys.stderr)
        for issue in anomalies:
            print(f"  - {issue}", file=sys.stderr)
        print(f"report kept for inspection at {output_dir}", file=sys.stderr)
        return 1

    baseline_doc = None
    baseline_path = Path(args.baseline_report) if args.baseline_report else None
    if baseline_path:
        if not baseline_path.is_file():
            print(f"bench-release: baseline report not found: {baseline_path}", file=sys.stderr)
            return 2
        baseline_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
    else:
        found = find_previous_summary(ROOT / "reports", exclude_dir=output_dir)
        if found:
            baseline_path, baseline_doc = found
    if baseline_doc is not None:
        deviations = compare_with_baseline(summary, baseline_doc, max_deviation=args.max_deviation)
        print(f"deviation baseline: {baseline_path}", flush=True)
        if deviations:
            if args.allow_deviation:
                print("bench-release: WARNING metric deviation vs baseline (allowed by --allow-deviation):", flush=True)
            else:
                print("bench-release: metric deviation gate FAILED vs baseline:", file=sys.stderr)
            for issue in deviations:
                print(f"  - {issue}", file=sys.stderr if not args.allow_deviation else sys.stdout)
            if not args.allow_deviation:
                print(
                    "Review the report or re-run with --allow-deviation if the change is intentional; "
                    f"report kept for inspection at {output_dir}",
                    file=sys.stderr,
                )
                return 1

    files = {}
    for name in ("summary.json", "report.md", "manifest.json", "site-entry.json"):
        path = output_dir / name
        if path.is_file():
            files[name] = {
                "path": str(path),
                "size_bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
    manifest_dir = ROOT / ".data/manifests"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    release_manifest = {
        "run_id": args.run_id,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "report_dir": str(output_dir.resolve()),
        "image": args.zero_waf_image,
        "rules_source": args.rules_source,
        "safeline_compose_sha256": compose_sha,
        "files": files,
        "targets": [
            {
                "name": target.get("name"),
                "version": target.get("version"),
                "digest": target.get("digest"),
            }
            for target in summary.get("targets", [])
        ],
        "metrics": {
            name: {
                "detection": item.get("detection", {}).get("value"),
                "false_positive_rate": item.get("false_positive_rate", {}).get("value"),
                "rps": item.get("rps", {}).get("value"),
            }
            for name, item in summary.get("metrics", {}).items()
            if isinstance(item, dict)
        },
        "native_nginx": {
            "version": (summary.get("native_nginx") or {}).get("version"),
            "rps": ((summary.get("native_nginx") or {}).get("metrics") or {}).get("rps", {}).get("value"),
        } if summary.get("native_nginx") else None,
    }
    manifest_path = manifest_dir / f"{args.run_id}.json"
    manifest_path.write_text(json.dumps(release_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"release benchmark complete: {args.run_id}", flush=True)
    print(f"manifest: {manifest_path}", flush=True)
    print(json.dumps(release_manifest, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
