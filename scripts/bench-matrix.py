#!/usr/bin/env python3
"""Run the six-target by five-workload waf-bench comparison matrix."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.cpu_pinning import DEFAULT_PIN_CORES  # noqa: E402
from harness.errors import PerfFailure, PerfSkip, UsageError  # noqa: E402
from harness.matrix import (  # noqa: E402
    ALL_DATASETS,
    DEFAULT_BLAZEHTTP_CORPUS,
    DEFAULT_CACHE_DIR,
    DEFAULT_EXTERNAL_CORPORA,
    EXTERNAL_DATASETS,
    MatrixSettings,
    _parse_datasets,
    _parse_nonnegative,
    _parse_positive,
    _parse_targets,
    normalize_settings,
    run_matrix,
)
from harness.secvec_target import (  # noqa: E402
    DEFAULT_SECVEC_BLOCK_MODE,
    DEFAULT_SECVEC_MAX_REQUEST_BYTES,
    SECVEC_BLOCK_MODES,
)


def _parse_corpora(values: list[str]) -> dict[str, Path]:
    corpora = dict(DEFAULT_EXTERNAL_CORPORA)
    for raw in values:
        if "=" not in raw:
            raise UsageError(f"--corpus must be NAME=PATH, got {raw!r}")
        name, path_text = raw.split("=", 1)
        name = name.strip()
        path_text = path_text.strip()
        if name not in EXTERNAL_DATASETS or not path_text:
            raise UsageError(
                f"--corpus must name one of {', '.join(EXTERNAL_DATASETS)}"
            )
        corpora[name] = Path(path_text).expanduser()
    return corpora


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/bench-matrix.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Run the unified waf-bench matrix: 0waf, SecVec, SafeLine CE, "
            "Baota aaWAF, ModSecurity + OWASP CRS, and native Nginx against "
            "BlazeHTTP, WCP, SecVec wild payloads, GoTestWAF, and synthetic "
            "requests."
        ),
        epilog="""\
By default all six targets and all five workloads run with strict 12-core
CPU pinning. Non-0waf targets are reused from .data/matrix-cache when their
exact version/digest, workload hashes, tools, host environment, and CPU
partition match; 0waf is always rerun. Use --no-reuse-cache to force a full
replay, --resume-run to continue an interrupted matrix in the same output
directory with a matching fingerprint, --check-upstreams to verify the five
non-0waf targets before measuring, and --no-pin-cores to disable CPU pinning.

Example:
  python3 scripts/bench-matrix.py --targets all --datasets all \\
    --rules /path/to/rules.json --0waf-image 0waf/0waf:test-355029a \\
    --safeline-compose-path .data/cache/safeline/compose.yaml \\
    --safeline-compose-sha256 <64-hex> --use-cache \\
    --output-dir .data/matrix-runs/20261230-full
""",
    )
    parser.add_argument(
        "--targets",
        default="all",
        help=(
            "comma-separated targets (0waf, secvec, safeline, baota-aawaf, "
            "nginx-modsecurity, nginx) or all (default: all)"
        ),
    )
    parser.add_argument(
        "--dataset",
        "--datasets",
        dest="datasets",
        default="all",
        help=(
            "comma-separated workloads (blazehttp, wcp, secvec, gotestwaf, "
            "synthetic) or all (default: all)"
        ),
    )
    parser.add_argument(
        "--corpus",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="override an external .wbcorpus path (wcp, secvec, gotestwaf)",
    )
    parser.add_argument(
        "--blazehttp-corpus",
        default=str(DEFAULT_BLAZEHTTP_CORPUS),
        help="BlazeHTTP testcases directory",
    )
    parser.add_argument(
        "--rules",
        default=os.environ.get("WAF_BENCH_RULES", ""),
        help="external 0waf rules catalog JSON",
    )
    parser.add_argument(
        "--rules-source",
        default=os.environ.get("WAF_BENCH_RULES_SOURCE", ""),
        help="human-readable 0waf rules source label",
    )
    parser.add_argument("--output-dir", default="")
    parser.add_argument("--run-id", default="")
    parser.add_argument(
        "--report-path",
        default="",
        help="safe relative reportPath to embed in site-entry.json",
    )
    parser.add_argument("--replace", action="store_true")
    parser.add_argument(
        "--concurrency",
        default="64",
        help="BlazeHTTP replay client concurrency (default: 64)",
    )
    parser.add_argument("--runs", default="1")
    parser.add_argument("--warmup", default="0")
    parser.add_argument("--timeout", default="30s")
    parser.add_argument(
        "--external-concurrency",
        default="12",
        help="external test-set client concurrency (default: 12)",
    )
    parser.add_argument("--external-runs", default="1")
    parser.add_argument("--external-warmup", default="0")
    parser.add_argument("--external-timeout", default="30s")
    parser.add_argument(
        "--nginx-workers",
        default="12",
        help=(
            "worker_processes for Nginx-family targets; SecVec is a single "
            "Go process (default: 12)"
        ),
    )
    parser.add_argument("--synthetic-concurrency", default="64")
    parser.add_argument("--synthetic-warmup", default="2s")
    parser.add_argument("--synthetic-duration", default="10s")
    parser.add_argument("--synthetic-timeout", default="60s")
    parser.add_argument(
        "--limit",
        default="",
        help="optional proportional sample limit for replay workloads (smoke only)",
    )
    pin_group = parser.add_mutually_exclusive_group()
    pin_group.add_argument(
        "--pin-cores",
        default=str(DEFAULT_PIN_CORES),
        help=(
            "strictly pin targets to N physical cores and replay/upstream to "
            f"complementary CPUs (default: {DEFAULT_PIN_CORES})"
        ),
    )
    pin_group.add_argument(
        "--no-pin-cores",
        dest="pin_cores",
        action="store_const",
        const=None,
        help="disable strict CPU pinning",
    )
    parser.add_argument(
        "--cache-dir",
        default=str(DEFAULT_CACHE_DIR),
        help="matrix result cache directory for non-0waf targets",
    )
    parser.add_argument(
        "--no-reuse-cache",
        action="store_true",
        help="ignore cached non-0waf results and rerun every target",
    )
    parser.add_argument("--use-cache", action="store_true")
    parser.add_argument(
        "--resume-run",
        action="store_true",
        help=(
            "continue an interrupted matrix in an existing output directory; "
            "reuse completed target/dataset checkpoints only when the current "
            "fingerprint matches"
        ),
    )
    parser.add_argument(
        "--check-upstreams",
        action="store_true",
        help=(
            "check SecVec, SafeLine CE, Baota aaWAF, ModSecurity + OWASP CRS, "
            "and native Nginx for upstream updates before measuring"
        ),
    )
    parser.add_argument(
        "--allow-upstream-updates",
        action="store_true",
        help=(
            "record detected upstream updates and continue instead of stopping "
            "before the matrix"
        ),
    )
    parser.add_argument("--origin", default="self-hosted-workstation")
    parser.add_argument(
        "--secvec-block-mode",
        choices=SECVEC_BLOCK_MODES,
        default=DEFAULT_SECVEC_BLOCK_MODE,
    )
    parser.add_argument(
        "--secvec-max-request-bytes",
        default=str(DEFAULT_SECVEC_MAX_REQUEST_BYTES),
    )
    parser.add_argument("--0waf-image", dest="zero_waf_image", default="")
    parser.add_argument("--safeline-image-tag", default="")
    parser.add_argument("--safeline-compose-path", default="")
    parser.add_argument("--safeline-compose-sha256", default="")
    parser.add_argument("--safeline-trust-compose", action="store_true")
    parser.add_argument("--aawaf-cloudwaf-package", default="")
    parser.add_argument("--aawaf-images-package", default="")
    parser.add_argument("--modsecurity-image", default="")
    parser.add_argument("--nginx-image", default="")
    return parser


def settings_from_args(args: Any) -> MatrixSettings:
    env = dict(os.environ)
    overrides = (
        ("WAF_BENCH_0WAF_IMAGE", args.zero_waf_image),
        ("WAF_BENCH_SAFELINE_IMAGE_TAG", args.safeline_image_tag),
        ("WAF_BENCH_SAFELINE_COMPOSE", args.safeline_compose_path),
        ("WAF_BENCH_SAFELINE_COMPOSE_SHA256", args.safeline_compose_sha256),
        ("WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE", args.aawaf_cloudwaf_package),
        ("WAF_BENCH_AAWAF_IMAGES_PACKAGE", args.aawaf_images_package),
        ("WAF_BENCH_MODSECURITY_IMAGE", args.modsecurity_image),
        ("WAF_BENCH_NATIVE_NGINX_IMAGE", args.nginx_image),
    )
    for key, value in overrides:
        if value:
            env[key] = value
    if args.safeline_trust_compose:
        env["WAF_BENCH_SAFELINE_TRUST_COMPOSE"] = "1"
    rules_raw = args.rules.strip() or env.get("WAF_BENCH_RULES", "").strip()
    limit = (
        _parse_positive(args.limit.strip(), "--limit")
        if args.limit.strip()
        else None
    )
    pin_cores = (
        _parse_positive(str(args.pin_cores).strip(), "--pin-cores")
        if args.pin_cores is not None
        else None
    )
    return MatrixSettings(
        targets=_parse_targets(args.targets),
        datasets=_parse_datasets(args.datasets),
        rules_path=Path(rules_raw) if rules_raw else None,
        rules_source=args.rules_source.strip() or "external rules catalog",
        blazehttp_corpus=Path(args.blazehttp_corpus).expanduser(),
        corpora=_parse_corpora(list(args.corpus)),
        output_dir=Path(args.output_dir) if args.output_dir.strip() else None,
        run_id=args.run_id.strip() or None,
        concurrency=_parse_positive(args.concurrency, "--concurrency"),
        runs=_parse_positive(args.runs, "--runs"),
        warmup=_parse_nonnegative(args.warmup, "--warmup"),
        timeout=args.timeout.strip(),
        external_concurrency=_parse_positive(
            args.external_concurrency, "--external-concurrency"
        ),
        external_runs=_parse_positive(args.external_runs, "--external-runs"),
        external_warmup=_parse_nonnegative(
            args.external_warmup, "--external-warmup"
        ),
        external_timeout=args.external_timeout.strip(),
        nginx_workers=_parse_positive(args.nginx_workers, "--nginx-workers"),
        synthetic_concurrency=_parse_positive(
            args.synthetic_concurrency, "--synthetic-concurrency"
        ),
        synthetic_warmup=args.synthetic_warmup.strip(),
        synthetic_duration=args.synthetic_duration.strip(),
        synthetic_timeout=args.synthetic_timeout.strip(),
        limit=limit,
        replace=bool(args.replace),
        resume_run=bool(args.resume_run),
        pin_cores=pin_cores,
        reuse_cache=not bool(args.no_reuse_cache),
        cache_dir=Path(args.cache_dir).expanduser(),
        use_cache=bool(args.use_cache),
        check_upstreams=bool(args.check_upstreams),
        allow_upstream_updates=bool(args.allow_upstream_updates),
        secvec_block_mode=args.secvec_block_mode,
        secvec_max_request_bytes=_parse_positive(
            args.secvec_max_request_bytes, "--secvec-max-request-bytes"
        ),
        origin=args.origin.strip() or "self-hosted-workstation",
        env=env,
    )


def _sanitized_command(settings: MatrixSettings) -> list[str]:
    command = [
        "python3",
        "scripts/bench-matrix.py",
        "--targets",
        ",".join(settings.targets),
        "--datasets",
        ",".join(settings.datasets),
        "--concurrency",
        str(settings.concurrency),
        "--runs",
        str(settings.runs),
        "--warmup",
        str(settings.warmup),
        "--timeout",
        settings.timeout,
        "--external-concurrency",
        str(settings.external_concurrency),
        "--external-runs",
        str(settings.external_runs),
        "--external-warmup",
        str(settings.external_warmup),
        "--external-timeout",
        settings.external_timeout,
        "--nginx-workers",
        str(settings.nginx_workers),
    ]
    if "synthetic" in settings.datasets:
        command.extend(
            [
                "--synthetic-concurrency",
                str(settings.synthetic_concurrency),
                "--synthetic-warmup",
                settings.synthetic_warmup,
                "--synthetic-duration",
                settings.synthetic_duration,
                "--synthetic-timeout",
                settings.synthetic_timeout,
            ]
        )
    if settings.limit is not None:
        command.extend(["--limit", str(settings.limit)])
    if settings.pin_cores is not None:
        command.extend(["--pin-cores", str(settings.pin_cores)])
    else:
        command.append("--no-pin-cores")
    if not settings.reuse_cache:
        command.append("--no-reuse-cache")
    if settings.resume_run:
        command.append("--resume-run")
    if settings.check_upstreams:
        command.append("--check-upstreams")
    if settings.allow_upstream_updates:
        command.append("--allow-upstream-updates")
    if "secvec" in settings.targets:
        command.extend(
            [
                "--secvec-block-mode",
                settings.secvec_block_mode,
                "--secvec-max-request-bytes",
                str(settings.secvec_max_request_bytes),
            ]
        )
    return command


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = normalize_settings(settings_from_args(args))
        bundle = run_matrix(
            settings,
            command=_sanitized_command(settings),
            report_path=args.report_path.strip() or None,
        )
    except UsageError as exc:
        print(f"scripts/bench-matrix.py: {exc}", file=sys.stderr)
        return 2
    except PerfSkip as exc:
        print(f"SKIP: {exc}")
        return 0
    except PerfFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    print(
        f"status: {bundle['summary'].get('status')}\n"
        f"summary: {bundle['summary_path']}\n"
        f"report: {bundle['report_md_path']}\n"
        f"manifest: {bundle['manifest_path']}"
        + (
            f"\nsite-entry: {bundle['site_entry_path']}"
            if bundle.get("site_entry_path")
            else ""
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
