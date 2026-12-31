#!/usr/bin/env python3
"""Run external test sets against WAF targets and the supplementary SecVec target."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.errors import PerfFailure, PerfSkip, UsageError  # noqa: E402
from harness.cpu_pinning import DEFAULT_PIN_CORES  # noqa: E402
from harness.secvec_target import (  # noqa: E402
    DEFAULT_SECVEC_BLOCK_MODE,
    DEFAULT_SECVEC_MAX_REQUEST_BYTES,
    SECVEC_BLOCK_MODES,
)
from harness.suite import DEFAULT_NGINX_WORKERS  # noqa: E402
from harness.test_set_runner import (  # noqa: E402
    DEFAULT_CONCURRENCY,
    DEFAULT_RUNS,
    DEFAULT_TIMEOUT,
    DEFAULT_WARMUP,
    SUPPORTED_TARGET_ORDER,
    TestSetRunSettings,
    run_test_sets,
)
from harness.test_sets import (  # noqa: E402
    TEST_SET_SPECS,
    TestSetError,
    default_corpus_path,
)


def _positive_int(value: str, name: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise UsageError(f"{name} must be a positive integer") from exc
    if number <= 0:
        raise UsageError(f"{name} must be a positive integer")
    return number


def _nonnegative_int(value: str, name: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise UsageError(f"{name} must be a non-negative integer") from exc
    if number < 0:
        raise UsageError(f"{name} must be a non-negative integer")
    return number


def _parse_targets(value: str) -> tuple[str, ...]:
    raw = value.strip()
    if not raw:
        raise UsageError("--targets must not be empty")
    if raw.lower() == "all":
        return tuple(SUPPORTED_TARGET_ORDER)
    targets: list[str] = []
    for part in raw.split(","):
        name = part.strip()
        if not name:
            continue
        if name not in SUPPORTED_TARGET_ORDER:
            raise UsageError(
                f"unknown target {name!r}; expected "
                + ", ".join(SUPPORTED_TARGET_ORDER)
                + ", or all"
            )
        if name not in targets:
            targets.append(name)
    if not targets:
        raise UsageError("--targets must name at least one target")
    return tuple(targets)


def _parse_corpora(
    dataset_values: list[str],
    corpus_values: list[str],
) -> tuple[tuple[str, Path], ...]:
    dataset_names: list[str] = []
    for raw in dataset_values:
        for part in raw.split(","):
            name = part.strip()
            if not name:
                continue
            if name == "all":
                for candidate in TEST_SET_SPECS:
                    if candidate not in dataset_names:
                        dataset_names.append(candidate)
                continue
            if name not in TEST_SET_SPECS:
                raise UsageError(
                    f"unknown dataset {name!r}; expected "
                    + ", ".join(TEST_SET_SPECS)
                    + ", or all"
                )
            if name not in dataset_names:
                dataset_names.append(name)
    corpora: list[tuple[str, Path]] = []
    if not dataset_names and not corpus_values:
        dataset_names = ["wcp", "gotestwaf"]
    for name in dataset_names:
        corpora.append((name, default_corpus_path(name)))
    for raw in corpus_values:
        if "=" not in raw:
            raise UsageError(f"--corpus must be NAME=PATH, got {raw!r}")
        name, path_text = raw.split("=", 1)
        if not name.strip() or not path_text.strip():
            raise UsageError(f"--corpus must be NAME=PATH, got {raw!r}")
        corpora.append((name.strip(), Path(path_text.strip())))
    if not corpora:
        raise UsageError("no test-set corpora were selected")
    return tuple(corpora)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/bench-test-sets.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Run local external test-set comparisons (WCP, GoTestWAF, and "
            "optional SecVec wild payloads) against 0waf, SafeLine, aaWAF, "
            "ModSecurity, or the supplementary SecVec full-HTTP target. "
            "Results are supplementary and are not importable into 0waf-site."
        ),
        epilog="""\
By default the WCP and GoTestWAF local packs under .data/corpora/ are run
against 0waf with 12 client connections and 12 Nginx-family workers. Use
--targets 0waf,secvec to compare 0waf with the supplementary SecVec full-HTTP
target, --targets all for all five targets, and --limit N for a fast
deterministic proportional sample. Use --dataset all to include the optional
SecVec wild payload pack, or --corpus NAME=PATH for custom packs.

By default targets are pinned to 12 physical cores and the replay client plus
disposable upstream are pinned to complementary logical CPUs. Use --pin-cores
to choose a different physical-core count, or --no-pin-cores to disable strict
CPU pinning.

Target override environment variables match scripts/bench-four-targets.py:
  WAF_BENCH_0WAF_IMAGE, WAF_BENCH_RULES, WAF_BENCH_RULES_SOURCE,
  WAF_BENCH_SAFELINE_COMPOSE_URL/PATH, WAF_BENCH_SAFELINE_IMAGE_TAG,
  WAF_BENCH_SAFELINE_COMPOSE_SHA256, WAF_BENCH_SAFELINE_TRUST_COMPOSE,
  WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE/IMAGES_PACKAGE,
  WAF_BENCH_MODSECURITY_IMAGE.
""",
    )
    parser.add_argument(
        "--dataset",
        "--datasets",
        dest="dataset",
        action="append",
        default=[],
        help=(
            "test set name(s): wcp, secvec, gotestwaf, or comma-separated "
            "(default: wcp,gotestwaf; use all to include secvec)"
        ),
    )
    parser.add_argument(
        "--corpus",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="custom .wbcorpus path; may be repeated",
    )
    parser.add_argument(
        "--targets",
        default="0waf",
        help=(
            "comma-separated targets (0waf, safeline, baota-aawaf, "
            "nginx-modsecurity, secvec) or all (default: 0waf)"
        ),
    )
    parser.add_argument(
        "--rules",
        default=os.environ.get("WAF_BENCH_RULES", ""),
        help="external 0waf rules catalog JSON (required when 0waf is selected)",
    )
    parser.add_argument(
        "--rules-source",
        default=os.environ.get("WAF_BENCH_RULES_SOURCE", ""),
        help="human-readable 0waf external rules source label",
    )
    parser.add_argument("--output-dir", default="", help="report bundle directory")
    parser.add_argument("--run-id", default="", help="run identifier")
    parser.add_argument("--replace", action="store_true", help="allow writing into a non-empty output directory")
    parser.add_argument(
        "--concurrency",
        default=str(DEFAULT_CONCURRENCY),
        help=(
            "replay client connections/workers per target "
            f"(default: {DEFAULT_CONCURRENCY})"
        ),
    )
    parser.add_argument("--runs", default=str(DEFAULT_RUNS))
    parser.add_argument("--warmup", default=str(DEFAULT_WARMUP))
    parser.add_argument("--timeout", default=DEFAULT_TIMEOUT)
    parser.add_argument(
        "--nginx-workers",
        default=str(DEFAULT_NGINX_WORKERS),
        help=(
            "Nginx worker_processes for Nginx-family targets; SecVec is a "
            f"single Go process (default: {DEFAULT_NGINX_WORKERS})"
        ),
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
        "--secvec-block-mode",
        choices=SECVEC_BLOCK_MODES,
        default=DEFAULT_SECVEC_BLOCK_MODE,
        help=(
            "SecVec target block decision: native Alert or shadow "
            f"WouldBlock (default: {DEFAULT_SECVEC_BLOCK_MODE})"
        ),
    )
    parser.add_argument(
        "--secvec-max-request-bytes",
        default=str(DEFAULT_SECVEC_MAX_REQUEST_BYTES),
        help=(
            "maximum complete SecVec HTTP request bytes; larger requests "
            f"return 413 (default: {DEFAULT_SECVEC_MAX_REQUEST_BYTES})"
        ),
    )
    parser.add_argument(
        "--limit",
        default="",
        help="optional deterministic proportional sample limit per corpus per target",
    )
    parser.add_argument("--origin", default="self-hosted-workstation")
    parser.add_argument("--use-cache", action="store_true")
    parser.add_argument("--0waf-image", dest="zero_waf_image", default="")
    parser.add_argument("--safeline-image-tag", default="")
    parser.add_argument("--safeline-compose-path", default="")
    parser.add_argument("--safeline-compose-sha256", default="")
    parser.add_argument("--safeline-trust-compose", action="store_true")
    parser.add_argument("--aawaf-cloudwaf-package", default="")
    parser.add_argument("--aawaf-images-package", default="")
    parser.add_argument("--modsecurity-image", default="")
    return parser


def settings_from_args(args: Any) -> TestSetRunSettings:
    env = dict(os.environ)
    for env_name, value in (
        ("WAF_BENCH_0WAF_IMAGE", args.zero_waf_image),
        ("WAF_BENCH_SAFELINE_IMAGE_TAG", args.safeline_image_tag),
        ("WAF_BENCH_SAFELINE_COMPOSE", args.safeline_compose_path),
        ("WAF_BENCH_SAFELINE_COMPOSE_SHA256", args.safeline_compose_sha256),
        ("WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE", args.aawaf_cloudwaf_package),
        ("WAF_BENCH_AAWAF_IMAGES_PACKAGE", args.aawaf_images_package),
        ("WAF_BENCH_MODSECURITY_IMAGE", args.modsecurity_image),
    ):
        if value:
            env[env_name] = value
    if args.safeline_trust_compose:
        env["WAF_BENCH_SAFELINE_TRUST_COMPOSE"] = "1"
    rules_raw = args.rules.strip()
    if not rules_raw:
        rules_raw = env.get("WAF_BENCH_RULES", "").strip()
    limit = (
        _positive_int(args.limit.strip(), "--limit")
        if args.limit.strip()
        else None
    )
    pin_cores = (
        _positive_int(str(args.pin_cores).strip(), "--pin-cores")
        if args.pin_cores is not None
        else None
    )
    return TestSetRunSettings(
        corpora=_parse_corpora(list(args.dataset), list(args.corpus)),
        targets=_parse_targets(args.targets),
        rules_path=Path(rules_raw) if rules_raw else None,
        rules_source=args.rules_source.strip()
        or env.get("WAF_BENCH_RULES_SOURCE", "").strip()
        or "external rules catalog",
        output_dir=Path(args.output_dir) if args.output_dir.strip() else None,
        run_id=args.run_id.strip() or None,
        concurrency=_positive_int(args.concurrency, "--concurrency"),
        runs=_positive_int(args.runs, "--runs"),
        warmup=_nonnegative_int(args.warmup, "--warmup"),
        timeout=args.timeout.strip(),
        nginx_workers=_positive_int(args.nginx_workers, "--nginx-workers"),
        limit=limit,
        secvec_block_mode=args.secvec_block_mode,
        secvec_max_request_bytes=_positive_int(
            args.secvec_max_request_bytes, "--secvec-max-request-bytes"
        ),
        origin=args.origin.strip() or "self-hosted-workstation",
        replace=bool(args.replace),
        use_cache=bool(args.use_cache),
        pin_cores=pin_cores,
        env=env,
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = settings_from_args(args)
        bundle = run_test_sets(settings)
    except (UsageError, TestSetError) as exc:
        print(f"scripts/bench-test-sets.py: {exc}", file=sys.stderr)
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
        f"status: complete\n"
        f"summary: {bundle['summary_path']}\n"
        f"report: {bundle['report_md_path']}\n"
        f"manifest: {bundle['manifest_path']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
