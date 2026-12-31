"""Standalone local runner for external test sets and the SecVec target."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from . import REPO_ROOT, log, runtime as harness
from .adapters import TARGET_ORDER
from .corpus_pack import (
    CorpusPackError,
    read_corpus_pack_header,
    verify_corpus_pack,
)
from .cpu_pinning import (
    CpuPartition,
    format_cpu_list,
    plan_cpu_partition,
    validate_cpu_partition,
)
from .errors import PerfFailure, PerfSkip, UsageError
from .report import (
    _cell,
    _format_metric,
    collect_environment,
    inspect_external_corpus,
)
from .report_schema import REQUIRED_METRICS
from .secvec_target import (
    DEFAULT_SECVEC_BLOCK_MODE,
    DEFAULT_SECVEC_MAX_REQUEST_BYTES,
    SECVEC_TARGET_ID,
    RunningSecVecTarget,
    SecVecBuild,
    build_secvec_server,
    validate_secvec_options,
)
from .suite import (
    DEFAULT_NGINX_WORKERS,
    RunningTarget,
    SuiteContext,
    SuiteSettings,
    _replay_corpus,
    _replay_exclusion_ids,
    go_build_env,
)
from .test_sets import ensure_local_data_path

SUPPORTED_TARGET_ORDER = (*TARGET_ORDER, SECVEC_TARGET_ID)
DEFAULT_TARGETS = ("0waf",)
DEFAULT_CONCURRENCY = 12
DEFAULT_RUNS = 1
DEFAULT_WARMUP = 0
DEFAULT_TIMEOUT = "30s"
DEFAULT_LIMIT: int | None = None
DEFAULT_UPSTREAM_DESCRIPTION = (
    "disposable Go HTTP upstream on loopback/host address (upstream/)"
)
EXTRA_CORPUS_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


@dataclass
class TestSetRunSettings:
    corpora: tuple[tuple[str, Path], ...]
    targets: tuple[str, ...] = DEFAULT_TARGETS
    rules_path: Path | None = None
    rules_source: str = "external rules catalog"
    output_dir: Path | None = None
    run_id: str | None = None
    raw_dir: Path | None = None
    concurrency: int = DEFAULT_CONCURRENCY
    runs: int = DEFAULT_RUNS
    warmup: int = DEFAULT_WARMUP
    timeout: str = DEFAULT_TIMEOUT
    nginx_workers: int = DEFAULT_NGINX_WORKERS
    limit: int | None = DEFAULT_LIMIT
    secvec_block_mode: str = DEFAULT_SECVEC_BLOCK_MODE
    secvec_max_request_bytes: int = DEFAULT_SECVEC_MAX_REQUEST_BYTES
    origin: str = "self-hosted-workstation"
    replace: bool = False
    use_cache: bool = False
    pin_cores: int | None = None
    cpu_partition: CpuPartition | None = None
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _normalize_corpora(
    items: tuple[tuple[str, Path], ...],
) -> tuple[tuple[str, Path], ...]:
    if not items:
        raise UsageError("at least one --dataset or --corpus is required")
    normalized: list[tuple[str, Path]] = []
    seen_names: set[str] = set()
    seen_paths: set[Path] = set()
    for raw_name, raw_path in items:
        name = str(raw_name).strip()
        if not EXTRA_CORPUS_NAME_RE.fullmatch(name):
            raise UsageError(f"invalid test-set name: {raw_name!r}")
        if name in seen_names:
            raise UsageError(f"duplicate test-set name: {name}")
        path = Path(raw_path).expanduser().resolve()
        if not path.is_file():
            raise UsageError(f"test-set corpus not found: {path}")
        try:
            header = read_corpus_pack_header(path)
        except CorpusPackError as exc:
            raise UsageError(f"invalid test-set corpus {path}: {exc}") from exc
        if str(header.get("id")) != name:
            raise UsageError(
                f"test-set name {name!r} does not match pack id {header.get('id')!r}"
            )
        if path in seen_paths:
            raise UsageError(f"duplicate test-set corpus path: {path}")
        seen_names.add(name)
        seen_paths.add(path)
        normalized.append((name, path))
    return tuple(normalized)


def normalize_settings(settings: TestSetRunSettings) -> TestSetRunSettings:
    corpora = _normalize_corpora(settings.corpora)
    targets_list: list[str] = []
    for target_id in settings.targets:
        if target_id not in SUPPORTED_TARGET_ORDER:
            raise UsageError(
                f"unknown target {target_id!r}; expected "
                + ", ".join(SUPPORTED_TARGET_ORDER)
            )
        if target_id not in targets_list:
            targets_list.append(target_id)
    if not targets_list:
        raise UsageError("at least one target is required")
    if settings.concurrency <= 0:
        raise UsageError("--concurrency must be positive")
    if settings.runs <= 0:
        raise UsageError("--runs must be positive")
    if settings.warmup < 0:
        raise UsageError("--warmup must be non-negative")
    if settings.nginx_workers <= 0:
        raise UsageError("--nginx-workers must be positive")
    validate_secvec_options(
        block_mode=settings.secvec_block_mode,
        max_request_bytes=settings.secvec_max_request_bytes,
    )
    timeout_seconds = harness.parse_duration_seconds(settings.timeout)
    if timeout_seconds is None or timeout_seconds <= 0:
        raise UsageError("--timeout must be a positive seconds or Go duration")
    if settings.limit is not None and settings.limit <= 0:
        raise UsageError("--limit must be positive")
    cpu_partition = settings.cpu_partition
    if settings.pin_cores is not None:
        if settings.pin_cores <= 0:
            raise UsageError("--pin-cores must be a positive integer")
        if cpu_partition is None:
            cpu_partition = plan_cpu_partition(settings.pin_cores)
        elif cpu_partition.requested_cores != settings.pin_cores:
            raise UsageError(
                f"cpu partition requests {cpu_partition.requested_cores} "
                f"physical cores, but --pin-cores requested {settings.pin_cores}"
            )
    if cpu_partition is not None:
        validate_cpu_partition(cpu_partition)
    effective_pin_cores = (
        settings.pin_cores
        if settings.pin_cores is not None
        else (
            cpu_partition.requested_cores
            if cpu_partition is not None
            else None
        )
    )
    rules_path: Path | None = None
    if settings.rules_path is not None:
        rules_path = Path(settings.rules_path).expanduser().resolve()
    if "0waf" in targets_list:
        if rules_path is None:
            raise UsageError(
                "external rules catalog is required for the 0waf target via --rules"
            )
        if not rules_path.is_file():
            raise UsageError(f"external rules catalog not found: {rules_path}")
    run_id = (
        settings.run_id.strip()
        if isinstance(settings.run_id, str) and settings.run_id.strip()
        else "test-sets-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    )
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,127}", run_id):
        raise UsageError(
            "run_id must use letters, digits, dot, underscore, or hyphen"
        )
    output_dir = (
        Path(settings.output_dir)
        if settings.output_dir is not None
        else REPO_ROOT / ".data" / "test-set-runs" / run_id
    )
    output_dir = ensure_local_data_path(output_dir, kind="test-set report")
    if output_dir.exists() and any(output_dir.iterdir()) and not settings.replace:
        raise UsageError(
            f"output directory is not empty: {output_dir}; choose a new path or pass --replace"
        )
    raw_dir = (
        Path(settings.raw_dir)
        if settings.raw_dir is not None
        else output_dir / "raw"
    )
    raw_dir = ensure_local_data_path(raw_dir, kind="raw result")
    if raw_dir != (output_dir / "raw").resolve():
        raise UsageError(
            "raw results must stay in <output-dir>/raw so report paths remain relative"
        )
    return TestSetRunSettings(
        corpora=corpora,
        targets=tuple(targets_list),
        rules_path=rules_path,
        rules_source=settings.rules_source.strip() or "external rules catalog",
        output_dir=output_dir,
        run_id=run_id,
        raw_dir=raw_dir,
        concurrency=settings.concurrency,
        runs=settings.runs,
        warmup=settings.warmup,
        timeout=harness.normalize_duration(settings.timeout),
        nginx_workers=settings.nginx_workers,
        limit=settings.limit,
        secvec_block_mode=settings.secvec_block_mode,
        secvec_max_request_bytes=settings.secvec_max_request_bytes,
        origin=settings.origin.strip() or "self-hosted-workstation",
        replace=settings.replace,
        use_cache=settings.use_cache,
        pin_cores=effective_pin_cores,
        cpu_partition=cpu_partition,
        env=dict(settings.env),
    )


def _sanitized_command(settings: TestSetRunSettings) -> list[str]:
    command = [
        "python3",
        "scripts/bench-test-sets.py",
        "--targets",
        ",".join(settings.targets or ()),
        "--datasets",
        ",".join(name for name, _ in settings.corpora),
        "--concurrency",
        str(settings.concurrency),
        "--runs",
        str(settings.runs),
        "--warmup",
        str(settings.warmup),
        "--timeout",
        settings.timeout,
        "--nginx-workers",
        str(settings.nginx_workers),
    ]
    if settings.limit is not None:
        command.extend(["--limit", str(settings.limit)])
    if SECVEC_TARGET_ID in (settings.targets or ()):
        command.extend(
            [
                "--secvec-block-mode",
                settings.secvec_block_mode,
                "--secvec-max-request-bytes",
                str(settings.secvec_max_request_bytes),
            ]
        )
    if settings.pin_cores is not None:
        command.extend(["--pin-cores", str(settings.pin_cores)])
    else:
        command.append("--no-pin-cores")
    return command


def _write_json(path: Path, payload: Any) -> bytes:
    data = (
        json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    ).encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return data


def _sanitize_local_paths(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): _sanitize_local_paths(item) for key, item in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_local_paths(item) for item in value]
    if not isinstance(value, str):
        return value
    if value.startswith(("http://", "https://")):
        return value
    if str(REPO_ROOT) in value or "/home/" in value:
        if value.startswith("/"):
            return Path(value).name
        text = value.replace(str(REPO_ROOT), "<repo>")
        return re.sub(r"/home/[^\s\"']+", "<local>", text)
    return value


def _metric_status_ok(metric: Any) -> bool:
    return (
        isinstance(metric, dict)
        and metric.get("status") == "measured"
        and metric.get("value") is not None
    )


def validate_test_set_report(summary: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(summary, dict):
        return ["summary must be a JSON object"]
    if summary.get("kind") != "waf-bench-test-sets-report":
        errors.append("kind must be 'waf-bench-test-sets-report'")
    if summary.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    if summary.get("formal_report") is not False:
        errors.append("formal_report must be false")
    if summary.get("site_importable") is not False:
        errors.append("site_importable must be false")
    targets = summary.get("targets")
    if not isinstance(targets, list) or not targets:
        errors.append("targets must be a non-empty array")
        target_names: list[str] = []
    else:
        target_names = [
            str(item.get("name"))
            for item in targets
            if isinstance(item, dict) and item.get("name")
        ]
    datasets = summary.get("datasets")
    if not isinstance(datasets, list) or not datasets:
        errors.append("datasets must be a non-empty array")
        return errors
    dataset_hashes: set[str] = set()
    for index, dataset in enumerate(datasets):
        label = f"datasets[{index}]"
        if not isinstance(dataset, dict):
            errors.append(f"{label} must be an object")
            continue
        for key in ("name", "version", "source", "sha256", "samples", "black", "white"):
            if dataset.get(key) in (None, ""):
                errors.append(f"{label}.{key} is missing")
        sha = dataset.get("sha256")
        if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha):
            dataset_hashes.add(sha)
        else:
            errors.append(f"{label}.sha256 must be 64 hex characters")
        results = dataset.get("results")
        if not isinstance(results, dict) or not results:
            errors.append(f"{label}.results must be a non-empty object")
            continue
        for target_name in target_names:
            result = results.get(target_name)
            if not isinstance(result, dict):
                errors.append(f"{label}.results.{target_name} is missing")
                continue
            metrics = result.get("metrics")
            if not isinstance(metrics, dict):
                errors.append(f"{label}.results.{target_name}.metrics is missing")
                continue
            for metric_name in REQUIRED_METRICS:
                if not _metric_status_ok(metrics.get(metric_name)):
                    errors.append(
                        f"{label}.results.{target_name}.metrics.{metric_name} is not measured"
                    )
    hashes = summary.get("hashes")
    if not isinstance(hashes, dict):
        errors.append("hashes must be an object")
    else:
        listed = hashes.get("datasets")
        if not isinstance(listed, list):
            errors.append("hashes.datasets must be an array")
        else:
            listed_hashes = {
                str(item.get("sha256"))
                for item in listed
                if isinstance(item, dict) and item.get("sha256")
            }
            for sha in dataset_hashes:
                if sha not in listed_hashes:
                    errors.append(f"hashes.datasets does not include {sha}")

    provenance = summary.get("provenance")
    if isinstance(provenance, dict):
        scenario = provenance.get("scenario")
        if isinstance(scenario, dict):
            concurrency = scenario.get("client_concurrency")
            if (
                not isinstance(concurrency, int)
                or isinstance(concurrency, bool)
                or concurrency <= 0
            ):
                errors.append(
                    "provenance.scenario.client_concurrency must be a positive integer"
                )
            targets = summary.get("targets")
            target_names = {
                str(item.get("name"))
                for item in (targets if isinstance(targets, list) else [])
                if isinstance(item, dict)
            }
            if any(name != SECVEC_TARGET_ID for name in target_names):
                workers = scenario.get("nginx_workers", scenario.get("target_workers"))
                if (
                    not isinstance(workers, int)
                    or isinstance(workers, bool)
                    or workers <= 0
                ):
                    errors.append(
                        "provenance.scenario.nginx_workers must be a positive integer"
                    )
            if SECVEC_TARGET_ID in target_names:
                if scenario.get("secvec_process_model") != "single-go-process":
                    errors.append(
                        "provenance.scenario.secvec_process_model must be single-go-process"
                    )
                gomaxprocs = scenario.get("secvec_gomaxprocs")
                if (
                    not isinstance(gomaxprocs, int)
                    or isinstance(gomaxprocs, bool)
                    or gomaxprocs <= 0
                ):
                    errors.append(
                        "provenance.scenario.secvec_gomaxprocs must be a positive integer"
                    )

    serialized = json.dumps(summary, ensure_ascii=False)
    for forbidden in (str(REPO_ROOT), "/home/"):
        if forbidden in serialized:
            errors.append(f"summary contains a local absolute path fragment: {forbidden}")
    return errors


def render_markdown(summary: Mapping[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"# waf-bench external test-set report: {_cell(summary.get('run_id'))}")
    lines.append("")
    lines.append(
        "- Scope: supplementary external test-set results; this is not a formal "
        "four-target BlazeHTTP report and is not importable into 0waf-site."
    )
    lines.append(f"- Date: {_cell(summary.get('date'))}")
    if summary.get("generated_at"):
        lines.append(f"- Generated at: {_cell(summary.get('generated_at'))}")
    sampling = summary.get("sampling")
    if isinstance(sampling, dict) and sampling.get("limit") is not None:
        lines.append(
            f"- Sampling: deterministic proportional limit of "
            f"{_cell(sampling.get('limit'))} requests per corpus per target."
        )
    provenance = (
        summary.get("provenance")
        if isinstance(summary.get("provenance"), dict)
        else {}
    )
    scenario = (
        provenance.get("scenario")
        if isinstance(provenance.get("scenario"), dict)
        else {}
    )
    if scenario:
        fairness_parts = [
            f"client concurrency {_cell(scenario.get('client_concurrency'))}"
        ]
        nginx_workers = scenario.get("nginx_workers", scenario.get("target_workers"))
        if nginx_workers is not None:
            fairness_parts.append(
                f"Nginx-family workers {_cell(nginx_workers)}"
            )
        if scenario.get("secvec_process_model") == "single-go-process":
            fairness_parts.append("SecVec single Go process")
        lines.append(
            "- Fairness: "
            + "; ".join(fairness_parts)
            + f"; {_cell(scenario.get('fairness'))}"
        )
        cpu_pinning = scenario.get("cpu_pinning")
        if isinstance(cpu_pinning, dict) and cpu_pinning.get("enabled"):
            target_cpus = format_cpu_list(
                cpu_pinning.get("target_cpus") or []
            )
            client_cpus = format_cpu_list(
                cpu_pinning.get("client_cpus") or []
            )
            lines.append(
                f"- CPU pinning: targets {_cell(target_cpus)} "
                f"({_cell(cpu_pinning.get('target_physical_cores'))} physical "
                f"cores), replay/upstream {_cell(client_cpus)}; replay runs "
                "under taskset and target/upstream affinity is verified "
                "before and after every corpus."
            )
    lines.append("")

    environment = (
        summary.get("environment")
        if isinstance(summary.get("environment"), dict)
        else {}
    )
    lines.append("## Environment")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    for key in (
        "host",
        "cpu",
        "memory",
        "kernel",
        "docker",
        "cpuset",
        "origin",
        "upstream",
    ):
        lines.append(f"| {key} | {_cell(environment.get(key))} |")
    lines.append("")

    lines.append("## Targets")
    lines.append("")
    lines.append("| Target | Product | Version | Digest | Source |")
    lines.append("| --- | --- | --- | --- | --- |")
    for target in summary.get("targets") or []:
        if not isinstance(target, dict):
            continue
        source = target.get("source") if isinstance(target.get("source"), dict) else {}
        source_text = (
            source.get("reference") or source.get("url") or source.get("file_name")
        )
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(target.get("name")),
                    _cell(target.get("product")),
                    _cell(target.get("version")),
                    _cell(target.get("digest")),
                    _cell(source_text),
                ]
            )
            + " |"
        )
    lines.append("")

    for dataset in summary.get("datasets") or []:
        if not isinstance(dataset, dict):
            continue
        lines.append(
            f"## {_cell(dataset.get('name'))} ({_cell(dataset.get('version'))})"
        )
        lines.append("")
        lines.append(
            f"- Source: {_cell(dataset.get('source'))} @ "
            f"{_cell(dataset.get('revision'))}"
        )
        lines.append(f"- License: {_cell(dataset.get('license'))}")
        lines.append(f"- Projection: {_cell(dataset.get('projection'))}")
        lines.append(
            f"- Samples: {_cell(dataset.get('samples'))} "
            f"({_cell(dataset.get('black'))} black / "
            f"{_cell(dataset.get('white'))} white); "
            f"sha256: {_cell(dataset.get('sha256'))}"
        )
        lines.append("")
        lines.append(
            "| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Selected/Total |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: |")
        results = dataset.get("results") if isinstance(dataset.get("results"), dict) else {}
        for target in summary.get("targets") or []:
            if not isinstance(target, dict):
                continue
            target_name = str(target.get("name") or "")
            result = results.get(target_name)
            if not isinstance(result, dict):
                lines.append(f"| {_cell(target_name)} | MISSING | MISSING | MISSING | MISSING | MISSING | MISSING | MISSING |")
                continue
            metrics = result.get("metrics") if isinstance(result.get("metrics"), dict) else {}
            corpus = result.get("corpus") if isinstance(result.get("corpus"), dict) else {}
            values = [
                _format_metric(metrics.get(metric_name), metric_name)
                for metric_name in REQUIRED_METRICS
            ]
            selected = f"{corpus.get('selected', '?')}/{corpus.get('total', '?')}"
            lines.append(
                f"| {_cell(target_name)} | "
                + " | ".join(_cell(value) for value in values)
                + f" | {_cell(selected)} |"
            )
        lines.append("")

    lines.append("## Provenance and hashes")
    lines.append("")
    command = provenance.get("command")
    if isinstance(command, list):
        command = " ".join(str(item) for item in command)
    lines.append(f"- Tool: {_cell(provenance.get('tool'))}")
    lines.append(f"- Command: {_cell(command)}")
    inputs = provenance.get("inputs")
    if isinstance(inputs, list) and inputs:
        lines.append("")
        lines.append("| Input | Kind | Reference | SHA-256 |")
        lines.append("| --- | --- | --- | --- |")
        for item in inputs:
            if not isinstance(item, dict):
                continue
            lines.append(
                "| "
                + " | ".join(
                    [
                        _cell(item.get("name")),
                        _cell(item.get("kind")),
                        _cell(item.get("reference") or item.get("source")),
                        _cell(item.get("sha256")),
                    ]
                )
                + " |"
            )
    hashes = summary.get("hashes") if isinstance(summary.get("hashes"), dict) else {}
    raw_results = hashes.get("raw_results")
    if isinstance(raw_results, list) and raw_results:
        lines.append("")
        lines.append("| Raw result | SHA-256 |")
        lines.append("| --- | --- |")
        for item in raw_results:
            if isinstance(item, dict):
                lines.append(
                    f"| {_cell(item.get('path'))} | {_cell(item.get('sha256'))} |"
                )
    lines.append("")
    lines.append("## Notes and limitations")
    lines.append("")
    lines.append(
        "- HTTP 403 is classified as a WAF block; unresolved requests count as "
        "non-blocks for the conservative detection/FP/accuracy metrics."
    )
    datasets = [
        item for item in summary.get("datasets") or [] if isinstance(item, dict)
    ]
    by_id = {str(item.get("id") or ""): item for item in datasets}
    if "wcp" in by_id:
        lines.append(
            "- WCP requests are normalized from OpenAppSec's JSON objects; Host "
            "is replaced with waf-bench.invalid and Content-Length is recomputed."
        )
    secvec = by_id.get("secvec")
    if secvec is not None:
        if secvec.get("projection") == "secvec-payload-get-query-v1":
            projection = "GET query requests (input=<percent-encoded payload>)"
        else:
            projection = "POST form requests (input=<percent-encoded payload>)"
        lines.append(
            "- SecVec's public wild_github_benchmark holdout payloads are "
            f"projected into {projection}; this is a waf-bench projection, not "
            "SecVec's native detector benchmark."
        )
    if "gotestwaf" in by_id:
        lines.append(
            "- GoTestWAF requests are materialized with GoTestWAF's own loader, "
            "encoders, and placeholders; GraphQL assumes availability at / and "
            "gRPC combinations are excluded."
        )
    cpu_pinning = scenario.get("cpu_pinning")
    if (
        isinstance(cpu_pinning, dict)
        and cpu_pinning.get("enabled")
        and cpu_pinning.get("shared_physical_cores")
    ):
        lines.append(
            "- Strict CPU pinning gives targets and replay/upstream disjoint "
            "logical CPUs. Because targets use all host physical cores, "
            "replay/upstream runs on their SMT sibling CPUs."
        )
    target_names = {
        str(item.get("name"))
        for item in summary.get("targets") or []
        if isinstance(item, dict)
    }
    if SECVEC_TARGET_ID in target_names:
        lines.append(
            "- The SecVec target is a real TCP HTTP/1.1 reverse proxy: each "
            "complete raw wire request is scanned by SecVec HTTPWorker "
            "(HTTPWire1), blocked requests return HTTP 403, and allowed "
            "requests are forwarded to the disposable upstream. It is a "
            "single Go process with no worker_processes or worker-count "
            "setting; GOMAXPROCS follows the CPUs available to the pinned "
            "process."
        )
        max_request_bytes = scenario.get("secvec_max_request_bytes")
        if isinstance(max_request_bytes, int) and max_request_bytes > 0:
            max_request_text = (
                f"{max_request_bytes / (1024 * 1024):g} MiB "
                f"({max_request_bytes} bytes)"
            )
        else:
            max_request_text = _cell(max_request_bytes)
        lines.append(
            f"- SecVec target block mode is {_cell(scenario.get('secvec_block_mode', 'alert'))}; "
            f"requests larger than {max_request_text} return HTTP 413 before scanning."
        )
        lines.append(
            "- SecVec v0.4.2 admits at most 128 KiB of field payload and "
            "128 KiB of decoded data per request by default. A 1 MiB single "
            "form field is omitted and marked Review/Incomplete "
            "(HTTPPayloadLimit) rather than Alert in the default alert mode, "
            "so 1 MiB POST throughput is not full-body inspection."
        )
    lines.append(
        "- These are descriptive single-host measurements; no SLO or product "
        "ranking claim is implied."
    )
    lines.append("")
    return "\n".join(lines)


def run_test_sets(settings: TestSetRunSettings) -> dict[str, Any]:
    settings = normalize_settings(settings)
    partition = settings.cpu_partition
    for name, corpus_path in settings.corpora:
        try:
            verify_corpus_pack(corpus_path, full=True)
        except CorpusPackError as exc:
            raise PerfFailure(
                f"test-set corpus {name} failed integrity verification: {exc}"
            ) from exc
    run_id = str(settings.run_id)
    date = datetime.now(timezone.utc).date().isoformat()
    assert settings.output_dir is not None
    assert settings.raw_dir is not None
    needs_docker = any(
        target_id != SECVEC_TARGET_ID for target_id in settings.targets
    )
    if needs_docker:
        ok, reason = harness.docker_available()
        if not ok:
            raise PerfSkip(
                f"Docker is unavailable ({reason}); test sets were not run"
            )
    harness.require_tools(["go", harness.c_compiler()])
    with tempfile.TemporaryDirectory(prefix="waf-bench-test-sets-") as tmp_name:
        tmp = Path(tmp_name)
        build_env = go_build_env(settings.env)
        log("building replay and disposable upstream binaries")
        replay_bin = harness.build_go_binary(
            tmp,
            "./replay",
            "waf-replay",
            log_name="replay-build.log",
            env=build_env,
        )
        upstream_bin = harness.build_go_binary(
            tmp,
            "./upstream",
            "perf-upstream",
            log_name="upstream-build.log",
            env=build_env,
        )
        secvec_build: SecVecBuild | None = None
        if SECVEC_TARGET_ID in settings.targets:
            secvec_build = build_secvec_server(
                tmp / "secvec-build",
                block_mode=settings.secvec_block_mode,
                max_request_bytes=settings.secvec_max_request_bytes,
                env=settings.env,
            )
        context = SuiteContext(
            work_dir=tmp / "work",
            raw_dir=settings.raw_dir,
            replay_bin=replay_bin,
            upstream_bin=upstream_bin,
            replay_sha256=sha256_file(replay_bin),
            upstream_sha256=sha256_file(upstream_bin),
        )
        context.work_dir.mkdir(parents=True, exist_ok=True)
        suite_settings = SuiteSettings(
            corpus_dir=settings.corpora[0][1],
            rules_path=settings.rules_path or Path("/nonexistent"),
            rules_source=settings.rules_source,
            output_dir=settings.output_dir,
            run_id=run_id,
            concurrency=settings.concurrency,
            runs=settings.runs,
            warmup=settings.warmup,
            timeout=settings.timeout,
            nginx_workers=settings.nginx_workers,
            synthetic=False,
            origin=settings.origin,
            upstream_description=DEFAULT_UPSTREAM_DESCRIPTION,
            raw_dir=settings.raw_dir,
            use_cache=settings.use_cache,
            target_cpus=(
                partition.target_cpus if partition is not None else ()
            ),
            client_cpus=(
                partition.client_cpus if partition is not None else ()
            ),
            env=dict(settings.env),
        )
        resolutions: list[dict[str, Any]] = []
        raw_by_corpus: dict[str, dict[str, dict[str, Any]]] = {
            name: {} for name, _ in settings.corpora
        }
        pin_evidence_by_target: dict[str, dict[str, Any]] = {}
        def record_target(
            target_id: str,
            running: Any,
            rss_containers: list[str],
            rss_pids: list[int] | None = None,
        ) -> None:
            resolutions.append(running.resolution)
            pin_observation: dict[str, Any] = {
                "check_count": 0,
                "verified_phases": [],
                "target": None,
                "upstream": None,
            }

            def record_pin_check(phase: str, name: str) -> None:
                if partition is None:
                    return
                verify = getattr(running, "verify_cpu_pinning", None)
                if verify is None:
                    raise PerfFailure(
                        f"[{target_id}] target cannot verify strict CPU pinning"
                    )
                evidence = verify()
                if not isinstance(evidence, dict):
                    raise PerfFailure(
                        f"[{target_id}] strict CPU pinning returned no evidence"
                    )
                pin_observation["check_count"] += 1
                pin_observation["verified_phases"].append(f"{phase}:{name}")
                if evidence.get("target") is not None:
                    pin_observation["target"] = evidence["target"]
                if evidence.get("upstream") is not None:
                    pin_observation["upstream"] = evidence["upstream"]

            for name, corpus_path in settings.corpora:
                record_pin_check("before", name)
                raw_name = f"{target_id}-{name}.json"
                raw_path = settings.raw_dir / raw_name
                replay_kwargs: dict[str, Any] = {
                    "corpus_path": corpus_path,
                    "raw_path": raw_path,
                    "settings": suite_settings,
                    "context": context,
                    "target_port": running.target_port,
                    "rss_containers": rss_containers,
                    "corpus_label": f"test set {name}",
                    "scenario_name": name,
                    "limit": settings.limit,
                }
                if rss_pids:
                    replay_kwargs["rss_pids"] = rss_pids
                metrics, raw_summary, raw_sha = _replay_corpus(
                    target_id,
                    **replay_kwargs,
                )
                raw_by_corpus[name][target_id] = {
                    "metrics": metrics,
                    "raw_summary": raw_summary,
                    "raw_sha256": raw_sha,
                    "raw_file": raw_name,
                }
                record_pin_check("after", name)
            if partition is not None:
                pin_evidence_by_target[target_id] = pin_observation

        for target_id in settings.targets:
            if target_id == SECVEC_TARGET_ID:
                if secvec_build is None:
                    raise PerfFailure("SecVec target build is unavailable")
                with RunningSecVecTarget(
                    secvec_build,
                    upstream_bin=upstream_bin,
                    work_dir=context.work_dir / "secvec-target",
                    block_mode=settings.secvec_block_mode,
                    max_request_bytes=settings.secvec_max_request_bytes,
                    target_cpus=(
                        partition.target_cpus if partition is not None else ()
                    ),
                    client_cpus=(
                        partition.client_cpus if partition is not None else ()
                    ),
                ) as running:
                    record_target(
                        target_id,
                        running,
                        rss_containers=[],
                        rss_pids=running.rss_pids,
                    )
                continue
            with RunningTarget(target_id, suite_settings, context) as running:
                record_target(
                    target_id,
                    running,
                    rss_containers=running.rss_containers,
                )

        environment = collect_environment(
            origin=settings.origin,
            upstream=DEFAULT_UPSTREAM_DESCRIPTION,
        )
        ruleset: dict[str, Any] | None = None
        for resolution in resolutions:
            if resolution.get("name") == "0waf" or resolution.get("site_target") == "0waf":
                target_rules = resolution.get("rules")
                if isinstance(target_rules, dict) and target_rules.get("sha256"):
                    ruleset = {
                        "source": str(
                            target_rules.get("source") or settings.rules_source
                        ),
                        "version": str(target_rules.get("version") or ""),
                        "sha256": str(target_rules["sha256"]).lower(),
                        "count": target_rules.get("count"),
                    }
                break

        datasets_payload: list[dict[str, Any]] = []
        dataset_hashes: list[dict[str, str]] = []
        raw_hashes: list[dict[str, str]] = []
        provenance_inputs: list[dict[str, Any]] = []
        for name, corpus_path in settings.corpora:
            exclusion_sets = {
                _replay_exclusion_ids(raw_by_corpus[name][target]["raw_summary"])
                for target in settings.targets
            }
            if len(exclusion_sets) != 1:
                raise PerfFailure(
                    f"targets reported different effective exclusions for {name}"
                )
            try:
                dataset = inspect_external_corpus(
                    corpus_path,
                    effective_exclusions=list(next(iter(exclusion_sets))),
                )
            except CorpusPackError as exc:
                raise PerfFailure(
                    f"test-set corpus {name} changed or became invalid: {exc}"
                ) from exc
            results: dict[str, Any] = {}
            for target_id in settings.targets:
                item = raw_by_corpus[name][target_id]
                raw_summary = item["raw_summary"]
                corpus_info = (
                    raw_summary.get("corpus")
                    if isinstance(raw_summary.get("corpus"), dict)
                    else {}
                )
                raw_rel = f"raw/{item['raw_file']}"
                results[target_id] = {
                    "metrics": item["metrics"],
                    "corpus": {
                        "total": corpus_info.get("total"),
                        "selected": corpus_info.get("selected"),
                        "selected_black": corpus_info.get("selected_black"),
                        "selected_white": corpus_info.get("selected_white"),
                        "selection": corpus_info.get("selection"),
                        "format": corpus_info.get("format"),
                    },
                    "raw_result": raw_rel,
                    "raw_sha256": item["raw_sha256"],
                }
                raw_hashes.append(
                    {"path": raw_rel, "sha256": item["raw_sha256"]}
                )
            dataset["results"] = results
            datasets_payload.append(dataset)
            dataset_hashes.append(
                {"name": str(dataset["name"]), "sha256": str(dataset["sha256"])}
            )
            provenance_inputs.append(
                {
                    "kind": "dataset",
                    "name": str(dataset["name"]),
                    "source": str(dataset["source"]),
                    "reference": str(dataset.get("pack_file") or corpus_path.name),
                    "sha256": str(dataset["sha256"]),
                }
            )
        if ruleset is not None:
            provenance_inputs.append(
                {
                    "kind": "rules",
                    "name": "external rules catalog",
                    "source": str(ruleset["source"]),
                    "sha256": str(ruleset["sha256"]),
                }
            )
        provenance_inputs.extend(
            [
                {
                    "kind": "tool",
                    "name": "waf-bench replay binary",
                    "reference": "go build ./replay",
                    "sha256": context.replay_sha256,
                },
                {
                    "kind": "tool",
                    "name": "waf-bench disposable upstream binary",
                    "reference": "go build ./upstream",
                    "sha256": context.upstream_sha256,
                },
            ]
        )
        if secvec_build is not None:
            provenance_inputs.append(
                {
                    "kind": "tool",
                    "name": "waf-bench SecVec HTTP target server",
                    "reference": (
                        f"{secvec_build.module['path']}"
                        f"@{secvec_build.module['version']}"
                    ),
                    "sha256": secvec_build.binary_sha256,
                }
            )
        has_nginx_target = any(
            target_id != SECVEC_TARGET_ID
            for target_id in settings.targets
        )
        scenario_provenance: dict[str, Any] = {
            "mode": "keepalive_external_test_sets",
            "client_concurrency": settings.concurrency,
            "target_process_models": {
                target_id: (
                    "single-go-process"
                    if target_id == SECVEC_TARGET_ID
                    else "nginx-workers"
                )
                for target_id in settings.targets
            },
            "measured_runs": settings.runs,
            "warmup_runs": settings.warmup,
            "timeout": settings.timeout,
            "fairness": (
                (
                    "same replay client concurrency, Nginx-family "
                    "worker_processes when applicable, SecVec single Go "
                    "process, strict CPU affinity "
                    f"(targets: {format_cpu_list(partition.target_cpus)} on "
                    f"{partition.target_physical_cores} physical cores; "
                    f"replay/upstream: {format_cpu_list(partition.client_cpus)}), "
                    "disposable upstream, HTTP/1.1 raw replay, timeout, and "
                    "conservative HTTP 403 block classification across all "
                    "targets."
                )
                if partition is not None
                else (
                    "same replay client concurrency, Nginx-family "
                    "worker_processes when applicable, SecVec single Go "
                    "process, disposable upstream, HTTP/1.1 raw replay, "
                    "timeout, and conservative HTTP 403 block classification "
                    "across all targets."
                )
            ),
            "worker_semantics": {
                "nginx_targets": (
                    "worker_processes pinned and observed by the target adapter"
                ),
                "secvec": (
                    "single Go process with no worker_processes or "
                    "worker-count setting; GOMAXPROCS follows the CPUs "
                    "available to the pinned process"
                ),
            },
        }
        if has_nginx_target:
            scenario_provenance["nginx_workers"] = settings.nginx_workers
        if partition is not None:
            scenario_provenance["cpu_pinning"] = {
                **partition.to_dict(),
                "taskset": "util-linux taskset",
                "verification": (
                    "replay was launched and verified with taskset on the "
                    "client CPU set; target container cgroup cpusets and host "
                    "thread masks plus upstream thread masks were verified "
                    "before and after every corpus"
                ),
                "targets": pin_evidence_by_target,
            }
        else:
            scenario_provenance["cpu_pinning"] = {
                "enabled": False,
                "mode": "disabled",
            }
        if secvec_build is not None:
            secvec_resolution = next(
                (
                    resolution
                    for resolution in resolutions
                    if resolution.get("name") == SECVEC_TARGET_ID
                    or resolution.get("site_target") == SECVEC_TARGET_ID
                ),
                None,
            )
            secvec_process = (
                secvec_resolution.get("process")
                if isinstance(secvec_resolution, dict)
                else None
            )
            secvec_detection = (
                secvec_resolution.get("detection")
                if isinstance(secvec_resolution, dict)
                else None
            )
            scenario_provenance.update(
                {
                    "secvec_block_mode": settings.secvec_block_mode,
                    "secvec_max_request_bytes": settings.secvec_max_request_bytes,
                    "secvec_process_model": "single-go-process",
                    "secvec_gomaxprocs": (
                        secvec_process.get("gomaxprocs")
                        if isinstance(secvec_process, dict)
                        else secvec_build.metadata["gomaxprocs"]
                    ),
                    "secvec_representation": secvec_build.metadata[
                        "representation"
                    ],
                    "secvec_binary_sha256": secvec_build.binary_sha256,
                    "secvec_model_sha256": secvec_build.metadata[
                        "model_sha256"
                    ],
                    **(
                        {
                            "secvec_detection_limits": dict(
                                secvec_detection["limits"]
                            )
                        }
                        if isinstance(secvec_detection, dict)
                        and isinstance(secvec_detection.get("limits"), dict)
                        else {}
                    ),
                }
            )
        summary: dict[str, Any] = {
            "schema_version": 1,
            "kind": "waf-bench-test-sets-report",
            "formal_report": False,
            "site_importable": False,
            "run_id": run_id,
            "date": date,
            "generated_at": datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "environment": environment,
            "targets": resolutions,
            **({"ruleset": ruleset} if ruleset is not None else {}),
            "datasets": datasets_payload,
            **(
                {"sampling": {"limit": settings.limit}}
                if settings.limit is not None
                else {}
            ),
            "provenance": {
                "tool": "waf-bench external test-set runner",
                "tool_version": "0.2.0",
                "command": _sanitized_command(settings),
                "inputs": provenance_inputs,
                "scenario": scenario_provenance,
            },
            "hashes": {
                "datasets": dataset_hashes,
                "raw_results": raw_hashes,
            },
        }
        summary = _sanitize_local_paths(summary)
        for item in summary["hashes"]["raw_results"]:
            raw_path = settings.output_dir / str(item["path"])
            if not raw_path.is_file():
                raise PerfFailure(f"raw result file is missing: {raw_path}")
            if sha256_file(raw_path) != item["sha256"]:
                raise PerfFailure(f"raw result SHA-256 mismatch: {raw_path}")
        errors = validate_test_set_report(summary)
        if errors:
            raise PerfFailure(
                "test-set report is invalid: " + "; ".join(errors)
            )
        settings.output_dir.mkdir(parents=True, exist_ok=True)
        summary_bytes = _write_json(settings.output_dir / "summary.json", summary)
        report_md = render_markdown(summary).encode("utf-8")
        (settings.output_dir / "report.md").write_bytes(report_md)
        manifest = {
            "schema_version": 1,
            "kind": "waf-bench-test-sets-manifest",
            "run_id": run_id,
            "date": date,
            "files": {
                "summary": {
                    "path": "summary.json",
                    "size_bytes": len(summary_bytes),
                    "sha256": sha256_bytes(summary_bytes),
                },
                "report_md": {
                    "path": "report.md",
                    "size_bytes": len(report_md),
                    "sha256": sha256_bytes(report_md),
                },
            },
            "hashes": summary["hashes"],
        }
        _write_json(settings.output_dir / "manifest.json", manifest)
        return {
            "output_dir": str(settings.output_dir),
            "summary_path": str(settings.output_dir / "summary.json"),
            "report_md_path": str(settings.output_dir / "report.md"),
            "manifest_path": str(settings.output_dir / "manifest.json"),
            "summary": summary,
        }
