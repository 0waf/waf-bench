"""Environment capture, Markdown rendering, and bundle generation/validation."""

from __future__ import annotations

import hashlib
import html
import json
import os
import platform
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from . import REPO_ROOT
from .adapters import docker as docker_utils
from .adapters import http as http_utils
from .adapters.base import SITE_TARGET_ORDER, TARGET_ORDER, sha256_file, utc_now
from .corpus_pack import inspect_corpus_pack, verify_corpus_pack
from .report_schema import (
    MANIFEST_KIND,
    REPORT_KIND,
    RATE_METRICS,
    REQUIRED_METRICS,
    SCHEMA_VERSION,
    ReportIncompleteError,
    ValidationResult,
    analyze_summary,
    build_site_entry,
    compute_completeness,
    validate_manifest,
    validate_site_index,
    validate_summary,
)
from .synthetic import SCENARIO_NAMES

_UNSET = object()
_CPU_RANGE_RE = re.compile(r"(\d+)(?:-(\d+))?")


def _within(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def format_cpu_set(cpus: Iterable[int]) -> str:
    values = sorted({int(cpu) for cpu in cpus if int(cpu) >= 0})
    if not values:
        return ""
    ranges: list[str] = []
    start = prev = values[0]
    for value in values[1:]:
        if value == prev + 1:
            prev = value
            continue
        ranges.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = value
    ranges.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(ranges)


def parse_cpu_set(text: str) -> list[int]:
    cpus: list[int] = []
    for part in text.strip().split(","):
        part = part.strip()
        if not part:
            continue
        match = _CPU_RANGE_RE.fullmatch(part)
        if match is None:
            continue
        start = int(match.group(1))
        end = int(match.group(2) or match.group(1))
        if end < start:
            continue
        cpus.extend(range(start, end + 1))
    return cpus


def read_cpu_model(path: Path = Path("/proc/cpuinfo")) -> str | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    preferred: list[str] = []
    fallback: list[str] = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        normalized_key = key.strip().lower()
        candidate = value.strip()
        if not candidate or candidate.lower() in {"unknown", "none"}:
            continue
        if normalized_key in {"model name", "hardware"}:
            preferred.append(candidate)
        elif normalized_key == "processor" and not candidate.isdigit():
            fallback.append(candidate)
    for candidate in (*preferred, *fallback):
        return candidate
    candidate = platform.processor().strip()
    return candidate or None


def read_mem_total_kib(path: Path = Path("/proc/meminfo")) -> int | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("MemTotal:"):
            match = re.search(r"(\d+)", line)
            if match:
                return int(match.group(1))
    return None


def format_memory(total_kib: int | None) -> str | None:
    if total_kib is None or total_kib <= 0:
        return None
    return f"{total_kib / (1024 * 1024):.1f} GiB"


def read_cpuset() -> str | None:
    try:
        affinity = sorted(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        affinity = []
    if affinity:
        return format_cpu_set(affinity)
    for candidate in (
        Path("/sys/fs/cgroup/cpuset.cpus.effective"),
        Path("/sys/fs/cgroup/cpuset/cpuset.cpus"),
    ):
        try:
            value = candidate.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if value:
            return value
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("Cpus_allowed_list:"):
                value = line.split(":", 1)[1].strip()
                if value:
                    return value
    except OSError:
        pass
    return None


def collect_environment(
    *,
    origin: str | None = None,
    upstream: str | None = None,
    docker_version: Any = _UNSET,
    docker_version_getter: Callable[[], str | None] | None = None,
) -> dict[str, Any]:
    """Capture the host/Docker/CPU/cpuset/origin/upstream report environment."""

    if docker_version is not _UNSET:
        docker_value = docker_version
    elif docker_version_getter is not None:
        docker_value = docker_version_getter()
    else:
        docker_value = docker_utils.docker_server_version()
    if isinstance(docker_value, str):
        docker_value = docker_value.strip() or None

    host = socket.gethostname().strip() or None
    uname = getattr(os, "uname", None)
    if uname is not None:
        info = uname()
        kernel = info.release.strip() or None
        os_name = f"{info.sysname} {info.release} {info.machine}".strip()
    else:
        kernel = platform.release().strip() or None
        os_name = platform.platform().strip() or None
    memory_kib = read_mem_total_kib()
    return {
        "host": host,
        "cpu": read_cpu_model(),
        "cpu_count": os.cpu_count(),
        "memory": format_memory(memory_kib),
        "memory_total_kib": memory_kib,
        "kernel": kernel,
        "docker": docker_value,
        "cpuset": read_cpuset(),
        "origin": origin or "self-hosted-workstation",
        "upstream": upstream
        or "disposable Go HTTP upstream on loopback (upstream/)",
        "os": os_name or None,
        "architecture": platform.machine() or None,
        "python_version": platform.python_version(),
    }


def _sample_paths(corpus_dir: Path) -> list[Path]:
    if not corpus_dir.is_dir():
        raise ValueError(f"corpus directory not found: {corpus_dir}")
    paths = [
        path
        for path in corpus_dir.rglob("*")
        if path.is_file() and path.suffix in {".black", ".white"}
    ]
    if not paths:
        raise ValueError(f"no .black/.white samples found under {corpus_dir}")
    return sorted(paths, key=lambda item: item.relative_to(corpus_dir).as_posix())


def hash_corpus_tree(corpus_dir: Path) -> dict[str, Any]:
    """Compute a deterministic SHA-256 manifest hash over BlazeHTTP samples."""

    corpus_dir = Path(corpus_dir).resolve()
    paths = _sample_paths(corpus_dir)
    manifest_lines: list[str] = []
    black = 0
    white = 0
    for path in paths:
        rel = path.relative_to(corpus_dir).as_posix()
        if path.suffix == ".black":
            black += 1
        else:
            white += 1
        manifest_lines.append(f"{sha256_file(path)}  {rel}\n")
    tree_sha = hashlib.sha256(
        "".join(manifest_lines).encode("utf-8")
    ).hexdigest()
    return {
        "samples": black + white,
        "black": black,
        "white": white,
        "sha256": tree_sha,
        "hash_kind": "sorted-file-sha256-tree",
        "files": {path.relative_to(corpus_dir).as_posix(): path for path in paths},
    }


def inspect_blazehttp_corpus(
    corpus_dir: Path,
    *,
    version: str,
    source: str = "https://github.com/chaitin/blazehttp",
    revision: str | None = None,
    effective_exclusions: Iterable[str] = (),
) -> dict[str, Any]:
    """Build dataset metadata with full and effective scope counts/hashes."""

    corpus_dir = Path(corpus_dir).resolve()
    full = hash_corpus_tree(corpus_dir)
    files = full.pop("files")
    exclusions = sorted({str(item).replace("\\", "/") for item in effective_exclusions})
    for rel in exclusions:
        if rel not in files:
            raise ValueError(f"effective exclusion is not a corpus sample: {rel}")
    remaining = [
        (rel, path)
        for rel, path in files.items()
        if rel not in set(exclusions)
    ]
    eff_black = sum(1 for rel, _ in remaining if rel.endswith(".black"))
    eff_white = sum(1 for rel, _ in remaining if rel.endswith(".white"))
    eff_lines = [
        f"{sha256_file(path)}  {rel}\n"
        for rel, path in sorted(remaining, key=lambda item: item[0])
    ]
    eff_sha = hashlib.sha256(
        "".join(eff_lines).encode("utf-8")
    ).hexdigest()
    return {
        "name": "BlazeHTTP",
        "id": "blazehttp",
        "version": version,
        "source": source,
        "revision": revision,
        "samples": full["samples"],
        "black": full["black"],
        "white": full["white"],
        "sha256": full["sha256"],
        "hash_kind": full["hash_kind"],
        "scopes": {
            "full": {
                "samples": full["samples"],
                "black": full["black"],
                "white": full["white"],
                "sha256": full["sha256"],
                "exclusions": [],
            },
            "effective": {
                "samples": len(remaining),
                "black": eff_black,
                "white": eff_white,
                "sha256": eff_sha,
                "exclusions": exclusions,
            },
        },
    }


def inspect_external_corpus(
    corpus_path: Path,
    *,
    effective_exclusions: Iterable[str] = (),
) -> dict[str, Any]:
    """Build dataset metadata from a self-describing ``.wbcorpus`` pack."""

    path = Path(corpus_path)
    verify_corpus_pack(path, full=True)
    return inspect_corpus_pack(
        path,
        effective_exclusions=effective_exclusions,
    )


def _cell(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = "".join(
        " " if ord(ch) < 0x20 or ord(ch) == 0x7F else ch
        for ch in str(value)
    ).strip()
    if not text:
        return "null"
    text = html.escape(text, quote=False)
    text = text.replace("\\", "\\\\")
    for char in "`*_[]!#~":
        text = text.replace(char, "\\" + char)
    text = text.replace("|", "&#124;")
    return text


def _format_metric(metric: Any, metric_name: str) -> str:
    if not isinstance(metric, dict):
        return "MISSING"
    status = metric.get("status")
    value = metric.get("value")
    if status != "measured" or value is None:
        label = str(status or "missing").replace("_", " ").upper()
        reason = metric.get("reason") or metric.get("note")
        return f"{label} (value=null)" + (f": {reason}" if reason else "")
    try:
        if metric_name in RATE_METRICS:
            return f"{float(value) * 100:.2f}%"
        if metric_name in {"rps", "rss_kib"}:
            return f"{float(value):.2f}"
        if metric_name == "latency_ms" and isinstance(value, dict):
            return (
                f"mean={float(value['mean']):.3f}, "
                f"p50={float(value['p50']):.3f}, "
                f"p95={float(value['p95']):.3f}, "
                f"p99={float(value['p99']):.3f}"
            )
    except (KeyError, TypeError, ValueError):
        return "INVALID"
    return _cell(value)


def _sanitize_report_value(value: Any, *, key: str | None = None) -> Any:
    if isinstance(value, dict):
        return {
            item_key: _sanitize_report_value(item, key=str(item_key))
            for item_key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _sanitize_report_value(
                item,
                key=key if key in {"repo_tags", "repo_digests"} else None,
            )
            for item in value
        ]
    if not isinstance(value, str):
        return value
    if key in {"url", "source"} and value.lower().startswith(
        ("http://", "https://")
    ):
        return http_utils.redact_url(value)
    if key == "reference" and "://" in value:
        return http_utils.redact_url(value)
    if key in {"ref", "image_ref", "repo_tags", "repo_digests"}:
        return docker_utils.redact_image_reference(value)
    return value


def render_markdown_report(summary: dict[str, Any]) -> str:
    """Render report.md without inventing numbers for missing/unrun metrics."""

    summary = _sanitize_report_value(summary)
    lines: list[str] = []
    complete = summary.get("complete") is True
    lines.append(f"# waf-bench report: {_cell(summary.get('run_id'))}")
    lines.append("")
    lines.append(
        f"- Status: **{_cell(summary.get('status'))}** "
        f"(complete four-target report: {_cell(complete)})"
    )
    lines.append(f"- Date: {_cell(summary.get('date'))}")
    if summary.get("generated_at"):
        lines.append(f"- Generated at: {_cell(summary.get('generated_at'))}")
    if not complete:
        lines.append(
            "- **This report is not complete and cannot be imported into 0waf-site.** "
            "Missing or unrun values are shown as null/NOT RUN, never as zero or pass."
        )
    lines.append("")

    environment = summary.get("environment")
    lines.append("## Environment")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    if isinstance(environment, dict):
        for key in (
            "host",
            "cpu",
            "cpu_count",
            "memory",
            "kernel",
            "docker",
            "cpuset",
            "origin",
            "upstream",
            "os",
            "architecture",
            "python_version",
        ):
            if key in environment:
                lines.append(f"| {key} | {_cell(environment.get(key))} |")
    else:
        lines.append("| environment | null |")
    lines.append("")

    lines.append("## Targets")
    lines.append("")
    lines.append(
        "| Target | Site target | Product | Version | Digest | Source | "
        "Resident version | Rules version |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    targets = summary.get("targets") if isinstance(summary.get("targets"), list) else []
    by_name: dict[str, dict[str, Any]] = {}
    for target in targets:
        if not isinstance(target, dict):
            continue
        name = target.get("name")
        if not isinstance(name, str):
            continue
        by_name[name] = target
        source = target.get("source") if isinstance(target.get("source"), dict) else {}
        resident = target.get("resident") if isinstance(target.get("resident"), dict) else {}
        rules = target.get("rules") if isinstance(target.get("rules"), dict) else {}
        source_text = source.get("reference") or source.get("url") or source.get("file_name")
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(name),
                    _cell(target.get("site_target")),
                    _cell(target.get("product")),
                    _cell(target.get("version")),
                    _cell(target.get("digest")),
                    _cell(source_text),
                    _cell(resident.get("version")),
                    _cell(rules.get("version")),
                ]
            )
            + " |"
        )
    for target_name in TARGET_ORDER:
        if target_name not in by_name:
            lines.append(
                f"| {target_name} | {_cell(None)} | {_cell(None)} | {_cell(None)} | "
                f"{_cell(None)} | {_cell(None)} | {_cell(None)} | {_cell(None)} |"
            )
    lines.append("")

    image_rows: list[list[Any]] = []
    for target_name in TARGET_ORDER:
        target = by_name.get(target_name, {})
        images = target.get("images")
        if not isinstance(images, list):
            image = target.get("image")
            images = [image] if isinstance(image, dict) else []
        for image in images:
            if not isinstance(image, dict):
                continue
            image_rows.append(
                [
                    target_name,
                    image.get("role"),
                    image.get("ref") or ",".join(image.get("repo_tags") or []),
                    image.get("version"),
                    image.get("image_id"),
                    image.get("digest"),
                    image.get("digest_kind"),
                ]
            )
    lines.append("## Images and packages")
    lines.append("")
    if image_rows:
        lines.append(
            "| Target | Role | Reference/tags | Version | Image ID | Digest | Digest kind |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for row in image_rows:
            lines.append("| " + " | ".join(_cell(item) for item in row) + " |")
    else:
        lines.append("No image records present.")
    lines.append("")
    package_rows: list[list[Any]] = []
    for target_name in TARGET_ORDER:
        packages = by_name.get(target_name, {}).get("packages")
        if not isinstance(packages, dict):
            continue
        for package_name, package in packages.items():
            if not isinstance(package, dict):
                continue
            package_rows.append(
                [
                    target_name,
                    package_name,
                    package.get("url") or package.get("file_name"),
                    package.get("sha256"),
                    package.get("size_bytes"),
                ]
            )
    if package_rows:
        lines.append("| Target | Package | Source | SHA-256 | Bytes |")
        lines.append("| --- | --- | --- | --- | --- |")
        for row in package_rows:
            lines.append("| " + " | ".join(_cell(item) for item in row) + " |")
        lines.append("")

    ruleset = summary.get("ruleset") if isinstance(summary.get("ruleset"), dict) else {}
    lines.append("## 0waf external ruleset")
    lines.append("")
    lines.append("| Source | Version | SHA-256 | Count |")
    lines.append("| --- | --- | --- | --- |")
    lines.append(
        "| "
        + " | ".join(
            _cell(ruleset.get(key))
            for key in ("source", "version", "sha256", "count")
        )
        + " |"
    )
    lines.append("")

    lines.append("## Datasets")
    lines.append("")
    lines.append(
        "| Dataset | Version | Source | SHA-256 | Samples (B/W) | Full scope | Effective scope |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    datasets = summary.get("datasets") if isinstance(summary.get("datasets"), list) else []
    for dataset in datasets:
        if not isinstance(dataset, dict):
            continue
        scopes = dataset.get("scopes") if isinstance(dataset.get("scopes"), dict) else {}
        full = scopes.get("full") if isinstance(scopes.get("full"), dict) else {}
        effective = scopes.get("effective") if isinstance(scopes.get("effective"), dict) else {}

        def scope_text(scope: dict[str, Any]) -> str:
            if not scope:
                return "MISSING"
            return (
                f"{scope.get('samples', 'null')} "
                f"({scope.get('black', 'null')}/{scope.get('white', 'null')})"
            )

        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(dataset.get("name")),
                    _cell(dataset.get("version")),
                    _cell(dataset.get("source")),
                    _cell(dataset.get("sha256")),
                    _cell(
                        f"{dataset.get('samples')} "
                        f"({dataset.get('black')}/{dataset.get('white')})"
                    ),
                    _cell(scope_text(full)),
                    _cell(scope_text(effective)),
                ]
            )
            + " |"
        )
    if not datasets:
        lines.append("| null | null | null | null | null | MISSING | MISSING |")
    lines.append("")

    lines.append("## Metrics (descriptive, no SLO pass/fail claim)")
    lines.append("")
    lines.append(
        "| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |"
    )
    lines.append("| --- | ---: | ---: | ---: | ---: | --- | ---: |")
    metrics = summary.get("metrics") if isinstance(summary.get("metrics"), dict) else {}
    for target_name in TARGET_ORDER:
        target_metrics = metrics.get(target_name)
        if not isinstance(target_metrics, dict):
            target_metrics = {}
        values = [
            _format_metric(target_metrics.get(metric_name), metric_name)
            for metric_name in REQUIRED_METRICS
        ]
        # Order columns: detection, false_positive_rate, accuracy, rps,
        # latency_ms, rss_kib.
        lines.append(
            f"| {target_name} | "
            + " | ".join(_cell(value) for value in values)
            + " |"
        )
    lines.append("")
    lines.append(
        "A metric with status `not_run`, `error`, or `not_applicable` carries "
        "`value: null`; it is displayed as NOT RUN/ERROR and is never treated "
        "as zero or as a pass."
    )
    lines.append("")

    external_datasets = [
        item
        for item in datasets
        if isinstance(item, dict) and isinstance(item.get("results"), dict)
    ]
    if external_datasets:
        lines.append("## External test sets")
        lines.append("")
        lines.append(
            "Top-level metrics above remain the BlazeHTTP primary metrics. "
            "These supplementary datasets use the same conservative HTTP 403 "
            "classification and replay profile."
        )
        lines.append("")
        for dataset in external_datasets:
            dataset_name = _cell(dataset.get("name"))
            lines.append(
                f"### {dataset_name} ({_cell(dataset.get('version'))})"
            )
            lines.append("")
            lines.append(
                f"- Projection: {_cell(dataset.get('projection'))}; "
                f"source: {_cell(dataset.get('source'))}; "
                f"samples: {_cell(dataset.get('samples'))} "
                f"({_cell(dataset.get('black'))} black / "
                f"{_cell(dataset.get('white'))} white)"
            )
            sampling = (
                dataset.get("sampling")
                if isinstance(dataset.get("sampling"), dict)
                else None
            )
            selected = (
                dataset.get("selected")
                if isinstance(dataset.get("selected"), dict)
                else None
            )
            if sampling is not None or selected is not None:
                parts = []
                if sampling is not None and sampling.get("limit") is not None:
                    parts.append(f"limit={_cell(sampling.get('limit'))}")
                if selected:
                    parts.append(
                        "selected="
                        + ", ".join(
                            f"{_cell(key)}={_cell(value)}"
                            for key, value in selected.items()
                        )
                    )
                if parts:
                    lines.append("- Sampling: " + "; ".join(parts))
            lines.append("")
            lines.append(
                "| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |"
            )
            lines.append("| --- | ---: | ---: | ---: | ---: | --- | ---: |")
            results = dataset.get("results") or {}
            for target_name in TARGET_ORDER:
                target_metrics = (
                    results.get(target_name)
                    if isinstance(results, dict)
                    else None
                )
                if not isinstance(target_metrics, dict):
                    target_metrics = {}
                values = [
                    _format_metric(target_metrics.get(metric_name), metric_name)
                    for metric_name in REQUIRED_METRICS
                ]
                lines.append(
                    f"| {target_name} | "
                    + " | ".join(_cell(value) for value in values)
                    + " |"
                )
            lines.append("")

    native = summary.get("native_nginx")
    if isinstance(native, dict):
        lines.append("## Native Nginx baseline (no WAF)")
        lines.append("")
        lines.append(
            f"- Version: {_cell(native.get('version'))}; "
            f"digest: {_cell(native.get('digest'))}"
        )
        lines.append(
            f"- Workers: configured {_cell(native.get('worker_processes'))}; "
            f"observed {_cell(native.get('observed_worker_processes'))}"
        )
        lines.append(
            "- Nginx has no WAF: requests pass through to the disposable "
            "upstream, so attacks are not blocked and detection is 0%."
        )
        lines.append("")
        lines.append(
            "| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: | --- | ---: |")
        native_metrics = (
            native.get("metrics") if isinstance(native.get("metrics"), dict) else {}
        )
        values = [
            _format_metric(native_metrics.get(metric_name), metric_name)
            for metric_name in REQUIRED_METRICS
        ]
        lines.append(
            "| native-nginx | "
            + " | ".join(_cell(value) for value in values)
            + " |"
        )
        lines.append("")
        synthetic = (
            native.get("synthetic")
            if isinstance(native.get("synthetic"), dict)
            else None
        )
        if synthetic is not None:
            lines.append("### Native Nginx synthetic requests")
            lines.append("")
            lines.append(
                f"- Concurrency: {_cell(synthetic.get('concurrency'))}; "
                f"warmup: {_cell(synthetic.get('warmup'))}; "
                f"duration per scenario: {_cell(synthetic.get('duration'))}; "
                f"peak RSS: {_cell(synthetic.get('peak_rss_kib'))} KiB"
            )
            lines.append("")
            lines.append(
                "| Scenario | RPS | P95 ms | Requests | Completed | Errors | Status counts |"
            )
            lines.append("| --- | ---: | ---: | ---: | ---: | ---: | --- |")
            scenarios = (
                synthetic.get("scenarios")
                if isinstance(synthetic.get("scenarios"), dict)
                else {}
            )
            for scenario_name in (
                "benign_get",
                "attack_get",
                "body_4k_allow",
                "body_64k_allow",
                "body_1m_allow",
            ):
                item = scenarios.get(scenario_name)
                if not isinstance(item, dict):
                    lines.append(
                        f"| {scenario_name} | MISSING | MISSING | MISSING | "
                        "MISSING | MISSING | MISSING |"
                    )
                    continue
                latency = (
                    item.get("latency_ms")
                    if isinstance(item.get("latency_ms"), dict)
                    else {}
                )
                status_counts = (
                    item.get("status_counts")
                    if isinstance(item.get("status_counts"), dict)
                    else {}
                )
                status_text = ", ".join(
                    f"{code}: {count}"
                    for code, count in sorted(status_counts.items())
                )
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            scenario_name,
                            _cell(item.get("requests_per_sec")),
                            _cell(latency.get("p95")),
                            _cell(item.get("total_requests")),
                            _cell(item.get("completed_requests")),
                            _cell(item.get("error_count")),
                            _cell(status_text),
                        ]
                    )
                    + " |"
                )
            lines.append("")

    synthetic = summary.get("synthetic")
    if isinstance(synthetic, dict):
        lines.append("## Four-target synthetic requests")
        lines.append("")
        lines.append(
            f"- Concurrency: {_cell(synthetic.get('concurrency'))}; "
            f"warmup: {_cell(synthetic.get('warmup'))}; "
            f"duration per scenario: {_cell(synthetic.get('duration'))}"
        )
        lines.append("")
        lines.append(
            "| Scenario | 0waf RPS | SafeLine CE RPS | 宝塔 aaWAF RPS | ModSecurity + CRS RPS |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: |")
        scenarios = (
            synthetic.get("scenarios")
            if isinstance(synthetic.get("scenarios"), dict)
            else {}
        )
        for scenario_name in SCENARIO_NAMES:
            values = scenarios.get(scenario_name)
            row = [scenario_name]
            for site_target in SITE_TARGET_ORDER:
                result = values.get(site_target) if isinstance(values, dict) else None
                rps_value = result.get("requests_per_sec") if isinstance(result, dict) else None
                row.append(
                    f"{float(rps_value):.2f}"
                    if isinstance(rps_value, (int, float))
                    else "MISSING"
                )
            lines.append("| " + " | ".join(_cell(item) for item in row) + " |")
        lines.append("")

    provenance = summary.get("provenance") if isinstance(summary.get("provenance"), dict) else {}
    lines.append("## Provenance and hashes")
    lines.append("")
    lines.append(f"- Tool: {_cell(provenance.get('tool'))}")
    if provenance.get("tool_version"):
        lines.append(f"- Tool version: {_cell(provenance.get('tool_version'))}")
    command = provenance.get("command")
    if isinstance(command, list):
        command_text = " ".join(str(item) for item in command)
    else:
        command_text = command
    lines.append(f"- Command: {_cell(command_text)}")
    scenario = (
        provenance.get("scenario")
        if isinstance(provenance.get("scenario"), dict)
        else {}
    )
    observed_workers = scenario.get("observed_worker_processes")
    if isinstance(observed_workers, dict) and observed_workers:
        workers_text = ", ".join(
            f"{name}={value}" for name, value in observed_workers.items()
        )
        configured = scenario.get("nginx_workers")
        prefix = (
            f"configured {_cell(configured)}; " if configured is not None else ""
        )
        lines.append(f"- Worker processes: {prefix}{_cell(workers_text)}")
    if (
        scenario.get("client_body_buffer_size")
        or scenario.get("client_header_buffer_size")
        or scenario.get("large_client_header_buffers")
        or scenario.get("upstream_keepalive")
    ):
        profile_parts = []
        if scenario.get("client_body_buffer_size"):
            profile_parts.append(
                f"client_body_buffer_size={_cell(scenario.get('client_body_buffer_size'))}"
            )
        if scenario.get("client_header_buffer_size"):
            profile_parts.append(
                f"client_header_buffer_size={_cell(scenario.get('client_header_buffer_size'))}"
            )
        if scenario.get("large_client_header_buffers"):
            profile_parts.append(
                f"large_client_header_buffers={_cell(scenario.get('large_client_header_buffers'))}"
            )
        if scenario.get("upstream_keepalive") is not None:
            profile_parts.append(
                f"upstream_keepalive={_cell(scenario.get('upstream_keepalive'))}"
            )
        lines.append(f"- Benchmark profile: {', '.join(profile_parts)}")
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
                        _cell(
                            item.get("path")
                            or item.get("source")
                            or item.get("reference")
                        ),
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
        "- Results are descriptive single-host loopback measurements on the "
        "recorded workstation; no SLO pass/fail gate is implied."
    )
    lines.append(
        "- Four targets with exact versions, digests, ruleset, datasets, and "
        "measured metrics are required before a report can be marked complete "
        "or imported into 0waf-site."
    )
    lines.append(
        "- Raw corpus data, third-party images/packages, vulnerability rules, "
        "and secrets are not stored in this report."
    )
    lines.append(
        "- 宝塔 aaWAF runs with the single-IP corpus-replay profile: persistent "
        "source-IP bans from attack-count/CC/hard-block state and aaWAF's "
        "silent-drop status 444 are neutralized (mapped to its configured 403 "
        "block response) so each sample is evaluated independently; detection "
        "rules are unchanged."
    )
    lines.append(
        "- Detection and false-positive metrics compare each product's default "
        "or open rules with the recorded benchmark configuration; this is not "
        "a rule-set-aligned test, and accuracy is affected by the corpus "
        "black/white mix (native Nginx's accuracy reflects the white-sample "
        "base rate because it does not block)."
    )
    lines.append("")
    return "\n".join(lines)


def _safe_relative_report_path(output_dir: Path, run_id: str) -> str:
    repo = REPO_ROOT.resolve()
    resolved = output_dir.resolve()
    if _within(resolved, repo):
        rel = resolved.relative_to(repo).as_posix()
        return f"{rel}/summary.json" if rel and rel != "." else "summary.json"
    return f"reports/{run_id}/summary.json"


def _json_bytes(payload: Any) -> bytes:
    return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _sha256_hex_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_report_bundle(
    summary_input: dict[str, Any],
    output_dir: Path,
    *,
    report_path: str | None = None,
    generator_command: list[str] | None = None,
) -> dict[str, Any]:
    """Write summary.json, report.md, manifest.json, and a site entry if complete."""

    if not isinstance(summary_input, dict):
        raise ValueError("report input must be a JSON object")
    summary = json.loads(json.dumps(summary_input))
    summary = _sanitize_report_value(summary)
    summary["schema_version"] = SCHEMA_VERSION
    summary["kind"] = REPORT_KIND
    for key in ("environment", "ruleset", "metrics", "provenance", "hashes"):
        if summary.get(key) is None:
            summary[key] = {}
    for key in ("targets", "datasets"):
        if summary.get(key) is None:
            summary[key] = []
    analysis = analyze_summary(summary)
    if analysis.errors:
        raise ValueError(
            "report structure is invalid: " + "; ".join(analysis.errors)
        )
    completeness = compute_completeness(summary)
    is_complete = bool(completeness.get("complete"))
    summary["complete"] = is_complete
    summary["status"] = "complete" if is_complete else "partial"
    summary["completeness"] = completeness
    final_check = validate_summary(summary)
    if final_check.errors:
        raise ValueError(
            "report failed validation before writing: "
            + "; ".join(final_check.errors)
        )

    output_dir = Path(output_dir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_bytes = _json_bytes(summary)
    summary_sha = _sha256_hex_bytes(summary_bytes)
    report_md = render_markdown_report(summary).encode("utf-8")
    report_md_sha = _sha256_hex_bytes(report_md)
    summary_path = output_dir / "summary.json"
    report_md_path = output_dir / "report.md"
    summary_path.write_bytes(summary_bytes)
    report_md_path.write_bytes(report_md)

    files: dict[str, Any] = {
        "summary": {
            "path": "summary.json",
            "sha256": summary_sha,
            "size_bytes": len(summary_bytes),
        },
        "report_md": {
            "path": "report.md",
            "sha256": report_md_sha,
            "size_bytes": len(report_md),
        },
    }
    site_entry_path = output_dir / "site-entry.json"
    site_entries: list[dict[str, Any]] | None = None
    if is_complete:
        chosen_report_path = report_path or _safe_relative_report_path(
            output_dir, str(summary["run_id"])
        )
        entry = build_site_entry(
            summary,
            summary_sha,
            report_path=chosen_report_path,
        )
        site_entries = [entry]
        site_bytes = _json_bytes(site_entries)
        site_entry_path.write_bytes(site_bytes)
        files["site_entry"] = {
            "path": "site-entry.json",
            "sha256": _sha256_hex_bytes(site_bytes),
            "size_bytes": len(site_bytes),
        }
    else:
        try:
            site_entry_path.unlink(missing_ok=True)
        except OSError:
            pass

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "kind": MANIFEST_KIND,
        "run_id": summary.get("run_id"),
        "date": summary.get("date"),
        "status": summary["status"],
        "complete": is_complete,
        "files": files,
        "generator": {
            "tool": "waf-bench",
            "script": "tools/generate_report.py",
            "generated_at": utc_now(),
            "command": generator_command,
        },
        "hashes": summary.get("hashes") or {},
    }
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_bytes(_json_bytes(manifest))

    validation = validate_report_path(output_dir)
    if validation.validation.errors:
        raise ValueError(
            "generated report bundle failed validation: "
            + "; ".join(validation.validation.errors)
        )
    return {
        "output_dir": str(output_dir),
        "summary_path": str(summary_path),
        "report_md_path": str(report_md_path),
        "manifest_path": str(manifest_path),
        "site_entry_path": str(site_entry_path) if is_complete else None,
        "site_entries": site_entries,
        "summary_sha256": summary_sha,
        "complete": is_complete,
        "validation": validation,
    }


@dataclass
class ReportBundleResult:
    path: Path
    summary_path: Path | None = None
    manifest_path: Path | None = None
    report_md_path: Path | None = None
    site_entry_path: Path | None = None
    summary: Any = None
    manifest: Any = None
    site_entries: Any = None
    summary_bytes: bytes | None = None
    validation: ValidationResult = field(default_factory=ValidationResult)

    @property
    def errors(self) -> list[str]:
        return self.validation.errors

    @property
    def incomplete(self) -> list[str]:
        return self.validation.incomplete

    @property
    def warnings(self) -> list[str]:
        return self.validation.warnings

    @property
    def complete(self) -> bool:
        return self.validation.complete

    def ok(self, *, require_complete: bool = True) -> bool:
        return self.validation.ok(require_complete=require_complete)


def _read_json(path: Path) -> tuple[Any, bytes | None, str | None]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        return None, None, f"cannot read {path}: {exc}"
    try:
        return json.loads(data.decode("utf-8")), data, None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, data, f"invalid JSON in {path}: {exc}"


def _validate_optional_site_entry(
    *,
    site_entry_path: Path,
    summary: Any,
    summary_bytes: bytes | None,
    manifest: Any = None,
) -> tuple[Any, list[str], list[str]]:
    bundle_errors: list[str] = []
    bundle_warnings: list[str] = []
    entries: Any = None
    is_complete = isinstance(summary, dict) and summary.get("complete") is True
    manifest_lists_entry = bool(
        isinstance(manifest, dict)
        and isinstance(manifest.get("files"), dict)
        and manifest["files"].get("site_entry") is not None
    )
    if site_entry_path.is_file():
        entries, _, load_error = _read_json(site_entry_path)
        if load_error:
            bundle_errors.append(load_error)
        else:
            site_errors = validate_site_index(entries)
            bundle_errors.extend(
                f"site-entry.json: {item}" for item in site_errors
            )
            if not is_complete:
                bundle_errors.append(
                    "site-entry.json must not exist for an incomplete report"
                )
            elif not site_errors and isinstance(entries, list) and len(entries) == 1:
                entry = entries[0]
                if isinstance(entry, dict) and summary_bytes is not None:
                    try:
                        expected = build_site_entry(
                            summary,
                            _sha256_hex_bytes(summary_bytes),
                            report_path=str(entry.get("reportPath")),
                        )
                    except (ValueError, ReportIncompleteError) as exc:
                        bundle_errors.append(
                            f"site-entry.json cannot be derived from summary: {exc}"
                        )
                    else:
                        if entry != expected:
                            bundle_errors.append(
                                "site-entry.json does not match summary.json mapping"
                            )
        if manifest is not None and not manifest_lists_entry:
            bundle_warnings.append(
                "site-entry.json exists but manifest.files.site_entry is not set"
            )
    elif manifest_lists_entry:
        bundle_errors.append(
            "manifest.files.site_entry points to missing site-entry.json"
        )
    return entries, bundle_errors, bundle_warnings


def validate_report_path(
    path: Path | str,
    *,
    manifest_path: Path | str | None = None,
) -> ReportBundleResult:
    """Validate summary.json, optional manifest.json/report.md, and site entry."""

    original = Path(path).expanduser().resolve()
    result = ReportBundleResult(path=original)
    errors: list[str] = []
    incomplete: list[str] = []
    warnings: list[str] = []
    if not original.exists():
        return ReportBundleResult(
            path=original,
            validation=ValidationResult(
                errors=[f"report path does not exist: {original}"],
                complete=False,
            ),
        )

    if original.is_dir():
        summary_path = original / "summary.json"
        manifest_file = (
            Path(manifest_path).expanduser().resolve()
            if manifest_path is not None
            else original / "manifest.json"
        )
        report_md_path = original / "report.md"
        site_entry_path = original / "site-entry.json"
        result.summary_path = summary_path
        result.manifest_path = manifest_file
        result.report_md_path = report_md_path
        result.site_entry_path = site_entry_path
        require_manifest = True
        require_report_md = True
    else:
        doc, raw, load_error = _read_json(original)
        if load_error:
            return ReportBundleResult(
                path=original,
                validation=ValidationResult(errors=[load_error], complete=False),
            )
        if (
            original.name == "manifest.json"
            or (isinstance(doc, dict) and doc.get("kind") == MANIFEST_KIND)
        ):
            directory = original.parent
            summary_path = directory / "summary.json"
            manifest_file = original
            report_md_path = directory / "report.md"
            site_entry_path = directory / "site-entry.json"
            result.summary_path = summary_path
            result.manifest_path = manifest_file
            result.report_md_path = report_md_path
            result.site_entry_path = site_entry_path
            require_manifest = True
            require_report_md = True
        else:
            summary_path = original
            manifest_file = (
                Path(manifest_path).expanduser().resolve()
                if manifest_path is not None
                else original.parent / "manifest.json"
            )
            report_md_path = original.parent / "report.md"
            site_entry_path = original.parent / "site-entry.json"
            result.summary_path = summary_path
            result.manifest_path = (
                manifest_file if manifest_file.is_file() else None
            )
            result.report_md_path = (
                report_md_path if report_md_path.is_file() else None
            )
            result.site_entry_path = site_entry_path
            require_manifest = False
            require_report_md = False

    if not summary_path.is_file():
        errors.append(f"summary.json not found at {summary_path}")
        summary_doc = None
        summary_bytes = None
    else:
        summary_doc, summary_bytes, load_error = _read_json(summary_path)
        if load_error:
            errors.append(load_error)
    result.summary = summary_doc
    result.summary_bytes = summary_bytes

    manifest_doc = None
    manifest_result = None
    if require_manifest and not manifest_file.is_file():
        errors.append(f"manifest.json not found at {manifest_file}")
    elif manifest_file.is_file():
        manifest_doc, _, load_error = _read_json(manifest_file)
        if load_error:
            errors.append(load_error)
        else:
            result.manifest = manifest_doc
            result.manifest_path = manifest_file
            manifest_result = validate_manifest(
                manifest_doc,
                summary=summary_doc,
                bundle_dir=manifest_file.parent,
            )
            errors.extend(manifest_result.errors)
            warnings.extend(manifest_result.warnings)
            if isinstance(manifest_doc, dict):
                files = (
                    manifest_doc.get("files")
                    if isinstance(manifest_doc.get("files"), dict)
                    else {}
                )
                summary_entry = files.get("summary")
                report_entry = files.get("report_md")
                if isinstance(summary_entry, dict) and summary_entry.get("path") != "summary.json":
                    errors.append("manifest.files.summary.path must be summary.json")
                if isinstance(report_entry, dict) and report_entry.get("path") != "report.md":
                    errors.append("manifest.files.report_md.path must be report.md")

    if require_report_md and not report_md_path.is_file():
        errors.append(f"report.md not found at {report_md_path}")
    if not report_md_path.is_file():
        result.report_md_path = None

    summary_result = (
        validate_summary(summary_doc) if summary_doc is not None else None
    )
    if summary_result is not None:
        errors.extend(summary_result.errors)
        incomplete.extend(summary_result.incomplete)
        warnings.extend(summary_result.warnings)

    entries, site_errors, site_warnings = _validate_optional_site_entry(
        site_entry_path=site_entry_path,
        summary=summary_doc,
        summary_bytes=summary_bytes,
        manifest=manifest_doc,
    )
    result.site_entries = entries
    errors.extend(site_errors)
    warnings.extend(site_warnings)

    complete = bool(
        summary_result
        and summary_result.complete
        and (manifest_result is None or manifest_result.complete)
        and not errors
    )
    result.validation = ValidationResult(
        errors=errors,
        incomplete=incomplete,
        warnings=warnings,
        complete=complete,
    )
    return result
