"""Unified six-target, five-workload benchmark matrix runner."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from . import REPO_ROOT, log, runtime as harness
from . import native_nginx
from .adapters import ResolveOptions, get_adapter
from .corpus_pack import (
    CorpusPackError,
    inspect_corpus_pack,
    verify_corpus_pack,
)
from .cpu_pinning import (
    CpuPartition,
    DEFAULT_PIN_CORES,
    format_cpu_list,
    pin_and_verify_containers,
    plan_cpu_partition,
    validate_cpu_partition,
    verify_containers_affinity,
    wait_for_pid_affinity,
)
from .errors import PerfFailure, PerfSkip, UsageError
from .report import (
    _cell,
    _format_metric,
    collect_environment,
    inspect_blazehttp_corpus,
)
from .report_schema import REQUIRED_METRICS
from .policy import (
    BENCH_BODY_OVERLAP_BYTES,
    BENCH_BODY_STREAM_LIMIT_BYTES,
    BENCH_BODY_WINDOW_BYTES,
)
from .secvec_target import (
    DEFAULT_SECVEC_BLOCK_MODE,
    DEFAULT_SECVEC_MAX_REQUEST_BYTES,
    RunningSecVecTarget,
    SecVecBuild,
    build_secvec_server,
    validate_secvec_options,
)
from .suite import (
    BLAZEHTTP_SOURCE,
    DEFAULT_BLAZEHTTP_VERSION,
    DEFAULT_NGINX_WORKERS,
    RssSampler,
    RunningTarget,
    SuiteContext,
    SuiteSettings,
    _replay_corpus,
    _replay_exclusion_ids,
    _scenario_label,
    allocate_port,
    go_build_env,
    observe_worker_processes,
    start_disposable_upstream,
)
from .synthetic import (
    SCENARIO_NAMES,
    canonical_json_sha256,
    run_scenarios as run_synthetic_scenarios,
)
from .test_sets import (
    default_corpus_path,
    ensure_local_data_path,
)
from .upstream_check import run_upstream_checks

MATRIX_SCHEMA_VERSION = 1
MATRIX_KIND = "waf-bench-matrix-report"
MATRIX_MANIFEST_KIND = "waf-bench-matrix-manifest"
MATRIX_TARGETS = (
    ("0waf", "0waf", "0waf"),
    ("secvec", "secvec", "SecVec HTTP detector"),
    ("safeline", "safeline", "SafeLine CE"),
    ("baota-aawaf", "aawaf", "宝塔云 WAF"),
    ("nginx-modsecurity", "modsecurity", "ModSecurity + OWASP CRS"),
    ("nginx", "nginx", "Nginx"),
)
RUNNER_TO_SITE = {runner: site for runner, site, _ in MATRIX_TARGETS}
SITE_TO_RUNNER = {site: runner for runner, site, _ in MATRIX_TARGETS}
TARGET_PRODUCTS = {runner: product for runner, _, product in MATRIX_TARGETS}
REPLAY_DATASETS = ("blazehttp", "wcp", "secvec", "gotestwaf")
ALL_DATASETS = (*REPLAY_DATASETS, "synthetic")
_SITE_TARGET_ORDER = tuple(item[1] for item in MATRIX_TARGETS)
_SITE_TARGET_ROLES = {
    "0waf": "primary",
    "secvec": "reference",
    "nginx": "baseline",
}
PROCESS_MODEL_NGINX = "nginx-workers"
PROCESS_MODEL_SINGLE_GO = "single-go-process"
_PROCESS_MODELS = {
    runner_id: (
        PROCESS_MODEL_SINGLE_GO
        if runner_id == "secvec"
        else PROCESS_MODEL_NGINX
    )
    for runner_id, _, _ in MATRIX_TARGETS
}
_SITE_ENVIRONMENT_KEYS = (
    "host",
    "cpu",
    "memory",
    "kernel",
    "docker",
    "cpuset",
)
EXTERNAL_DATASETS = ("wcp", "secvec", "gotestwaf")
DEFAULT_EXTERNAL_CORPORA = {
    "wcp": default_corpus_path("wcp"),
    "secvec": default_corpus_path("secvec"),
    "gotestwaf": default_corpus_path("gotestwaf"),
}
DEFAULT_BLAZEHTTP_CORPUS = REPO_ROOT / ".data" / "blazehttp" / "testcases"
DEFAULT_CACHE_DIR = REPO_ROOT / ".data" / "matrix-cache"
DEFAULT_UPSTREAM_DESCRIPTION = (
    "disposable Go HTTP upstream on loopback or host address (upstream/)"
)
_VOLATILE_KEYS = frozenset(
    {
        "resolved_at",
        "fetched_at",
        "updated_at",
        "generated_at",
        "checked_at",
        "last_modified",
        "etag",
        "created",
    }
)
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$")


@dataclass
class MatrixSettings:
    targets: tuple[str, ...] = tuple(item[0] for item in MATRIX_TARGETS)
    datasets: tuple[str, ...] = ALL_DATASETS
    rules_path: Path | None = None
    rules_source: str = "external rules catalog"
    blazehttp_corpus: Path = DEFAULT_BLAZEHTTP_CORPUS
    corpora: dict[str, Path] = field(
        default_factory=lambda: dict(DEFAULT_EXTERNAL_CORPORA)
    )
    output_dir: Path | None = None
    run_id: str | None = None
    concurrency: int = 64
    runs: int = 1
    warmup: int = 0
    timeout: str = "30s"
    external_concurrency: int = 12
    external_runs: int = 1
    external_warmup: int = 0
    external_timeout: str = "30s"
    nginx_workers: int = DEFAULT_NGINX_WORKERS
    synthetic_concurrency: int = 64
    synthetic_warmup: str = "2s"
    synthetic_duration: str = "10s"
    synthetic_timeout: str = "60s"
    limit: int | None = None
    replace: bool = False
    resume_run: bool = False
    pin_cores: int | None = DEFAULT_PIN_CORES
    cpu_partition: CpuPartition | None = None
    reuse_cache: bool = True
    cache_dir: Path = DEFAULT_CACHE_DIR
    use_cache: bool = False
    check_upstreams: bool = False
    allow_upstream_updates: bool = False
    secvec_block_mode: str = DEFAULT_SECVEC_BLOCK_MODE
    secvec_max_request_bytes: int = DEFAULT_SECVEC_MAX_REQUEST_BYTES
    origin: str = "self-hosted-workstation"
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))


@dataclass
class DatasetInput:
    id: str
    path: Path
    kind: str
    metadata: dict[str, Any]


@dataclass
class ResolvedTarget:
    runner_id: str
    site_id: str
    resolution: dict[str, Any]
    adapter: Any | None = None
    options: ResolveOptions | None = None
    native_resolution: dict[str, Any] | None = None
    secvec_build: SecVecBuild | None = None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _canonical_sha256(value: Any) -> str:
    return sha256_bytes(_canonical_json(value).encode("utf-8"))


def _zero_waf_body_inspection(body_bytes: int = 1024 * 1024) -> dict[str, Any]:
    step = BENCH_BODY_WINDOW_BYTES - BENCH_BODY_OVERLAP_BYTES
    remaining = max(0, body_bytes - BENCH_BODY_WINDOW_BYTES)
    windows = 1 + (remaining + step - 1) // step if remaining else 1
    scanned_bytes = body_bytes + (windows - 1) * BENCH_BODY_OVERLAP_BYTES
    return {
        "status": "complete",
        "mode": "stream",
        "window_bytes": BENCH_BODY_WINDOW_BYTES,
        "overlap_bytes": BENCH_BODY_OVERLAP_BYTES,
        "stream_limit_bytes": BENCH_BODY_STREAM_LIMIT_BYTES,
        "body_bytes": body_bytes,
        "windows": windows,
        "scanned_bytes": scanned_bytes,
    }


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


def _strip_volatile(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): _strip_volatile(item)
            for key, item in value.items()
            if str(key) not in _VOLATILE_KEYS
        }
    if isinstance(value, list):
        return [_strip_volatile(item) for item in value]
    if isinstance(value, tuple):
        return [_strip_volatile(item) for item in value]
    return value


def _parse_targets(raw: str) -> tuple[str, ...]:
    value = raw.strip()
    if not value:
        raise UsageError("--targets must not be empty")
    if value.lower() == "all":
        return tuple(item[0] for item in MATRIX_TARGETS)
    runner_ids = set(RUNNER_TO_SITE)
    site_ids = set(SITE_TO_RUNNER)
    result: list[str] = []
    for part in value.split(","):
        name = part.strip()
        if not name:
            continue
        if name in site_ids:
            name = SITE_TO_RUNNER[name]
        if name not in runner_ids:
            raise UsageError(
                f"unknown target {name!r}; expected "
                + ", ".join(item[0] for item in MATRIX_TARGETS)
                + ", or all"
            )
        if name not in result:
            result.append(name)
    if not result:
        raise UsageError("--targets must name at least one target")
    return tuple(result)


def _parse_datasets(raw: str) -> tuple[str, ...]:
    value = raw.strip()
    if not value:
        raise UsageError("--datasets must not be empty")
    if value.lower() == "all":
        return ALL_DATASETS
    result: list[str] = []
    for part in value.split(","):
        name = part.strip()
        if not name:
            continue
        if name not in ALL_DATASETS:
            raise UsageError(
                f"unknown dataset {name!r}; expected "
                + ", ".join(ALL_DATASETS)
                + ", or all"
            )
        if name not in result:
            result.append(name)
    if not result:
        raise UsageError("--datasets must name at least one dataset")
    return tuple(result)


def _parse_positive(value: str, name: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise UsageError(f"{name} must be a positive integer") from exc
    if number <= 0:
        raise UsageError(f"{name} must be a positive integer")
    return number


def _parse_nonnegative(value: str, name: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise UsageError(f"{name} must be a non-negative integer") from exc
    if number < 0:
        raise UsageError(f"{name} must be a non-negative integer")
    return number


def normalize_settings(settings: MatrixSettings) -> MatrixSettings:
    targets: list[str] = []
    for name in settings.targets:
        if name in SITE_TO_RUNNER:
            name = SITE_TO_RUNNER[name]
        if name not in RUNNER_TO_SITE:
            raise UsageError(
                f"unknown target {name!r}; expected "
                + ", ".join(item[0] for item in MATRIX_TARGETS)
            )
        if name not in targets:
            targets.append(name)
    if not targets:
        raise UsageError("at least one target is required")

    datasets: list[str] = []
    for name in settings.datasets:
        if name not in ALL_DATASETS:
            raise UsageError(
                f"unknown dataset {name!r}; expected "
                + ", ".join(ALL_DATASETS)
            )
        if name not in datasets:
            datasets.append(name)
    if not datasets:
        raise UsageError("at least one dataset is required")

    if settings.concurrency <= 0:
        raise UsageError("--concurrency must be positive")
    if settings.runs <= 0:
        raise UsageError("--runs must be positive")
    if settings.warmup < 0:
        raise UsageError("--warmup must be non-negative")
    if settings.external_concurrency <= 0:
        raise UsageError("--external-concurrency must be positive")
    if settings.external_runs <= 0:
        raise UsageError("--external-runs must be positive")
    if settings.external_warmup < 0:
        raise UsageError("--external-warmup must be non-negative")
    if settings.nginx_workers <= 0:
        raise UsageError("--nginx-workers must be positive")
    if settings.synthetic_concurrency <= 0:
        raise UsageError("--synthetic-concurrency must be positive")
    if settings.limit is not None and settings.limit <= 0:
        raise UsageError("--limit must be positive")
    validate_secvec_options(
        block_mode=settings.secvec_block_mode,
        max_request_bytes=settings.secvec_max_request_bytes,
    )
    for name, value in (
        ("--timeout", settings.timeout),
        ("--external-timeout", settings.external_timeout),
        ("--synthetic-warmup", settings.synthetic_warmup),
        ("--synthetic-duration", settings.synthetic_duration),
        ("--synthetic-timeout", settings.synthetic_timeout),
    ):
        seconds = harness.parse_duration_seconds(value)
        if seconds is None or seconds <= 0:
            raise UsageError(
                f"{name} must be a positive seconds value or Go duration"
            )

    rules_path = (
        Path(settings.rules_path).expanduser().resolve()
        if settings.rules_path is not None
        else None
    )
    if "0waf" in targets:
        if rules_path is None:
            raise UsageError(
                "external rules catalog is required for 0waf via --rules"
            )
        if not rules_path.is_file():
            raise UsageError(f"external rules catalog not found: {rules_path}")

    blazehttp = Path(settings.blazehttp_corpus).expanduser().resolve()
    if "blazehttp" in datasets:
        if not blazehttp.is_dir():
            raise UsageError(
                f"BlazeHTTP corpus directory not found: {blazehttp}"
            )
        if not any(
            item.is_file() and item.suffix in {".black", ".white"}
            for item in blazehttp.rglob("*")
        ):
            raise UsageError(
                f"no .black/.white samples found under: {blazehttp}"
            )

    corpora: dict[str, Path] = {}
    for name in EXTERNAL_DATASETS:
        raw_path = settings.corpora.get(name)
        if raw_path is None:
            raw_path = default_corpus_path(name)
        path = Path(raw_path).expanduser().resolve()
        if name in datasets and not path.is_file():
            raise UsageError(f"test-set corpus not found for {name}: {path}")
        corpora[name] = path

    cpu_partition: CpuPartition | None = None
    if settings.pin_cores is not None:
        if settings.pin_cores <= 0:
            raise UsageError("--pin-cores must be a positive integer")
        cpu_partition = plan_cpu_partition(settings.pin_cores)
        validate_cpu_partition(cpu_partition)
    env = dict(settings.env)
    if (
        "synthetic" in datasets
        and "nginx-modsecurity" in targets
        and not env.get("WAF_BENCH_MODSECURITY_REQ_BODY_NOFILES_LIMIT")
    ):
        env["WAF_BENCH_MODSECURITY_REQ_BODY_NOFILES_LIMIT"] = "2097152"

    run_id = (
        settings.run_id.strip()
        if isinstance(settings.run_id, str) and settings.run_id.strip()
        else "matrix-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    )
    if not _RUN_ID_RE.fullmatch(run_id):
        raise UsageError(
            "run_id must use letters, digits, dot, underscore, or hyphen"
        )
    output_dir = (
        Path(settings.output_dir)
        if settings.output_dir is not None
        else REPO_ROOT / ".data" / "matrix-runs" / run_id
    ).expanduser().resolve()
    output_dir = ensure_local_data_path(output_dir, kind="matrix report")
    if (
        output_dir.exists()
        and any(output_dir.iterdir())
        and not settings.replace
        and not settings.resume_run
    ):
        raise UsageError(
            f"output directory is not empty: {output_dir}; choose a new path, "
            "pass --replace for a fresh run, or --resume-run to continue"
        )
    cache_dir = Path(settings.cache_dir).expanduser().resolve()
    if not cache_dir.is_absolute():
        raise UsageError("--cache-dir must be an absolute path")
    return MatrixSettings(
        targets=tuple(targets),
        datasets=tuple(datasets),
        rules_path=rules_path,
        rules_source=settings.rules_source.strip() or "external rules catalog",
        blazehttp_corpus=blazehttp,
        corpora=corpora,
        output_dir=output_dir,
        run_id=run_id,
        concurrency=settings.concurrency,
        runs=settings.runs,
        warmup=settings.warmup,
        timeout=harness.normalize_duration(settings.timeout),
        external_concurrency=settings.external_concurrency,
        external_runs=settings.external_runs,
        external_warmup=settings.external_warmup,
        external_timeout=harness.normalize_duration(settings.external_timeout),
        nginx_workers=settings.nginx_workers,
        synthetic_concurrency=settings.synthetic_concurrency,
        synthetic_warmup=harness.normalize_duration(settings.synthetic_warmup),
        synthetic_duration=harness.normalize_duration(settings.synthetic_duration),
        synthetic_timeout=harness.normalize_duration(settings.synthetic_timeout),
        limit=settings.limit,
        replace=settings.replace,
        resume_run=settings.resume_run,
        pin_cores=(
            settings.pin_cores
            if cpu_partition is not None
            else None
        ),
        cpu_partition=cpu_partition,
        reuse_cache=settings.reuse_cache,
        cache_dir=cache_dir,
        use_cache=settings.use_cache,
        check_upstreams=settings.check_upstreams,
        allow_upstream_updates=settings.allow_upstream_updates,
        secvec_block_mode=settings.secvec_block_mode,
        secvec_max_request_bytes=settings.secvec_max_request_bytes,
        origin=settings.origin.strip() or "self-hosted-workstation",
        env=env,
    )


def _blazehttp_metadata(
    corpus_dir: Path,
    *,
    env: Mapping[str, str],
    effective_exclusions: tuple[str, ...] = (),
) -> dict[str, Any]:
    version = (
        str(env.get("WAF_BENCH_BLAZEHTTP_VERSION", "")).strip()
        or DEFAULT_BLAZEHTTP_VERSION
    )
    revision: str | None = None
    for candidate in (
        corpus_dir.parent / ".commit",
        corpus_dir / ".commit",
    ):
        if candidate.is_file():
            text = candidate.read_text(
                encoding="utf-8", errors="replace"
            ).strip()
            if text:
                revision = text
                break
    return inspect_blazehttp_corpus(
        corpus_dir,
        version=version,
        source=BLAZEHTTP_SOURCE,
        revision=revision,
        effective_exclusions=effective_exclusions,
    )


def _prepare_dataset_inputs(
    settings: MatrixSettings,
) -> dict[str, DatasetInput]:
    inputs: dict[str, DatasetInput] = {}
    for dataset_id in settings.datasets:
        if dataset_id == "blazehttp":
            metadata = _blazehttp_metadata(
                settings.blazehttp_corpus,
                env=settings.env,
            )
            inputs[dataset_id] = DatasetInput(
                id=dataset_id,
                path=settings.blazehttp_corpus,
                kind="blazehttp",
                metadata=metadata,
            )
            continue
        if dataset_id == "synthetic":
            continue
        path = settings.corpora[dataset_id]
        try:
            verify_corpus_pack(path, full=True)
            metadata = inspect_corpus_pack(path)
        except CorpusPackError as exc:
            raise PerfFailure(
                f"test-set corpus {dataset_id} failed integrity verification: {exc}"
            ) from exc
        inputs[dataset_id] = DatasetInput(
            id=dataset_id,
            path=path,
            kind="wbcorpus",
            metadata=metadata,
        )
    return inputs


_TARGET_ENV_PREFIXES: dict[str, tuple[str, ...]] = {
    "0waf": (
        "WAF_BENCH_0WAF_",
        "WAF_BENCH_LIBWAF_TOOLS_",
        "WAF_BENCH_RULES",
    ),
    "secvec": (),
    "safeline": ("WAF_BENCH_SAFELINE_",),
    "baota-aawaf": ("WAF_BENCH_AAWAF_",),
    "nginx-modsecurity": ("WAF_BENCH_MODSECURITY_",),
    "nginx": ("WAF_BENCH_NATIVE_NGINX_IMAGE",),
}
_COMMON_TARGET_ENV_PREFIXES = (
    "WAF_BENCH_OFFLINE",
    "WAF_BENCH_CACHE_DIR",
    "WAF_BENCH_STATE_DIR",
)


def _target_env_fingerprint(
    runner_id: str, env: Mapping[str, str]
) -> dict[str, str]:
    prefixes = _COMMON_TARGET_ENV_PREFIXES + _TARGET_ENV_PREFIXES.get(
        runner_id, ()
    )
    return {
        str(key): str(value)
        for key, value in sorted(env.items())
        if any(str(key) == prefix or str(key).startswith(prefix) for prefix in prefixes)
    }


def _environment_fingerprint(environment: Mapping[str, Any]) -> dict[str, Any]:
    keys = (
        "host",
        "cpu",
        "cpu_count",
        "memory_total_kib",
        "kernel",
        "docker",
        "architecture",
        "cpuset",
    )
    return {key: environment.get(key) for key in keys}


def _adapter_resolve_options(
    runner_id: str,
    settings: MatrixSettings,
) -> ResolveOptions:
    env = dict(settings.env)
    if runner_id == "safeline" and not env.get(
        "WAF_BENCH_SAFELINE_SUBNET_PREFIX"
    ):
        from .suite import docker_network_subnets, pick_free_subnet_prefix

        env["WAF_BENCH_SAFELINE_SUBNET_PREFIX"] = pick_free_subnet_prefix(
            docker_network_subnets()
        )
    return ResolveOptions(
        env=env,
        use_cache=settings.use_cache,
        rules_path=settings.rules_path if runner_id == "0waf" else None,
        rules_source=settings.rules_source if runner_id == "0waf" else "",
    )


def _native_resolution(image: dict[str, Any], workers: int) -> dict[str, Any]:
    return {
        "name": "nginx",
        "site_target": "nginx",
        "product": "Nginx",
        "version": image["version"],
        "digest": image["digest"],
        "digest_kind": image.get("digest_kind"),
        "source": image.get("source"),
        "image": image.get("image"),
        "images": [image["image"]] if isinstance(image.get("image"), dict) else [],
        "resident": {
            "name": "nginx",
            "version": image["version"],
            "nginx_version": image["version"],
        },
        "rules": {},
        "worker_processes": workers,
        "version_evidence": image.get("version_evidence") or [],
        "missing_evidence": [],
        "resolved_at": image.get("resolved_at"),
    }


def resolve_target(
    runner_id: str,
    settings: MatrixSettings,
    *,
    secvec_build: SecVecBuild | None = None,
) -> ResolvedTarget:
    site_id = RUNNER_TO_SITE[runner_id]
    if runner_id == "secvec":
        if secvec_build is None:
            raise PerfFailure("SecVec build is required to resolve the target")
        return ResolvedTarget(
            runner_id=runner_id,
            site_id=site_id,
            resolution=dict(secvec_build.resolution),
            secvec_build=secvec_build,
        )
    if runner_id == "nginx":
        image_ref = (
            str(settings.env.get(native_nginx.IMAGE_ENV, "")).strip()
            or native_nginx.DEFAULT_IMAGE
        )
        image = native_nginx.resolve_image(
            image_ref,
            offline=settings.use_cache,
            pull=not settings.use_cache,
        )
        return ResolvedTarget(
            runner_id=runner_id,
            site_id=site_id,
            resolution=_native_resolution(image, settings.nginx_workers),
            native_resolution=image,
        )
    adapter = get_adapter(runner_id)
    options = _adapter_resolve_options(runner_id, settings)
    resolution = adapter.resolve(options)
    return ResolvedTarget(
        runner_id=runner_id,
        site_id=site_id,
        resolution=dict(resolution),
        adapter=adapter,
        options=options,
    )


def _tool_fingerprint(context: SuiteContext) -> dict[str, Any]:
    return {
        "replay_sha256": context.replay_sha256,
        "upstream_sha256": context.upstream_sha256,
        "loadgen_sha256": context.loadgen_sha256,
        "replay_name": context.replay_bin.name,
        "upstream_name": context.upstream_bin.name,
        "loadgen_name": (
            context.loadgen_bin.name if context.loadgen_bin is not None else None
        ),
    }


def _dataset_fingerprint(
    settings: MatrixSettings,
    inputs: Mapping[str, DatasetInput],
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for dataset_id in REPLAY_DATASETS:
        if dataset_id not in inputs:
            continue
        meta = inputs[dataset_id].metadata
        if dataset_id == "blazehttp":
            result[dataset_id] = {
                "version": meta.get("version"),
                "sha256": meta.get("sha256"),
                "revision": meta.get("revision"),
                "samples": meta.get("samples"),
                "black": meta.get("black"),
                "white": meta.get("white"),
                "limit": settings.limit,
                "concurrency": settings.concurrency,
                "runs": settings.runs,
                "warmup": settings.warmup,
                "timeout": settings.timeout,
            }
        else:
            result[dataset_id] = {
                "version": meta.get("version"),
                "sha256": meta.get("sha256"),
                "pack_sha256": meta.get("pack_sha256"),
                "samples": meta.get("samples"),
                "black": meta.get("black"),
                "white": meta.get("white"),
                "revision": meta.get("revision"),
                "projection": meta.get("projection"),
                "limit": settings.limit,
                "concurrency": settings.external_concurrency,
                "runs": settings.external_runs,
                "warmup": settings.external_warmup,
                "timeout": settings.external_timeout,
            }
    if "synthetic" in settings.datasets:
        result["synthetic"] = {
            "concurrency": settings.synthetic_concurrency,
            "warmup": settings.synthetic_warmup,
            "duration": settings.synthetic_duration,
            "timeout": settings.synthetic_timeout,
        }
    return result


def target_cache_fingerprint(
    resolved: ResolvedTarget,
    settings: MatrixSettings,
    *,
    inputs: Mapping[str, DatasetInput],
    context: SuiteContext,
    environment: Mapping[str, Any],
) -> dict[str, Any]:
    partition = settings.cpu_partition
    process_model = _PROCESS_MODELS[resolved.runner_id]
    fingerprint: dict[str, Any] = {
        "schema_version": MATRIX_SCHEMA_VERSION,
        "target_id": resolved.runner_id,
        "site_target": resolved.site_id,
        "process_model": process_model,
        "target_identity": _strip_volatile(resolved.resolution),
        "datasets": _dataset_fingerprint(settings, inputs),
        "synthetic_enabled": "synthetic" in settings.datasets,
        "cpu_partition": (
            partition.to_dict() if partition is not None else None
        ),
        "environment": _environment_fingerprint(environment),
        "target_env": _target_env_fingerprint(
            resolved.runner_id, settings.env
        ),
        "tools": _tool_fingerprint(context),
    }
    if process_model == PROCESS_MODEL_NGINX:
        fingerprint["nginx_workers"] = settings.nginx_workers
    return fingerprint


def _cache_key(fingerprint: Mapping[str, Any]) -> str:
    return _canonical_sha256(fingerprint)


def _cache_entry_dir(
    settings: MatrixSettings,
    runner_id: str,
    cache_key: str,
) -> Path:
    return settings.cache_dir / runner_id / cache_key


def _validate_cached_metrics(metrics: Any, label: str) -> None:
    if not isinstance(metrics, dict):
        raise PerfFailure(f"{label}: cached metrics are missing")
    for name in REQUIRED_METRICS:
        metric = metrics.get(name)
        if (
            not isinstance(metric, dict)
            or metric.get("status") != "measured"
            or metric.get("value") is None
        ):
            raise PerfFailure(
                f"{label}: cached metric {name} is not measured"
            )


def load_cached_target(
    settings: MatrixSettings,
    resolved: ResolvedTarget,
    cache_key: str,
    *,
    fingerprint: Mapping[str, Any] | None = None,
    required_datasets: tuple[str, ...],
    require_synthetic: bool,
) -> dict[str, Any] | None:
    entry_dir = _cache_entry_dir(settings, resolved.runner_id, cache_key)
    cache_path = entry_dir / "cache.json"
    if not cache_path.is_file():
        return None
    try:
        record = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log(f"[{resolved.runner_id}] ignoring unreadable cache: {exc}")
        return None
    if not isinstance(record, dict):
        return None
    if (
        record.get("schema_version") != MATRIX_SCHEMA_VERSION
        or record.get("target_id") != resolved.runner_id
        or record.get("cache_key") != cache_key
    ):
        return None
    if fingerprint is not None and _canonical_sha256(
        record.get("fingerprint")
    ) != _canonical_sha256(fingerprint):
        return None
    datasets = record.get("datasets")
    if not isinstance(datasets, dict):
        return None
    for dataset_id in required_datasets:
        item = datasets.get(dataset_id)
        if not isinstance(item, dict):
            return None
        raw_rel = item.get("raw_file")
        raw_sha = item.get("raw_sha256")
        if not isinstance(raw_rel, str) or not isinstance(raw_sha, str):
            return None
        raw_path = entry_dir / raw_rel
        if not raw_path.is_file() or sha256_file(raw_path) != raw_sha:
            return None
        try:
            _validate_cached_metrics(
                item.get("metrics"), f"{resolved.runner_id}/{dataset_id}"
            )
        except PerfFailure:
            return None
    if require_synthetic:
        synthetic = record.get("synthetic")
        if not isinstance(synthetic, dict):
            return None
        raw_rel = synthetic.get("raw_file")
        raw_sha = synthetic.get("raw_sha256")
        if not isinstance(raw_rel, str) or not isinstance(raw_sha, str):
            return None
        raw_path = entry_dir / raw_rel
        if not raw_path.is_file() or sha256_file(raw_path) != raw_sha:
            return None
        scenarios = synthetic.get("scenarios")
        if not isinstance(scenarios, dict):
            return None
        for scenario in SCENARIO_NAMES:
            if not isinstance(scenarios.get(scenario), dict):
                return None
    return record


def store_cached_target(
    settings: MatrixSettings,
    resolved: ResolvedTarget,
    cache_key: str,
    *,
    fingerprint: Mapping[str, Any],
    resolution: Mapping[str, Any] | None = None,
    datasets: Mapping[str, Mapping[str, Any]],
    synthetic: Mapping[str, Any] | None,
    pin_evidence: Mapping[str, Any],
    worker_processes: int | None,
) -> None:
    if resolved.runner_id == "0waf":
        return
    entry_dir = _cache_entry_dir(settings, resolved.runner_id, cache_key)
    entry_dir.parent.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(
        tempfile.mkdtemp(prefix=".cache-tmp-", dir=entry_dir.parent)
    )
    try:
        raw_dir = temp_dir / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        stored_datasets: dict[str, Any] = {}
        for dataset_id, item in datasets.items():
            raw_path = item["raw_path"]
            raw_bytes = Path(raw_path).read_bytes()
            raw_name = f"raw/{dataset_id}.json"
            (temp_dir / raw_name).write_bytes(raw_bytes)
            stored_datasets[dataset_id] = {
                "metrics": item["metrics"],
                "raw_file": raw_name,
                "raw_sha256": sha256_bytes(raw_bytes),
                "corpus": item.get("corpus"),
                "effective_exclusions": item.get("effective_exclusions"),
            }
        stored_synthetic: dict[str, Any] | None = None
        if synthetic is not None:
            raw_bytes = Path(synthetic["raw_path"]).read_bytes()
            raw_name = "raw/synthetic.json"
            (temp_dir / raw_name).write_bytes(raw_bytes)
            stored_synthetic = {
                "raw_file": raw_name,
                "raw_sha256": sha256_bytes(raw_bytes),
                "scenarios": synthetic["scenarios"],
                "peak_rss_kib": synthetic["peak_rss_kib"],
            }
            if synthetic.get("worker_processes") is not None:
                stored_synthetic["worker_processes"] = synthetic[
                    "worker_processes"
                ]
        record = {
            "schema_version": MATRIX_SCHEMA_VERSION,
            "target_id": resolved.runner_id,
            "site_target": resolved.site_id,
            "cache_key": cache_key,
            "created_at": datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "source_run_id": settings.run_id,
            "fingerprint": dict(fingerprint),
            "resolution": _strip_volatile(
                resolution if resolution is not None else resolved.resolution
            ),
            "pin_evidence": dict(pin_evidence),
            "datasets": stored_datasets,
            "synthetic": stored_synthetic,
        }
        if worker_processes is not None:
            record["worker_processes"] = worker_processes
        (temp_dir / "cache.json").write_text(
            json.dumps(record, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        if entry_dir.exists():
            shutil.rmtree(entry_dir)
        temp_dir.rename(entry_dir)
    except BaseException:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


class RunningNativeNginx:
    """Context manager for the unmodified Nginx benchmark baseline."""

    def __init__(
        self,
        native_resolution: Mapping[str, Any],
        *,
        upstream_bin: Path,
        work_dir: Path,
        nginx_workers: int,
        target_cpus: tuple[int, ...] = (),
        client_cpus: tuple[int, ...] = (),
    ) -> None:
        self.native_resolution = dict(native_resolution)
        self.upstream_bin = Path(upstream_bin)
        self.work_dir = Path(work_dir)
        self.nginx_workers = nginx_workers
        self.target_cpus = tuple(target_cpus)
        self.client_cpus = tuple(client_cpus)
        self.target_port = 0
        self.upstream_port = 0
        self.upstream: harness.BackgroundProcess | None = None
        self.container: str | None = None
        self.worker_processes = nginx_workers
        self.rss_containers: list[str] = []
        self.rss_pids: list[int] = []
        self.base_url = ""
        self.resolution: dict[str, Any] = {}
        self.pin_evidence: dict[str, Any] = {}

    def __enter__(self) -> "RunningNativeNginx":
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.target_port = allocate_port(bind="127.0.0.1")
        self.upstream_port = allocate_port(bind="127.0.0.1")
        self.upstream = start_disposable_upstream(
            self.upstream_bin,
            host="127.0.0.1",
            port=self.upstream_port,
            work_dir=self.work_dir,
            label="native-nginx",
            cpus=self.client_cpus,
        )
        try:
            image_ref = str(
                (self.native_resolution.get("image") or {}).get("ref") or ""
            )
            if not image_ref:
                raise PerfFailure("native Nginx image reference is missing")
            self.container = native_nginx.start_nginx(
                image_ref,
                listen_port=self.target_port,
                upstream_port=self.upstream_port,
                nginx_workers=self.nginx_workers,
                runtime_dir=self.work_dir / "native-nginx-runtime",
            )
            self.rss_containers = [self.container]
            if self.target_cpus:
                self.pin_evidence = pin_and_verify_containers(
                    [self.container], self.target_cpus
                )
                log(
                    f"[nginx] pinned target CPUs to "
                    f"{format_cpu_list(self.target_cpus)}"
                )
            self.base_url = f"http://127.0.0.1:{self.target_port}"
            native_nginx.wait_for_native_nginx(self.base_url, self.container)
            observed = observe_worker_processes(
                "native-nginx", {"containers": [self.container]}
            )
            if observed is None:
                raise PerfFailure(
                    "could not observe native Nginx worker processes"
                )
            if observed != self.nginx_workers:
                raise PerfFailure(
                    f"native Nginx observed {observed} workers, "
                    f"expected {self.nginx_workers}"
                )
            self.worker_processes = observed
            self.resolution = _native_resolution(
                self.native_resolution, observed
            )
            log(
                f"[nginx] observed {observed} worker processes"
            )
            return self
        except BaseException:
            self._cleanup()
            raise

    def verify_cpu_pinning(self) -> dict[str, Any] | None:
        if not self.target_cpus and not self.client_cpus:
            return None
        evidence: dict[str, Any] = {}
        if self.target_cpus:
            if not self.container:
                raise PerfFailure("[nginx] container is unavailable for pinning check")
            evidence["target"] = verify_containers_affinity(
                [self.container], self.target_cpus
            )
        if self.client_cpus:
            if self.upstream is None:
                raise PerfFailure("[nginx] upstream is unavailable for pinning check")
            evidence["upstream"] = wait_for_pid_affinity(
                self.upstream.pid,
                self.client_cpus,
                label="[nginx] upstream",
                require_exact=True,
            )
        return evidence

    def _cleanup(self) -> None:
        if self.container:
            try:
                native_nginx.stop_container(self.container)
            finally:
                self.container = None
        if self.upstream is not None:
            self.upstream.stop()
            self.upstream = None

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self._cleanup()


def _dataset_run_settings(
    settings: MatrixSettings,
    dataset_id: str,
    partition: CpuPartition | None,
) -> SuiteSettings:
    if dataset_id == "blazehttp":
        concurrency = settings.concurrency
        runs = settings.runs
        warmup = settings.warmup
        timeout = settings.timeout
    else:
        concurrency = settings.external_concurrency
        runs = settings.external_runs
        warmup = settings.external_warmup
        timeout = settings.external_timeout
    return SuiteSettings(
        corpus_dir=(
            settings.blazehttp_corpus
            if dataset_id == "blazehttp"
            else settings.corpora[dataset_id]
        ),
        rules_path=settings.rules_path or Path("/nonexistent"),
        rules_source=settings.rules_source,
        output_dir=settings.output_dir or Path("."),
        run_id=settings.run_id,
        concurrency=concurrency,
        runs=runs,
        warmup=warmup,
        timeout=timeout,
        nginx_workers=settings.nginx_workers,
        synthetic=False,
        origin=settings.origin,
        upstream_description=DEFAULT_UPSTREAM_DESCRIPTION,
        raw_dir=(settings.output_dir or Path(".")) / "raw",
        use_cache=settings.use_cache,
        target_cpus=(
            partition.target_cpus if partition is not None else ()
        ),
        client_cpus=(
            partition.client_cpus if partition is not None else ()
        ),
        env=dict(settings.env),
    )


def _scenario_label_for(dataset_id: str) -> tuple[str, str]:
    if dataset_id == "blazehttp":
        return ("BlazeHTTP", "BlazeHTTP")
    if dataset_id == "wcp":
        return ("WCP", "WCP")
    if dataset_id == "secvec":
        return ("SecVec wild payload", "SecVec wild payload")
    return ("GoTestWAF", "GoTestWAF")


def _normalized_metrics(
    metrics: Mapping[str, Any],
    *,
    dataset_id: str,
    corpus: Mapping[str, Any] | None,
    limit: int | None,
) -> dict[str, Any]:
    selection = (
        corpus.get("selection") if isinstance(corpus, Mapping) else None
    )
    full_replay = selection == "all" or (
        selection is None and limit is None
    )
    label = _scenario_label(
        _scenario_label_for(dataset_id)[0], full=full_replay
    )
    normalized = dict(metrics)
    for key in ("rps", "latency_ms"):
        value = normalized.get(key)
        if isinstance(value, Mapping):
            updated = dict(value)
            updated["scenario"] = label
            normalized[key] = updated
    return normalized


def _target_suite_settings(
    settings: MatrixSettings,
    partition: CpuPartition | None,
) -> SuiteSettings:
    return SuiteSettings(
        corpus_dir=settings.blazehttp_corpus,
        rules_path=settings.rules_path or Path("/nonexistent"),
        rules_source=settings.rules_source,
        output_dir=settings.output_dir or Path("."),
        run_id=settings.run_id,
        concurrency=settings.concurrency,
        runs=settings.runs,
        warmup=settings.warmup,
        timeout=settings.timeout,
        nginx_workers=settings.nginx_workers,
        synthetic=False,
        origin=settings.origin,
        upstream_description=DEFAULT_UPSTREAM_DESCRIPTION,
        raw_dir=(settings.output_dir or Path(".")) / "raw",
        use_cache=settings.use_cache,
        target_cpus=(
            partition.target_cpus if partition is not None else ()
        ),
        client_cpus=(
            partition.client_cpus if partition is not None else ()
        ),
        env=dict(settings.env),
    )


def _pin_observation() -> dict[str, Any]:
    return {
        "enabled": False,
        "check_count": 0,
        "verified_phases": [],
        "latest": None,
    }


def _record_pin_check(
    running: Any,
    observation: dict[str, Any],
    *,
    phase: str,
    name: str,
    target_id: str,
) -> None:
    verify = getattr(running, "verify_cpu_pinning", None)
    if verify is None:
        raise PerfFailure(
            f"[{target_id}] target cannot verify strict CPU pinning"
        )
    evidence = verify()
    if evidence is None:
        return
    if not isinstance(evidence, dict):
        raise PerfFailure(
            f"[{target_id}] strict CPU pinning returned no evidence"
        )
    observation["enabled"] = True
    observation["check_count"] += 1
    observation["verified_phases"].append(f"{phase}:{name}")
    observation["latest"] = evidence


def _start_target(
    resolved: ResolvedTarget,
    settings: MatrixSettings,
    context: SuiteContext,
    partition: CpuPartition | None,
) -> Any:
    runner_id = resolved.runner_id
    if runner_id == "secvec":
        if resolved.secvec_build is None:
            raise PerfFailure("SecVec target build is unavailable")
        return RunningSecVecTarget(
            resolved.secvec_build,
            upstream_bin=context.upstream_bin,
            work_dir=context.work_dir / "secvec-target",
            block_mode=settings.secvec_block_mode,
            max_request_bytes=settings.secvec_max_request_bytes,
            target_cpus=(
                partition.target_cpus if partition is not None else ()
            ),
            client_cpus=(
                partition.client_cpus if partition is not None else ()
            ),
        )
    if runner_id == "nginx":
        if resolved.native_resolution is None:
            raise PerfFailure("native Nginx resolution is unavailable")
        return RunningNativeNginx(
            resolved.native_resolution,
            upstream_bin=context.upstream_bin,
            work_dir=context.work_dir / "native-nginx",
            nginx_workers=settings.nginx_workers,
            target_cpus=(
                partition.target_cpus if partition is not None else ()
            ),
            client_cpus=(
                partition.client_cpus if partition is not None else ()
            ),
        )
    return RunningTarget(
        runner_id,
        _target_suite_settings(settings, partition),
        context,
    )


def _run_synthetic(
    runner_id: str,
    site_id: str,
    running: Any,
    settings: MatrixSettings,
    context: SuiteContext,
) -> dict[str, Any]:
    if context.loadgen_bin is None:
        raise PerfFailure("loadgen binary is unavailable")
    rss_pids = list(getattr(running, "rss_pids", []) or [])
    if rss_pids:
        sampler = RssSampler([], pids=rss_pids)
    else:
        sampler = RssSampler(list(running.rss_containers))
    attack_status = 200 if runner_id == "nginx" else 403
    worker_processes = getattr(running, "worker_processes", None)
    result = run_synthetic_scenarios(
        context.loadgen_bin,
        base_url=running.base_url,
        work_dir=context.work_dir / "synthetic",
        sampler=sampler,
        concurrency=settings.synthetic_concurrency,
        warmup=settings.synthetic_warmup,
        duration=settings.synthetic_duration,
        timeout=settings.synthetic_timeout,
        attack_status=attack_status,
        worker_processes=worker_processes,
    )
    raw_record = {
        "target": site_id,
        "runner_id": runner_id,
        "process_model": _PROCESS_MODELS[runner_id],
        "peak_rss_kib": result["peak_rss_kib"],
        "scenarios": result["scenarios"],
    }
    if worker_processes is not None:
        raw_record["worker_processes"] = int(worker_processes)
    raw_bytes = (
        json.dumps(raw_record, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    raw_path = settings.output_dir / "raw" / f"{site_id}-synthetic.json"
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    raw_path.write_bytes(raw_bytes)
    payload = {
        "scenarios": result["scenarios"],
        "peak_rss_kib": float(result["peak_rss_kib"]),
        "raw_sha256": sha256_bytes(raw_bytes),
        "raw_path": raw_path,
    }
    if worker_processes is not None:
        payload["worker_processes"] = int(worker_processes)
    return payload


_RESUME_SCHEMA_VERSION = 1


def _resume_state_path(settings: MatrixSettings) -> Path:
    if settings.output_dir is None:
        raise PerfFailure("resume state requires an output directory")
    return settings.output_dir / ".resume-state.json"


def _load_resume_state(settings: MatrixSettings) -> dict[str, Any]:
    path = _resume_state_path(settings)
    if not path.is_file():
        return {
            "schema_version": _RESUME_SCHEMA_VERSION,
            "run_id": settings.run_id,
            "targets": {},
        }
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PerfFailure(f"cannot read resume state {path}: {exc}") from exc
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != _RESUME_SCHEMA_VERSION
    ):
        raise PerfFailure(f"unsupported resume state schema: {path}")
    if document.get("run_id") != settings.run_id:
        raise PerfFailure(
            f"resume state run_id {document.get('run_id')!r} does not match "
            f"{settings.run_id!r}"
        )
    if not isinstance(document.get("targets"), dict):
        document["targets"] = {}
    return document


def _save_resume_state(
    settings: MatrixSettings,
    state: Mapping[str, Any],
) -> None:
    path = _resume_state_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp")
    temp.write_text(
        json.dumps(state, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(temp, path)


def _new_resume_target(cache_key: str) -> dict[str, Any]:
    return {
        "cache_key": cache_key,
        "resolution": None,
        "worker_processes": None,
        "pin_evidence": _pin_observation(),
        "datasets": {},
        "synthetic": None,
        "complete": False,
    }


def _resume_raw_path(
    settings: MatrixSettings,
    raw_file: Any,
    raw_sha: Any,
) -> Path | None:
    if (
        settings.output_dir is None
        or not isinstance(raw_file, str)
        or not raw_file
        or not isinstance(raw_sha, str)
        or not raw_sha
    ):
        return None
    path = settings.output_dir / raw_file
    if not path.is_file() or sha256_file(path) != raw_sha:
        return None
    return path


def _resumed_dataset_payload(
    settings: MatrixSettings,
    item: Any,
) -> dict[str, Any] | None:
    if not isinstance(item, Mapping):
        return None
    metrics = item.get("metrics")
    raw_summary = item.get("raw_summary")
    raw_sha = item.get("raw_sha256")
    raw_path = _resume_raw_path(settings, item.get("raw_file"), raw_sha)
    if (
        raw_path is None
        or not isinstance(metrics, dict)
        or not isinstance(raw_summary, dict)
    ):
        return None
    corpus = item.get("corpus")
    return {
        "metrics": metrics,
        "raw_summary": raw_summary,
        "raw_sha256": str(raw_sha),
        "raw_path": raw_path,
        "corpus": corpus if isinstance(corpus, dict) else None,
        "effective_exclusions": tuple(
            str(value)
            for value in (item.get("effective_exclusions") or [])
        ),
        "reused": False,
        "resumed": True,
    }


def _resumed_synthetic_payload(
    settings: MatrixSettings,
    item: Any,
) -> dict[str, Any] | None:
    if not isinstance(item, Mapping):
        return None
    scenarios = item.get("scenarios")
    peak = item.get("peak_rss_kib")
    raw_sha = item.get("raw_sha256")
    raw_path = _resume_raw_path(settings, item.get("raw_file"), raw_sha)
    if (
        raw_path is None
        or not isinstance(scenarios, dict)
        or not isinstance(peak, (int, float))
    ):
        return None
    payload: dict[str, Any] = {
        "scenarios": scenarios,
        "peak_rss_kib": float(peak),
        "raw_sha256": str(raw_sha),
        "raw_path": raw_path,
        "reused": False,
        "resumed": True,
    }
    if item.get("worker_processes") is not None:
        payload["worker_processes"] = int(item["worker_processes"])
    return payload


def _relative_raw_file(settings: MatrixSettings, raw_path: Path) -> str:
    if settings.output_dir is None:
        return str(raw_path)
    return str(raw_path.relative_to(settings.output_dir))


def _save_resume_target(
    settings: MatrixSettings,
    resume_state: dict[str, Any],
    resume_target: dict[str, Any],
    runner_id: str,
    running: Any,
    pin_obs: Mapping[str, Any],
) -> None:
    resume_target["resolution"] = copy.deepcopy(running.resolution)
    workers = getattr(running, "worker_processes", None)
    resume_target["worker_processes"] = (
        int(workers) if workers is not None else None
    )
    resume_target["pin_evidence"] = copy.deepcopy(dict(pin_obs))
    resume_state.setdefault("targets", {})[
        runner_id
    ] = resume_target
    _save_resume_state(settings, resume_state)


def _run_fresh_target(
    resolved: ResolvedTarget,
    settings: MatrixSettings,
    inputs: Mapping[str, DatasetInput],
    context: SuiteContext,
    partition: CpuPartition | None,
    *,
    resume_state: dict[str, Any] | None = None,
    resume_target: dict[str, Any] | None = None,
) -> dict[str, Any]:
    runner_id = resolved.runner_id
    site_id = resolved.site_id
    resume_enabled = resume_state is not None and resume_target is not None
    pin_obs = _pin_observation()
    if isinstance(
        resume_target.get("pin_evidence")
        if resume_target is not None
        else None,
        dict,
    ):
        pin_obs = copy.deepcopy(resume_target["pin_evidence"])
    datasets_payload: dict[str, Any] = {}
    resumed_datasets: list[str] = []
    synthetic_payload: dict[str, Any] | None = None
    resumed_synthetic = False
    if resume_target is not None:
        cached_datasets = resume_target.get("datasets")
        if isinstance(cached_datasets, Mapping):
            for dataset_id in REPLAY_DATASETS:
                if dataset_id not in settings.datasets:
                    continue
                payload = _resumed_dataset_payload(
                    settings,
                    cached_datasets.get(dataset_id),
                )
                if payload is not None:
                    datasets_payload[dataset_id] = payload
                    resumed_datasets.append(dataset_id)
                    log(
                        f"[{runner_id}] resuming completed dataset "
                        f"{dataset_id} from checkpoint"
                    )
        synthetic_payload = _resumed_synthetic_payload(
            settings,
            resume_target.get("synthetic"),
        )
        if synthetic_payload is not None:
            resumed_synthetic = True
            log(f"[{runner_id}] resuming synthetic results from checkpoint")
    remaining_replays = [
        dataset_id
        for dataset_id in REPLAY_DATASETS
        if dataset_id in settings.datasets
        and dataset_id not in datasets_payload
    ]
    need_synthetic = (
        "synthetic" in settings.datasets and synthetic_payload is None
    )
    if (
        resume_target is not None
        and not remaining_replays
        and not need_synthetic
        and isinstance(resume_target.get("resolution"), dict)
    ):
        log(f"[{runner_id}] resume: all selected workloads are complete")
        if resume_state is not None:
            resume_target["complete"] = True
            resume_state.setdefault("targets", {})[runner_id] = resume_target
            _save_resume_state(settings, resume_state)
        return {
            "runner_id": runner_id,
            "site_id": site_id,
            "resolution": copy.deepcopy(resume_target["resolution"]),
            "worker_processes": resume_target.get("worker_processes"),
            "datasets": datasets_payload,
            "synthetic": synthetic_payload,
            "pin_evidence": pin_obs,
            "reused": False,
            "resumed": True,
            "resumed_datasets": resumed_datasets,
            "cache_key": None,
        }
    with _start_target(resolved, settings, context, partition) as running:
        if partition is not None:
            if _PROCESS_MODELS[runner_id] == PROCESS_MODEL_SINGLE_GO:
                execution = "single Go process"
            else:
                execution = (
                    f"{getattr(running, 'worker_processes', settings.nginx_workers)} "
                    "workers"
                )
            log(
                f"[{runner_id}] pinned target CPUs to "
                f"{format_cpu_list(partition.target_cpus)} and verified "
                f"{execution}"
            )
        for dataset_id in remaining_replays:
            _record_pin_check(
                running,
                pin_obs,
                phase="before",
                name=dataset_id,
                target_id=runner_id,
            )
            scenario_label, corpus_label = _scenario_label_for(dataset_id)
            raw_path = (
                settings.output_dir
                / "raw"
                / f"{site_id}-{dataset_id}.json"
            )
            corpus_path = (
                settings.blazehttp_corpus
                if dataset_id == "blazehttp"
                else settings.corpora[dataset_id]
            )
            dataset_settings = _dataset_run_settings(
                settings, dataset_id, partition
            )
            rss_pids = list(getattr(running, "rss_pids", []) or [])
            metrics, raw_summary, raw_sha = _replay_corpus(
                runner_id,
                corpus_path=corpus_path,
                raw_path=raw_path,
                settings=dataset_settings,
                context=context,
                target_port=running.target_port,
                rss_containers=list(running.rss_containers),
                rss_pids=rss_pids or None,
                corpus_label=corpus_label,
                scenario_name=scenario_label,
                limit=settings.limit,
            )
            _record_pin_check(
                running,
                pin_obs,
                phase="after",
                name=dataset_id,
                target_id=runner_id,
            )
            payload = {
                "metrics": metrics,
                "raw_summary": raw_summary,
                "raw_sha256": raw_sha,
                "raw_path": raw_path,
                "corpus": raw_summary.get("corpus"),
                "effective_exclusions": _replay_exclusion_ids(raw_summary),
                "reused": False,
            }
            datasets_payload[dataset_id] = payload
            if resume_enabled:
                assert resume_state is not None
                assert resume_target is not None
                resume_target.setdefault("datasets", {})[dataset_id] = {
                    "metrics": metrics,
                    "raw_summary": raw_summary,
                    "raw_sha256": raw_sha,
                    "raw_file": _relative_raw_file(settings, raw_path),
                    "corpus": payload["corpus"],
                    "effective_exclusions": list(
                        payload["effective_exclusions"]
                    ),
                }
                _save_resume_target(
                    settings,
                    resume_state,
                    resume_target,
                    runner_id,
                    running,
                    pin_obs,
                )
        if need_synthetic:
            _record_pin_check(
                running,
                pin_obs,
                phase="before",
                name="synthetic",
                target_id=runner_id,
            )
            synthetic_payload = _run_synthetic(
                runner_id, site_id, running, settings, context
            )
            _record_pin_check(
                running,
                pin_obs,
                phase="after",
                name="synthetic",
                target_id=runner_id,
            )
            synthetic_payload["reused"] = False
            if resume_enabled:
                assert resume_state is not None
                assert resume_target is not None
                resume_target["synthetic"] = {
                    "scenarios": synthetic_payload["scenarios"],
                    "peak_rss_kib": synthetic_payload["peak_rss_kib"],
                    "raw_sha256": synthetic_payload["raw_sha256"],
                    "raw_file": _relative_raw_file(
                        settings, synthetic_payload["raw_path"]
                    ),
                    **(
                        {
                            "worker_processes": synthetic_payload[
                                "worker_processes"
                            ]
                        }
                        if synthetic_payload.get("worker_processes")
                        is not None
                        else {}
                    ),
                }
                _save_resume_target(
                    settings,
                    resume_state,
                    resume_target,
                    runner_id,
                    running,
                    pin_obs,
                )
        resolution = running.resolution
        worker_processes = getattr(running, "worker_processes", None)
        if worker_processes is not None:
            worker_processes = int(worker_processes)
    if resume_enabled:
        assert resume_state is not None
        assert resume_target is not None
        resume_target["resolution"] = copy.deepcopy(resolution)
        resume_target["worker_processes"] = worker_processes
        resume_target["pin_evidence"] = copy.deepcopy(pin_obs)
        resume_target["complete"] = True
        resume_state.setdefault("targets", {})[runner_id] = resume_target
        _save_resume_state(settings, resume_state)
    return {
        "runner_id": runner_id,
        "site_id": site_id,
        "resolution": resolution,
        "worker_processes": worker_processes,
        "datasets": datasets_payload,
        "synthetic": synthetic_payload,
        "pin_evidence": pin_obs,
        "reused": False,
        "resumed": bool(resumed_datasets or resumed_synthetic),
        "resumed_datasets": resumed_datasets,
        "cache_key": None,
    }


def _copy_cached_raw(
    source: Path,
    destination: Path,
    expected_sha: str,
) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    data = source.read_bytes()
    if sha256_bytes(data) != expected_sha:
        raise PerfFailure(f"cached raw file changed: {source}")
    destination.write_bytes(data)


def _reuse_cached_target(
    resolved: ResolvedTarget,
    settings: MatrixSettings,
    cache_record: Mapping[str, Any],
    cache_key: str,
) -> dict[str, Any]:
    runner_id = resolved.runner_id
    site_id = resolved.site_id
    entry_dir = _cache_entry_dir(settings, runner_id, cache_key)
    datasets_payload: dict[str, Any] = {}
    cached_datasets = cache_record.get("datasets") or {}
    for dataset_id in REPLAY_DATASETS:
        if dataset_id not in settings.datasets:
            continue
        item = cached_datasets.get(dataset_id)
        if not isinstance(item, dict):
            raise PerfFailure(
                f"[{runner_id}] cache is missing dataset {dataset_id}"
            )
        raw_dest = (
            settings.output_dir / "raw" / f"{site_id}-{dataset_id}.json"
        )
        raw_sha = str(item["raw_sha256"])
        _copy_cached_raw(
            entry_dir / str(item["raw_file"]), raw_dest, raw_sha
        )
        corpus = item.get("corpus")
        datasets_payload[dataset_id] = {
            "metrics": _normalized_metrics(
                item["metrics"],
                dataset_id=dataset_id,
                corpus=corpus if isinstance(corpus, Mapping) else None,
                limit=settings.limit,
            ),
            "raw_summary": {"corpus": corpus},
            "raw_sha256": raw_sha,
            "raw_path": raw_dest,
            "corpus": corpus,
            "effective_exclusions": tuple(
                str(value)
                for value in (item.get("effective_exclusions") or [])
            ),
            "reused": True,
            "reuse": {
                "cache_key": cache_key,
                "source_run_id": cache_record.get("source_run_id"),
                "source_generated_at": cache_record.get("created_at"),
            },
        }
    synthetic_payload: dict[str, Any] | None = None
    if "synthetic" in settings.datasets:
        cached_synthetic = cache_record.get("synthetic")
        if not isinstance(cached_synthetic, dict):
            raise PerfFailure(f"[{runner_id}] cache has no synthetic results")
        raw_dest = settings.output_dir / "raw" / f"{site_id}-synthetic.json"
        raw_sha = str(cached_synthetic["raw_sha256"])
        _copy_cached_raw(
            entry_dir / str(cached_synthetic["raw_file"]),
            raw_dest,
            raw_sha,
        )
        synthetic_payload = {
            "scenarios": cached_synthetic["scenarios"],
            "peak_rss_kib": float(cached_synthetic["peak_rss_kib"]),
            "raw_sha256": raw_sha,
            "raw_path": raw_dest,
            "reused": True,
            "reuse": {
                "cache_key": cache_key,
                "source_run_id": cache_record.get("source_run_id"),
                "source_generated_at": cache_record.get("created_at"),
            },
        }
        if cached_synthetic.get("worker_processes") is not None:
            synthetic_payload["worker_processes"] = int(
                cached_synthetic["worker_processes"]
            )
    pin_evidence = dict(cache_record.get("pin_evidence") or _pin_observation())
    pin_evidence["reused_from_cache"] = True
    cached_workers = cache_record.get("worker_processes")
    return {
        "runner_id": runner_id,
        "site_id": site_id,
        "resolution": cache_record.get("resolution") or resolved.resolution,
        "worker_processes": (
            int(cached_workers) if cached_workers is not None else None
        ),
        "datasets": datasets_payload,
        "synthetic": synthetic_payload,
        "pin_evidence": pin_evidence,
        "reused": True,
        "cache_key": cache_key,
        "source_run_id": cache_record.get("source_run_id"),
        "source_generated_at": cache_record.get("created_at"),
    }


def measure_matrix_target(
    resolved: ResolvedTarget,
    settings: MatrixSettings,
    *,
    inputs: Mapping[str, DatasetInput],
    context: SuiteContext,
    environment: Mapping[str, Any],
) -> dict[str, Any]:
    partition = settings.cpu_partition
    fingerprint = target_cache_fingerprint(
        resolved,
        settings,
        inputs=inputs,
        context=context,
        environment=environment,
    )
    cache_key = _cache_key(fingerprint)
    cacheable = resolved.runner_id != "0waf"
    if cacheable and settings.reuse_cache:
        cached = load_cached_target(
            settings,
            resolved,
            cache_key,
            fingerprint=fingerprint,
            required_datasets=tuple(
                item
                for item in REPLAY_DATASETS
                if item in settings.datasets
            ),
            require_synthetic="synthetic" in settings.datasets,
        )
        if cached is not None:
            log(
                f"[{resolved.runner_id}] reusing cached matrix results "
                f"({cache_key[:12]})"
            )
            return _reuse_cached_target(
                resolved, settings, cached, cache_key
            )
    resume_state: dict[str, Any] | None = None
    resume_target: dict[str, Any] | None = None
    if settings.resume_run:
        resume_state = _load_resume_state(settings)
        resume_targets = resume_state.setdefault("targets", {})
        existing = resume_targets.get(resolved.runner_id)
        if existing is not None:
            if (
                not isinstance(existing, dict)
                or existing.get("cache_key") != cache_key
            ):
                raise PerfFailure(
                    f"[{resolved.runner_id}] resume checkpoint fingerprint "
                    "does not match the current target, workloads, tools, "
                    "environment, or CPU partition"
                )
            resume_target = existing
        else:
            resume_target = _new_resume_target(cache_key)
            resume_targets[resolved.runner_id] = resume_target
    if settings.resume_run:
        assert resume_state is not None
        assert resume_target is not None
        result = _run_fresh_target(
            resolved,
            settings,
            inputs,
            context,
            partition,
            resume_state=resume_state,
            resume_target=resume_target,
        )
    else:
        result = _run_fresh_target(
            resolved, settings, inputs, context, partition
        )
    if cacheable:
        store_cached_target(
            settings,
            resolved,
            cache_key,
            fingerprint=fingerprint,
            resolution=result["resolution"],
            datasets={
                dataset_id: {
                    "metrics": item["metrics"],
                    "raw_path": item["raw_path"],
                    "corpus": item.get("corpus"),
                    "effective_exclusions": list(
                        item.get("effective_exclusions") or ()
                    ),
                }
                for dataset_id, item in result["datasets"].items()
            },
            synthetic=(
                {
                    "raw_path": result["synthetic"]["raw_path"],
                    "scenarios": result["synthetic"]["scenarios"],
                    "peak_rss_kib": result["synthetic"]["peak_rss_kib"],
                    **(
                        {
                            "worker_processes": result["synthetic"][
                                "worker_processes"
                            ]
                        }
                        if result["synthetic"].get("worker_processes")
                        is not None
                        else {}
                    ),
                }
                if result.get("synthetic") is not None
                else None
            ),
            pin_evidence=result["pin_evidence"],
            worker_processes=result["worker_processes"],
        )
        result["cache_key"] = cache_key
    return result


def _rules_metadata(path: Path | None, source: str) -> dict[str, Any] | None:
    if path is None:
        return None
    data = path.read_bytes()
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = None
    count: int | None = None
    if isinstance(payload, list):
        count = len(payload)
    elif isinstance(payload, dict):
        for key in ("rules", "items", "catalog"):
            value = payload.get(key)
            if isinstance(value, list):
                count = len(value)
                break
    return {
        "source": source,
        "version": f"sha256:{sha256_bytes(data)}",
        "sha256": sha256_bytes(data),
        "count": count,
    }


def _target_entry(
    result: Mapping[str, Any],
    partition: CpuPartition | None,
) -> dict[str, Any]:
    resolution = (
        result.get("resolution")
        if isinstance(result.get("resolution"), dict)
        else {}
    )
    runner_id = str(result["runner_id"])
    entry: dict[str, Any] = {
        "id": result["site_id"],
        "site_target": result["site_id"],
        "runner_id": runner_id,
        "name": resolution.get("name") or runner_id,
        "product": resolution.get("product") or TARGET_PRODUCTS[runner_id],
        "version": resolution.get("version"),
        "digest": resolution.get("digest"),
        "digest_kind": resolution.get("digest_kind"),
        "source": resolution.get("source"),
        "image": resolution.get("image"),
        "images": resolution.get("images") or [],
        "packages": resolution.get("packages"),
        "resident": resolution.get("resident"),
        "rules": resolution.get("rules") or {},
        "version_evidence": resolution.get("version_evidence") or [],
        "missing_evidence": resolution.get("missing_evidence") or [],
        "process_model": _PROCESS_MODELS[runner_id],
        "target_cpus": (
            list(partition.target_cpus) if partition is not None else []
        ),
        "client_cpus": (
            list(partition.client_cpus) if partition is not None else []
        ),
        "reused": bool(result.get("reused")),
        "cache_key": result.get("cache_key"),
        "pin_evidence": result.get("pin_evidence") or _pin_observation(),
        "resolution": resolution,
    }
    if result.get("worker_processes") is not None:
        entry["worker_processes"] = int(result["worker_processes"])
    if result.get("reused"):
        entry["reuse"] = {
            "cache_key": result.get("cache_key"),
            "source_run_id": result.get("source_run_id"),
            "source_generated_at": result.get("source_generated_at"),
        }
    return entry


def _effective_dataset_metadata(
    dataset_inputs: Mapping[str, DatasetInput],
    results: Mapping[str, Mapping[str, Any]],
    settings: MatrixSettings,
) -> dict[str, dict[str, Any]]:
    metadata: dict[str, dict[str, Any]] = {}
    for dataset_id in REPLAY_DATASETS:
        if dataset_id not in settings.datasets:
            continue
        exclusions = {
            tuple(
                item.get("effective_exclusions")
                if isinstance(item.get("effective_exclusions"), tuple)
                else tuple(item.get("effective_exclusions") or ())
            )
            for target_result in results.values()
            for item in [target_result["datasets"].get(dataset_id)]
            if isinstance(item, dict)
        }
        if len(exclusions) != 1:
            raise PerfFailure(
                f"targets reported different effective exclusions for {dataset_id}"
            )
        exclusion_tuple = next(iter(exclusions))
        dataset_input = dataset_inputs[dataset_id]
        if dataset_input.kind == "blazehttp":
            metadata[dataset_id] = _blazehttp_metadata(
                dataset_input.path,
                env=settings.env,
                effective_exclusions=exclusion_tuple,
            )
        else:
            if exclusion_tuple:
                metadata[dataset_id] = inspect_corpus_pack(
                    dataset_input.path,
                    effective_exclusions=exclusion_tuple,
                )
            else:
                metadata[dataset_id] = dict(dataset_input.metadata)
    return metadata


def _corpus_summary(raw_summary: Mapping[str, Any] | None) -> dict[str, Any]:
    corpus = (
        raw_summary.get("corpus")
        if isinstance(raw_summary, Mapping)
        and isinstance(raw_summary.get("corpus"), Mapping)
        else {}
    )
    return {
        "total": corpus.get("total"),
        "selected": corpus.get("selected"),
        "selected_black": corpus.get("selected_black"),
        "selected_white": corpus.get("selected_white"),
        "selection": corpus.get("selection"),
        "format": corpus.get("format"),
    }


def _sanitize_upstream_check(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(key): _sanitize_upstream_check(item)
            for key, item in value.items()
            if str(key) != "local_path"
        }
    if isinstance(value, list):
        return [_sanitize_upstream_check(item) for item in value]
    if isinstance(value, str):
        local_prefixes = sorted(
            {
                str(REPO_ROOT),
                str(REPO_ROOT.parent),
                str(REPO_ROOT.parent.parent),
            },
            key=len,
            reverse=True,
        )
        sanitized = value
        for prefix in local_prefixes:
            sanitized = sanitized.replace(prefix, "<local>")
        return sanitized
    return value


def build_matrix_summary(
    settings: MatrixSettings,
    *,
    target_results: Mapping[str, Mapping[str, Any]],
    dataset_inputs: Mapping[str, DatasetInput],
    context: SuiteContext,
    environment: Mapping[str, Any],
    secvec_build: SecVecBuild | None,
    command: list[str] | None,
    upstream_check: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    partition = settings.cpu_partition
    date = datetime.now(timezone.utc).date().isoformat()
    generated_at = (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )
    dataset_meta = _effective_dataset_metadata(
        dataset_inputs, target_results, settings
    )
    targets_payload = [
        _target_entry(target_results[runner_id], partition)
        for runner_id in settings.targets
    ]
    datasets_payload: list[dict[str, Any]] = []
    raw_hashes: list[dict[str, str]] = []
    dataset_hashes: list[dict[str, str]] = []
    provenance_inputs: list[dict[str, Any]] = []
    for dataset_id in REPLAY_DATASETS:
        if dataset_id not in settings.datasets:
            continue
        meta = dataset_meta[dataset_id]
        results: dict[str, Any] = {}
        for runner_id in settings.targets:
            target_result = target_results[runner_id]
            item = target_result["datasets"].get(dataset_id)
            if not isinstance(item, dict):
                raise PerfFailure(
                    f"[{runner_id}] missing {dataset_id} matrix result"
                )
            site_id = RUNNER_TO_SITE[runner_id]
            raw_rel = f"raw/{site_id}-{dataset_id}.json"
            raw_sha = str(item["raw_sha256"])
            result_payload: dict[str, Any] = {
                "metrics": item["metrics"],
                "corpus": _corpus_summary(
                    item.get("raw_summary")
                    if isinstance(item.get("raw_summary"), dict)
                    else {"corpus": item.get("corpus")}
                ),
                "raw_result": raw_rel,
                "raw_sha256": raw_sha,
                "reused": bool(item.get("reused")),
            }
            if item.get("reused"):
                result_payload["reuse"] = item.get("reuse")
            results[site_id] = result_payload
            raw_hashes.append({"path": raw_rel, "sha256": raw_sha})
        dataset_payload = dict(meta)
        dataset_payload["results"] = results
        if settings.limit is not None:
            dataset_payload["sampling"] = {"limit": settings.limit}
        datasets_payload.append(dataset_payload)
        dataset_hash = str(meta.get("sha256") or "")
        if dataset_hash:
            dataset_hashes.append(
                {"name": str(meta.get("name") or dataset_id), "sha256": dataset_hash}
            )
            provenance_inputs.append(
                {
                    "kind": "dataset",
                    "name": str(meta.get("name") or dataset_id),
                    "source": str(meta.get("source") or ""),
                    "reference": str(
                        meta.get("pack_file")
                        or (
                            settings.blazehttp_corpus.name
                            if dataset_id == "blazehttp"
                            else settings.corpora[dataset_id].name
                        )
                    ),
                    "sha256": dataset_hash,
                }
            )
    synthetic_payload: dict[str, Any] | None = None
    if "synthetic" in settings.datasets:
        scenarios: dict[str, dict[str, Any]] = {
            scenario: {} for scenario in SCENARIO_NAMES
        }
        peak_rss: dict[str, float] = {}
        workers: dict[str, int] = {}
        limitations: dict[str, Any] = {}
        synthetic_raw_hashes: dict[str, str] = {}
        synthetic_reused: dict[str, bool] = {}
        for runner_id in settings.targets:
            site_id = RUNNER_TO_SITE[runner_id]
            target_result = target_results[runner_id]
            synthetic = target_result.get("synthetic")
            if not isinstance(synthetic, dict):
                raise PerfFailure(
                    f"[{runner_id}] synthetic results are missing"
                )
            scenario_results = synthetic.get("scenarios") or {}
            for scenario in SCENARIO_NAMES:
                item = scenario_results.get(scenario)
                if not isinstance(item, dict):
                    raise PerfFailure(
                        f"[{runner_id}] synthetic scenario {scenario} is missing"
                    )
                scenarios[scenario][site_id] = item
            peak_rss[site_id] = float(synthetic["peak_rss_kib"])
            if synthetic.get("worker_processes") is not None:
                workers[site_id] = int(synthetic["worker_processes"])
            resolution = target_result.get("resolution")
            detection = (
                resolution.get("detection")
                if isinstance(resolution, dict)
                else None
            )
            if isinstance(detection, dict) and isinstance(
                detection.get("limits"), dict
            ):
                limitation: dict[str, Any] = {
                    "detection_limits": dict(detection["limits"])
                }
                if isinstance(
                    detection.get("oversized_field_behavior"), str
                ):
                    limitation["oversized_field_behavior"] = detection[
                        "oversized_field_behavior"
                    ]
                if isinstance(detection.get("scenarios"), dict):
                    limitation["scenarios"] = detection["scenarios"]
                if isinstance(detection.get("notes"), list):
                    limitation["notes"] = detection["notes"]
                limitations[site_id] = limitation
            raw_rel = f"raw/{site_id}-synthetic.json"
            raw_sha = str(synthetic["raw_sha256"])
            synthetic_raw_hashes[site_id] = raw_sha
            synthetic_reused[site_id] = bool(synthetic.get("reused"))
            raw_hashes.append({"path": raw_rel, "sha256": raw_sha})
        synthetic_body: dict[str, Any] = {
            "runId": f"{date}-six-target-matrix-synthetic",
            "date": date,
            "command": (
                "waf-bench matrix runner synthetic GET/POST scenarios "
                f"(concurrency {settings.synthetic_concurrency}, "
                f"{settings.nginx_workers} Nginx-family workers, "
                "SecVec single Go process, "
                f"{settings.synthetic_warmup} warmup, "
                f"{settings.synthetic_duration} per scenario)"
            ),
            "concurrency": settings.synthetic_concurrency,
            "warmup": settings.synthetic_warmup,
            "duration": settings.synthetic_duration,
            "timeout": settings.synthetic_timeout,
            "environment": dict(environment),
            "scenarios": scenarios,
            "peak_rss_kib": peak_rss,
            "worker_processes": workers,
            "rawResults": synthetic_raw_hashes,
            "reused": synthetic_reused,
            "notes": [
                "Synthetic keep-alive GET and POST scenarios ran on the same pinned target and client CPUs as the replay datasets.",
                "benign_get and POST bodies expect HTTP 200; attack_get expects HTTP 403 for WAF targets and HTTP 200 for native Nginx.",
                f"Nginx-family targets use {settings.nginx_workers} worker_processes; SecVec is a single Go process and has no worker_processes or worker-count setting.",
                "Peak RSS is sampled during the synthetic scenarios using Docker MemUsage for containers or /proc/<pid>/status VmRSS for SecVec.",
            ],
        }
        if "secvec" in limitations:
            synthetic_body["notes"].append(
                "SecVec v0.4.2 admits at most 128 KiB of field payload per request by default; its 1 MiB POST result is incomplete and does not represent full-body inspection (see limitations.secvec)."
            )
        if "0waf" in settings.targets:
            synthetic_body["inspection"] = {
                "0waf": {
                    "body_1m_allow": _zero_waf_body_inspection(),
                }
            }
            synthetic_body["notes"].append(
                "0waf uses the benchmark stream body policy (64 KiB window, 4 KiB overlap, 16 MiB stream limit); the 1 MiB POST is fully covered by 17 sliding windows over all 1,048,576 bytes."
            )
        if limitations:
            synthetic_body["limitations"] = limitations
        synthetic_body["sha256"] = canonical_json_sha256(synthetic_body)
        synthetic_payload = synthetic_body

    zero_resolution = (
        target_results["0waf"]["resolution"]
        if "0waf" in target_results
        else None
    )
    rules_meta: dict[str, Any] | None = None
    if isinstance(zero_resolution, dict) and isinstance(
        zero_resolution.get("rules"), dict
    ):
        zero_rules = zero_resolution["rules"]
        if zero_rules.get("sha256"):
            rules_meta = {
                "source": str(
                    zero_rules.get("source") or settings.rules_source
                ),
                "version": str(zero_rules.get("version") or ""),
                "sha256": str(zero_rules["sha256"]).lower(),
                "count": zero_rules.get("count"),
            }
    if rules_meta is None:
        rules_meta = _rules_metadata(settings.rules_path, settings.rules_source)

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
    if context.loadgen_bin is not None:
        provenance_inputs.append(
            {
                "kind": "tool",
                "name": "waf-bench loadgen binary",
                "reference": "go build ./loadgen",
                "sha256": context.loadgen_sha256,
            }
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
    if rules_meta is not None:
        provenance_inputs.append(
            {
                "kind": "rules",
                "name": "external rules catalog",
                "source": str(rules_meta.get("source") or ""),
                "sha256": str(rules_meta.get("sha256") or ""),
            }
        )
    reused_targets = [
        target["id"] for target in targets_payload if target.get("reused")
    ]
    computed_targets = [
        target["id"] for target in targets_payload if not target.get("reused")
    ]
    resumed_targets: list[str] = []
    resumed_datasets: dict[str, list[str]] = {}
    for runner_id in settings.targets:
        target_result = target_results.get(runner_id) or {}
        if not target_result.get("resumed"):
            continue
        site_id = RUNNER_TO_SITE[runner_id]
        resumed_targets.append(site_id)
        datasets_resumed = target_result.get("resumed_datasets")
        if isinstance(datasets_resumed, list) and datasets_resumed:
            resumed_datasets[site_id] = list(datasets_resumed)
    scenario_provenance: dict[str, Any] = {
        "mode": "six_target_five_dataset_matrix",
        "target_order": [RUNNER_TO_SITE[item] for item in settings.targets],
        "datasets": list(settings.datasets),
        "blazehttp": {
            "concurrency": settings.concurrency,
            "measured_runs": settings.runs,
            "warmup_runs": settings.warmup,
            "timeout": settings.timeout,
        },
        "external_test_sets": {
            "concurrency": settings.external_concurrency,
            "measured_runs": settings.external_runs,
            "warmup_runs": settings.external_warmup,
            "timeout": settings.external_timeout,
        },
        "synthetic": {
            "enabled": "synthetic" in settings.datasets,
            "concurrency": settings.synthetic_concurrency,
            "warmup": settings.synthetic_warmup,
            "duration": settings.synthetic_duration,
            "timeout": settings.synthetic_timeout,
        },
        "nginx_workers": settings.nginx_workers,
        "target_process_models": {
            RUNNER_TO_SITE[runner_id]: _PROCESS_MODELS[runner_id]
            for runner_id in settings.targets
        },
        "cpu_pinning": (
            {
                **partition.to_dict(),
                "taskset": "util-linux taskset",
                "verification": (
                    "target container cgroup cpusets and host thread masks "
                    "plus upstream/replay masks were verified before and after "
                    "each selected workload"
                ),
                "targets": {
                    target["id"]: target.get("pin_evidence")
                    for target in targets_payload
                },
            }
            if partition is not None
            else {"enabled": False, "mode": "disabled"}
        ),
        "cache": {
            "reuse_enabled": settings.reuse_cache,
            "always_run_targets": ["0waf"],
            "reused_targets": reused_targets,
            "computed_targets": computed_targets,
        },
        "resume": {
            "enabled": settings.resume_run,
            "resumed_targets": resumed_targets,
            "resumed_datasets": resumed_datasets,
        },
    }
    if upstream_check is not None:
        scenario_provenance["upstream_check"] = _sanitize_upstream_check(
            upstream_check
        )
    complete = (
        set(settings.targets) == {item[0] for item in MATRIX_TARGETS}
        and all(dataset in settings.datasets for dataset in REPLAY_DATASETS)
        and "synthetic" in settings.datasets
        and settings.limit is None
    )
    summary: dict[str, Any] = {
        "schema_version": MATRIX_SCHEMA_VERSION,
        "kind": MATRIX_KIND,
        "complete": complete,
        "status": "complete" if complete else "partial",
        "site_importable": complete,
        "run_id": settings.run_id,
        "date": date,
        "generated_at": generated_at,
        "environment": dict(environment),
        "targets": targets_payload,
        **({"ruleset": rules_meta} if rules_meta is not None else {}),
        "datasets": datasets_payload,
        **(
            {"synthetic": synthetic_payload}
            if synthetic_payload is not None
            else {}
        ),
        **(
            {"sampling": {"limit": settings.limit}}
            if settings.limit is not None
            else {}
        ),
        "provenance": {
            "tool": "waf-bench unified matrix runner",
            "tool_version": "0.1.0",
            "command": list(command) if command is not None else [],
            "inputs": provenance_inputs,
            "scenario": scenario_provenance,
        },
        "hashes": {
            "datasets": dataset_hashes,
            "raw_results": raw_hashes,
            **(
                {"ruleset": rules_meta["sha256"]}
                if rules_meta is not None and rules_meta.get("sha256")
                else {}
            ),
        },
    }
    return _sanitize_local_paths(summary)


def _is_positive_int(value: Any) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value > 0
    )


def _validate_target_process_model(
    target: Mapping[str, Any],
    label: str,
    errors: list[str],
) -> None:
    target_id = str(target.get("id") or "")
    process_model = target.get("process_model")
    if process_model is not None and process_model not in {
        PROCESS_MODEL_NGINX,
        PROCESS_MODEL_SINGLE_GO,
    }:
        errors.append(
            f"{label}.process_model must be one of "
            f"{PROCESS_MODEL_NGINX}, {PROCESS_MODEL_SINGLE_GO}"
        )
        return
    if target_id == "secvec":
        if process_model == PROCESS_MODEL_SINGLE_GO:
            if "worker_processes" in target:
                errors.append(
                    f"{label}.worker_processes must be omitted for SecVec"
                )
        elif not _is_positive_int(target.get("worker_processes")):
            errors.append(f"{label}.worker_processes must be positive")
    else:
        if process_model == PROCESS_MODEL_SINGLE_GO:
            errors.append(
                f"{label}.process_model is invalid for {target_id}"
            )
        if not _is_positive_int(target.get("worker_processes")):
            errors.append(f"{label}.worker_processes must be positive")


def _validate_matrix_synthetic_workers(
    synthetic: Mapping[str, Any],
    target_ids: list[str],
    process_models: Mapping[str, str | None],
    errors: list[str],
    label: str,
) -> None:
    workers = synthetic.get("worker_processes")
    if not isinstance(workers, dict):
        errors.append(f"{label}.worker_processes must be an object")
        return
    secvec_single = (
        process_models.get("secvec") == PROCESS_MODEL_SINGLE_GO
    )
    for target_id in target_ids:
        if secvec_single and target_id == "secvec":
            continue
        if not _is_positive_int(workers.get(target_id)):
            errors.append(
                f"{label}.worker_processes.{target_id} must be positive"
            )
    if secvec_single and "secvec" in workers:
        errors.append(
            f"{label}.worker_processes.secvec must be omitted for "
            "single-process SecVec"
        )


def _validate_matrix_synthetic_limitations(
    limitations: Any,
    target_ids: list[str],
    errors: list[str],
    label: str,
) -> None:
    if limitations is None:
        return
    if not isinstance(limitations, dict):
        errors.append(f"{label}.limitations must be an object")
        return
    for target_id, item in limitations.items():
        item_label = f"{label}.limitations.{target_id}"
        if target_id not in target_ids:
            errors.append(f"{item_label} refers to an unknown target")
        if not isinstance(item, dict):
            errors.append(f"{item_label} must be an object")
            continue
        limits = item.get("detection_limits")
        if not isinstance(limits, dict) or not all(
            _is_positive_int(value) for value in limits.values()
        ):
            errors.append(
                f"{item_label}.detection_limits must map names to positive integers"
            )
        scenarios = item.get("scenarios")
        if scenarios is not None:
            if not isinstance(scenarios, dict):
                errors.append(f"{item_label}.scenarios must be an object")
            else:
                for scenario, detail in scenarios.items():
                    if scenario not in SCENARIO_NAMES:
                        errors.append(
                            f"{item_label}.scenarios.{scenario} is unknown"
                        )
                        continue
                    if (
                        not isinstance(detail, dict)
                        or detail.get("inspection")
                        not in {"complete", "incomplete"}
                    ):
                        errors.append(
                            f"{item_label}.scenarios.{scenario}.inspection "
                            "must be complete or incomplete"
                        )
        notes = item.get("notes")
        if notes is not None and (
            not isinstance(notes, list)
            or not all(isinstance(note, str) and note.strip() for note in notes)
        ):
            errors.append(
                f"{item_label}.notes must be an array of non-empty strings"
            )


def _validate_matrix_synthetic_inspection(
    inspection: Any,
    target_ids: list[str],
    errors: list[str],
    label: str,
) -> None:
    if inspection is None:
        return
    if not isinstance(inspection, dict):
        errors.append(f"{label}.inspection must be an object")
        return
    for target_id, scenarios in inspection.items():
        target_label = f"{label}.inspection.{target_id}"
        if target_id not in target_ids:
            errors.append(f"{target_label} refers to an unknown target")
        if not isinstance(scenarios, dict):
            errors.append(f"{target_label} must be an object")
            continue
        for scenario, detail in scenarios.items():
            scenario_label = f"{target_label}.{scenario}"
            if scenario not in SCENARIO_NAMES:
                errors.append(f"{scenario_label} is unknown")
                continue
            if not isinstance(detail, dict):
                errors.append(f"{scenario_label} must be an object")
                continue
            if detail.get("status") not in {"complete", "incomplete"}:
                errors.append(
                    f"{scenario_label}.status must be complete or incomplete"
                )
            for key in (
                "window_bytes",
                "overlap_bytes",
                "stream_limit_bytes",
                "body_bytes",
                "windows",
                "scanned_bytes",
            ):
                if key in detail and not _is_positive_int(detail[key]):
                    errors.append(
                        f"{scenario_label}.{key} must be a positive integer"
                    )
            if "mode" in detail and (
                not isinstance(detail["mode"], str) or not detail["mode"].strip()
            ):
                errors.append(f"{scenario_label}.mode must be a non-empty string")
            if "note" in detail and (
                not isinstance(detail["note"], str) or not detail["note"].strip()
            ):
                errors.append(f"{scenario_label}.note must be a non-empty string")


def validate_matrix_report(summary: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(summary, dict):
        return ["summary must be a JSON object"]
    if summary.get("kind") != MATRIX_KIND:
        errors.append(f"kind must be {MATRIX_KIND!r}")
    if summary.get("schema_version") != MATRIX_SCHEMA_VERSION:
        errors.append(f"schema_version must be {MATRIX_SCHEMA_VERSION}")
    targets = summary.get("targets")
    target_ids: list[str] = []
    if not isinstance(targets, list) or not targets:
        errors.append("targets must be a non-empty array")
    else:
        seen: set[str] = set()
        for index, target in enumerate(targets):
            label = f"targets[{index}]"
            if not isinstance(target, dict):
                errors.append(f"{label} must be an object")
                continue
            target_id = target.get("id")
            if not isinstance(target_id, str) or not target_id:
                errors.append(f"{label}.id is missing")
                continue
            if target_id in seen:
                errors.append(f"{label}.id duplicates {target_id}")
            seen.add(target_id)
            target_ids.append(target_id)
            for key in ("version", "digest"):
                if not isinstance(target.get(key), str) or not target.get(key):
                    errors.append(f"{label}.{key} is missing")
            _validate_target_process_model(target, label, errors)
    datasets = summary.get("datasets")
    required_metrics = set(REQUIRED_METRICS)
    raw_expected: dict[str, str] = {}
    dataset_shas: set[str] = set()
    if not isinstance(datasets, list):
        errors.append("datasets must be an array")
    elif not datasets and not (
        isinstance(summary.get("synthetic"), dict)
        and not summary.get("complete")
    ):
        errors.append("datasets must be a non-empty array")
    else:
        seen_datasets: set[str] = set()
        for index, dataset in enumerate(datasets):
            label = f"datasets[{index}]"
            if not isinstance(dataset, dict):
                errors.append(f"{label} must be an object")
                continue
            dataset_id = dataset.get("id")
            if not isinstance(dataset_id, str) or not dataset_id:
                errors.append(f"{label}.id is missing")
            elif dataset_id in seen_datasets:
                errors.append(f"{label}.id duplicates {dataset_id}")
            else:
                seen_datasets.add(dataset_id)
            sha = dataset.get("sha256")
            if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha):
                dataset_shas.add(sha)
            else:
                errors.append(f"{label}.sha256 must be 64 hex characters")
            results = dataset.get("results")
            if not isinstance(results, dict):
                errors.append(f"{label}.results must be an object")
                continue
            for target_id in target_ids:
                result = results.get(target_id)
                if not isinstance(result, dict):
                    errors.append(
                        f"{label}.results.{target_id} is missing"
                    )
                    continue
                metrics = result.get("metrics")
                if not isinstance(metrics, dict):
                    errors.append(
                        f"{label}.results.{target_id}.metrics is missing"
                    )
                else:
                    for metric_name in required_metrics:
                        metric = metrics.get(metric_name)
                        if (
                            not isinstance(metric, dict)
                            or metric.get("status") != "measured"
                            or metric.get("value") is None
                        ):
                            errors.append(
                                f"{label}.results.{target_id}.metrics."
                                f"{metric_name} is not measured"
                            )
                raw_path = result.get("raw_result")
                raw_sha = result.get("raw_sha256")
                if not isinstance(raw_path, str) or not raw_path:
                    errors.append(
                        f"{label}.results.{target_id}.raw_result is missing"
                    )
                elif not isinstance(raw_sha, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", raw_sha
                ):
                    errors.append(
                        f"{label}.results.{target_id}.raw_sha256 is invalid"
                    )
                else:
                    raw_expected[raw_path] = raw_sha
    hashes = summary.get("hashes")
    if not isinstance(hashes, dict):
        errors.append("hashes must be an object")
    else:
        listed_datasets = {
            str(item.get("sha256"))
            for item in (hashes.get("datasets") or [])
            if isinstance(item, dict) and item.get("sha256")
        }
        for sha in dataset_shas - listed_datasets:
            errors.append(f"hashes.datasets does not include {sha}")
        listed_raw = {
            str(item.get("path")): str(item.get("sha256"))
            for item in (hashes.get("raw_results") or [])
            if isinstance(item, dict) and item.get("path")
        }
        for path, sha in raw_expected.items():
            if listed_raw.get(path) != sha:
                errors.append(f"hashes.raw_results does not match {path}")

    provenance = summary.get("provenance")
    provenance_scenario = (
        provenance.get("scenario")
        if isinstance(provenance, dict)
        and isinstance(provenance.get("scenario"), dict)
        else {}
    )
    synthetic = summary.get("synthetic")
    if "synthetic" in (provenance_scenario.get("datasets") or []):
        if not isinstance(synthetic, dict):
            errors.append("synthetic results are missing")
        else:
            scenarios = synthetic.get("scenarios")
            if not isinstance(scenarios, dict):
                errors.append("synthetic.scenarios must be an object")
            else:
                for scenario in SCENARIO_NAMES:
                    values = scenarios.get(scenario)
                    if not isinstance(values, dict):
                        errors.append(
                            f"synthetic.scenarios.{scenario} is missing"
                        )
                        continue
                    for target_id in target_ids:
                        item = values.get(target_id)
                        if not isinstance(item, dict) or not isinstance(
                            item.get("requests_per_sec"), (int, float)
                        ):
                            errors.append(
                                f"synthetic.scenarios.{scenario}.{target_id} "
                                "is missing"
                            )
            for key in ("peak_rss_kib", "rawResults"):
                mapping = synthetic.get(key)
                if not isinstance(mapping, dict) or any(
                    target_id not in mapping for target_id in target_ids
                ):
                    errors.append(
                        f"synthetic.{key} must cover every target"
                    )
            process_models = {
                str(target.get("id")): target.get("process_model")
                for target in (targets if isinstance(targets, list) else [])
                if isinstance(target, dict)
            }
            _validate_matrix_synthetic_workers(
                synthetic,
                target_ids,
                process_models,
                errors,
                "synthetic",
            )
            _validate_matrix_synthetic_limitations(
                synthetic.get("limitations"),
                target_ids,
                errors,
                "synthetic",
            )
            _validate_matrix_synthetic_inspection(
                synthetic.get("inspection"),
                target_ids,
                errors,
                "synthetic",
            )

    if not isinstance(provenance, dict):
        errors.append("provenance must be an object")
    else:
        scenario = provenance.get("scenario")
        if not isinstance(scenario, dict):
            errors.append("provenance.scenario must be an object")
        else:
            pinning = scenario.get("cpu_pinning")
            if isinstance(pinning, dict) and pinning.get("enabled"):
                pin_targets = pinning.get("targets")
                if not isinstance(pin_targets, dict):
                    errors.append("cpu_pinning.targets must be an object")
                else:
                    for target_id in target_ids:
                        evidence = pin_targets.get(target_id)
                        if (
                            not isinstance(evidence, dict)
                            or int(evidence.get("check_count") or 0) <= 0
                        ):
                            errors.append(
                                f"cpu_pinning.targets.{target_id} has no verification evidence"
                            )
    if summary.get("complete"):
        expected_targets = {item[1] for item in MATRIX_TARGETS}
        if set(target_ids) != expected_targets:
            errors.append(
                "complete matrix report must contain all six targets"
            )
        if not isinstance(datasets, list) or {
            str(item.get("id")) for item in datasets if isinstance(item, dict)
        } != set(REPLAY_DATASETS):
            errors.append(
                "complete matrix report must contain all four replay datasets"
            )
        if not isinstance(synthetic, dict):
            errors.append(
                "complete matrix report must contain synthetic results"
            )
        if summary.get("sampling") is not None:
            errors.append(
                "complete matrix report must not be sampled"
            )
        ruleset = summary.get("ruleset")
        if not isinstance(ruleset, dict):
            errors.append(
                "complete matrix report must contain ruleset metadata"
            )
        else:
            for key in ("source", "version", "sha256"):
                if not isinstance(ruleset.get(key), str) or not ruleset[key].strip():
                    errors.append(
                        f"complete matrix report ruleset.{key} is missing"
                    )
            if not re.fullmatch(
                r"[0-9a-f]{64}", str(ruleset.get("sha256") or "")
            ):
                errors.append(
                    "complete matrix report ruleset.sha256 is invalid"
                )
    serialized = json.dumps(summary, ensure_ascii=False)
    for forbidden in (str(REPO_ROOT), "/home/"):
        if forbidden in serialized:
            errors.append(
                f"summary contains a local absolute path fragment: {forbidden}"
            )
    return errors


def _is_safe_site_report_path(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    if value.startswith("/") or "\\" in value:
        return False
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value):
        return False
    return all(segment not in ("", ".", "..") for segment in value.split("/"))


def _site_metric_payload(metrics: Any) -> dict[str, Any]:
    if not isinstance(metrics, Mapping):
        return {}
    payload: dict[str, Any] = {}
    for name in REQUIRED_METRICS:
        item = metrics.get(name)
        if isinstance(item, Mapping):
            payload[name] = {
                key: value
                for key, value in item.items()
                if key not in {"containers", "method", "processes"}
            }
        else:
            payload[name] = item
    return payload


def _site_reuse_payload(item: Any) -> dict[str, str] | None:
    if not isinstance(item, Mapping):
        return None
    payload = {
        key: str(item[key])
        for key in ("cache_key", "source_run_id", "source_generated_at")
        if isinstance(item.get(key), str) and str(item[key]).strip()
    }
    return payload or None


def _site_target_role(entry: Mapping[str, Any]) -> str:
    runner_id = str(entry.get("runner_id") or entry.get("id") or "")
    return _SITE_TARGET_ROLES.get(runner_id, "waf")


def build_matrix_site_entry(
    summary: Any,
    summary_sha256: str,
    *,
    report_path: str,
) -> dict[str, Any]:
    errors = validate_matrix_report(summary)
    if errors:
        raise PerfFailure(
            "cannot build a site entry from an invalid matrix report: "
            + "; ".join(errors)
        )
    if not isinstance(summary, dict):
        raise PerfFailure("matrix summary must be an object")
    if not summary.get("complete") or not summary.get("site_importable"):
        raise PerfFailure(
            "cannot build a site entry from an incomplete matrix report"
        )
    if not re.fullmatch(r"[0-9a-f]{64}", summary_sha256.lower()):
        raise ValueError("summary_sha256 must be 64 hex characters")
    if not _is_safe_site_report_path(report_path):
        raise ValueError(
            "report_path must be a safe relative path without dot segments"
        )

    targets: list[dict[str, Any]] = []
    for target in summary["targets"]:
        item: dict[str, Any] = {
            "id": target["id"],
            "name": target.get("product") or target["id"],
            "product": target.get("product") or target["id"],
            "version": target["version"],
            "digest": target["digest"],
            "reused": bool(target.get("reused")),
            "role": _site_target_role(target),
        }
        if isinstance(target.get("process_model"), str):
            item["process_model"] = target["process_model"]
        if target.get("worker_processes") is not None:
            item["worker_processes"] = int(target["worker_processes"])
        if isinstance(target.get("digest_kind"), str) and target["digest_kind"]:
            item["digest_kind"] = target["digest_kind"]
        if target["id"] == "0waf":
            item["local_build"] = not bool(
                re.fullmatch(r"v?\d+\.\d+\.\d+", str(target["version"]))
            )
        if isinstance(target.get("target_cpus"), list):
            item["target_cpus"] = [int(value) for value in target["target_cpus"]]
        reuse = _site_reuse_payload(target.get("reuse"))
        if reuse is not None:
            item["reuse"] = reuse
        targets.append(item)

    environment = summary["environment"]
    environment_payload: dict[str, Any] = {
        key: str(environment[key])
        for key in _SITE_ENVIRONMENT_KEYS
    }
    if isinstance(environment.get("cpu_count"), int):
        environment_payload["cpu_count"] = environment["cpu_count"]
    for key in ("origin", "upstream"):
        if isinstance(environment.get(key), str) and environment[key]:
            environment_payload[key] = environment[key]

    ruleset = summary["ruleset"]
    ruleset_payload: dict[str, Any] = {
        "source": str(ruleset["source"]),
        "version": str(ruleset["version"]),
        "sha256": str(ruleset["sha256"]).lower(),
    }
    if isinstance(ruleset.get("count"), int):
        ruleset_payload["count"] = ruleset["count"]

    dataset_payloads: list[dict[str, Any]] = []
    for dataset in summary["datasets"]:
        results_payload: dict[str, Any] = {}
        for target in summary["targets"]:
            site_id = str(target["id"])
            result = dataset["results"][site_id]
            result_item: dict[str, Any] = {
                "metrics": _site_metric_payload(result["metrics"]),
                "reused": bool(result.get("reused")),
            }
            if isinstance(result.get("corpus"), Mapping):
                result_item["corpus"] = dict(result["corpus"])
            if isinstance(result.get("raw_result"), str):
                result_item["raw_result"] = result["raw_result"]
            if isinstance(result.get("raw_sha256"), str):
                result_item["raw_sha256"] = result["raw_sha256"]
            reuse = _site_reuse_payload(result.get("reuse"))
            if reuse is not None:
                result_item["reuse"] = reuse
            results_payload[site_id] = result_item
        dataset_item: dict[str, Any] = {
            "id": dataset["id"],
            "name": dataset["name"],
            "version": dataset["version"],
            "source": dataset["source"],
            "samples": int(dataset["samples"]),
            "black": int(dataset["black"]),
            "white": int(dataset["white"]),
            "sha256": dataset["sha256"],
            "results": results_payload,
        }
        if isinstance(dataset.get("revision"), str) and dataset["revision"]:
            dataset_item["revision"] = dataset["revision"]
        dataset_payloads.append(dataset_item)

    raw_synthetic = summary["synthetic"]
    synthetic_body: dict[str, Any] = {
        "runId": raw_synthetic["runId"],
        "date": raw_synthetic["date"],
        "command": raw_synthetic["command"],
        "concurrency": int(raw_synthetic["concurrency"]),
        "warmup": raw_synthetic["warmup"],
        "duration": raw_synthetic["duration"],
        "scenarios": raw_synthetic["scenarios"],
        "peak_rss_kib": raw_synthetic["peak_rss_kib"],
        "rawResults": raw_synthetic["rawResults"],
        "reused": raw_synthetic["reused"],
    }
    if isinstance(raw_synthetic.get("worker_processes"), Mapping):
        synthetic_body["worker_processes"] = dict(
            raw_synthetic["worker_processes"]
        )
    if isinstance(raw_synthetic.get("limitations"), Mapping):
        synthetic_body["limitations"] = dict(
            raw_synthetic["limitations"]
        )
    if isinstance(raw_synthetic.get("inspection"), Mapping):
        synthetic_body["inspection"] = dict(
            raw_synthetic["inspection"]
        )
    if isinstance(raw_synthetic.get("timeout"), str):
        synthetic_body["timeout"] = raw_synthetic["timeout"]
    if isinstance(raw_synthetic.get("notes"), list):
        synthetic_body["notes"] = raw_synthetic["notes"]
    synthetic_body["sha256"] = canonical_json_sha256(synthetic_body)

    provenance = summary["provenance"]
    scenario = provenance.get("scenario") or {}
    pinning = scenario.get("cpu_pinning") or {}
    cache = scenario.get("cache") or {}
    provenance_payload: dict[str, Any] = {
        "command": list(provenance.get("command") or []),
    }
    for source_key, target_key in (
        ("blazehttp", "blazehttp_concurrency"),
        ("external_test_sets", "external_concurrency"),
        ("synthetic", "synthetic_concurrency"),
    ):
        section = scenario.get(source_key)
        if isinstance(section, dict) and isinstance(
            section.get("concurrency"), int
        ):
            provenance_payload[target_key] = section["concurrency"]
    if isinstance(scenario.get("nginx_workers"), int):
        provenance_payload["nginx_workers"] = scenario["nginx_workers"]
    if isinstance(scenario.get("target_process_models"), Mapping):
        provenance_payload["target_process_models"] = dict(
            scenario["target_process_models"]
        )
    if isinstance(pinning, dict):
        pin_payload: dict[str, Any] = {
            "enabled": bool(pinning.get("enabled")),
        }
        if pinning.get("enabled"):
            if isinstance(pinning.get("target_physical_cores"), int):
                pin_payload["target_physical_cores"] = pinning[
                    "target_physical_cores"
                ]
            pin_payload["target_cpus"] = [
                int(value) for value in (pinning.get("target_cpus") or [])
            ]
            pin_payload["client_cpus"] = [
                int(value) for value in (pinning.get("client_cpus") or [])
            ]
        provenance_payload["cpu_pinning"] = pin_payload
    if isinstance(cache, dict):
        provenance_payload["cache"] = {
            "reuse_enabled": bool(cache.get("reuse_enabled")),
            "always_run_targets": list(cache.get("always_run_targets") or []),
            "reused_targets": list(cache.get("reused_targets") or []),
            "computed_targets": list(cache.get("computed_targets") or []),
        }

    entry = {
        "kind": MATRIX_KIND,
        "schema_version": MATRIX_SCHEMA_VERSION,
        "id": str(summary["run_id"]),
        "date": str(summary["date"]),
        "generated_at": str(summary.get("generated_at") or ""),
        "reportPath": report_path,
        "sha256": summary_sha256.lower(),
        "complete": True,
        "status": "complete",
        "ruleset": ruleset_payload,
        "environment": environment_payload,
        "targets": targets,
        "datasets": dataset_payloads,
        "synthetic": synthetic_body,
        "provenance": provenance_payload,
    }
    errors = validate_matrix_site_index([entry])
    if errors:
        raise ValueError(
            "generated matrix site entry failed validation: "
            + "; ".join(errors)
        )
    return entry


def validate_matrix_site_index(data: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(data, list):
        return ["reports root value must be an array"]
    seen_ids: set[str] = set()
    for index, entry in enumerate(data):
        label = f"reports[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{label} must be an object")
            continue
        report_id = entry.get("id")
        if not isinstance(report_id, str) or not report_id.strip():
            errors.append(f"{label}.id is missing")
        elif report_id.strip() in seen_ids:
            errors.append(f"{label}.id duplicates {report_id!r}")
        else:
            seen_ids.add(report_id.strip())
        if not isinstance(entry.get("date"), str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}", str(entry.get("date") or "")
        ):
            errors.append(f"{label}.date must be YYYY-MM-DD")
        if not isinstance(entry.get("generated_at"), str) or not entry["generated_at"]:
            errors.append(f"{label}.generated_at is missing")
        if not _is_safe_site_report_path(entry.get("reportPath")) and not isinstance(
            entry.get("reportUrl"), str
        ):
            errors.append(
                f"{label} must contain a safe reportPath or reportUrl"
            )
        if not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256") or "")):
            errors.append(f"{label}.sha256 is invalid")
        if entry.get("kind") != MATRIX_KIND:
            errors.append(f"{label}.kind must be {MATRIX_KIND!r}")
        if entry.get("schema_version") != MATRIX_SCHEMA_VERSION:
            errors.append(
                f"{label}.schema_version must be {MATRIX_SCHEMA_VERSION}"
            )
        if entry.get("complete") is not True or entry.get("status") != "complete":
            errors.append(f"{label} must be a complete matrix report")
        ruleset = entry.get("ruleset")
        if not isinstance(ruleset, dict):
            errors.append(f"{label}.ruleset must be an object")
        else:
            for key in ("source", "version"):
                if not isinstance(ruleset.get(key), str) or not ruleset[key].strip():
                    errors.append(f"{label}.ruleset.{key} is missing")
            if not re.fullmatch(
                r"[0-9a-f]{64}", str(ruleset.get("sha256") or "")
            ):
                errors.append(f"{label}.ruleset.sha256 is invalid")
        environment = entry.get("environment")
        if not isinstance(environment, dict):
            errors.append(f"{label}.environment must be an object")
        else:
            for key in _SITE_ENVIRONMENT_KEYS:
                if not isinstance(environment.get(key), str) or not environment[key].strip():
                    errors.append(f"{label}.environment.{key} is missing")
        targets = entry.get("targets")
        target_ids: list[str] = []
        if not isinstance(targets, list) or len(targets) != len(_SITE_TARGET_ORDER):
            errors.append(
                f"{label}.targets must contain all six matrix targets"
            )
        if isinstance(targets, list):
            seen_targets: set[str] = set()
            for target_index, target in enumerate(targets):
                target_label = f"{label}.targets[{target_index}]"
                if not isinstance(target, dict):
                    errors.append(f"{target_label} must be an object")
                    continue
                target_id = target.get("id")
                if target_id not in _SITE_TARGET_ORDER:
                    errors.append(f"{target_label}.id is invalid")
                    continue
                if target_id in seen_targets:
                    errors.append(f"{target_label}.id is duplicated")
                seen_targets.add(target_id)
                target_ids.append(target_id)
                for key in ("name", "product", "version", "digest"):
                    if not isinstance(target.get(key), str) or not target[key].strip():
                        errors.append(f"{target_label}.{key} is missing")
                _validate_target_process_model(target, target_label, errors)
                if not isinstance(target.get("reused"), bool):
                    errors.append(f"{target_label}.reused must be a boolean")
                if target.get("role") not in {
                    "primary",
                    "waf",
                    "reference",
                    "baseline",
                }:
                    errors.append(f"{target_label}.role is invalid")
            if seen_targets != set(_SITE_TARGET_ORDER):
                errors.append(f"{label}.targets is missing a target")
        datasets = entry.get("datasets")
        if not isinstance(datasets, list) or len(datasets) != len(REPLAY_DATASETS):
            errors.append(
                f"{label}.datasets must contain all four replay datasets"
            )
        if isinstance(datasets, list):
            seen_datasets: set[str] = set()
            for dataset_index, dataset in enumerate(datasets):
                dataset_label = f"{label}.datasets[{dataset_index}]"
                if not isinstance(dataset, dict):
                    errors.append(f"{dataset_label} must be an object")
                    continue
                dataset_id = dataset.get("id")
                if dataset_id not in REPLAY_DATASETS:
                    errors.append(f"{dataset_label}.id is invalid")
                elif dataset_id in seen_datasets:
                    errors.append(f"{dataset_label}.id is duplicated")
                else:
                    seen_datasets.add(dataset_id)
                for key in ("name", "version", "source"):
                    if not isinstance(dataset.get(key), str) or not dataset[key].strip():
                        errors.append(f"{dataset_label}.{key} is missing")
                if not re.fullmatch(
                    r"[0-9a-f]{64}", str(dataset.get("sha256") or "")
                ):
                    errors.append(f"{dataset_label}.sha256 is invalid")
                for key in ("samples", "black", "white"):
                    if not isinstance(dataset.get(key), int) or dataset[key] < 0:
                        errors.append(
                            f"{dataset_label}.{key} must be a non-negative int"
                        )
                results = dataset.get("results")
                if not isinstance(results, dict):
                    errors.append(f"{dataset_label}.results must be an object")
                    continue
                for target_id in _SITE_TARGET_ORDER:
                    result = results.get(target_id)
                    result_label = f"{dataset_label}.results.{target_id}"
                    if not isinstance(result, dict):
                        errors.append(f"{result_label} is missing")
                        continue
                    try:
                        _validate_cached_metrics(
                            result.get("metrics"), result_label
                        )
                    except PerfFailure as exc:
                        errors.append(str(exc))
                    if not isinstance(result.get("reused"), bool):
                        errors.append(f"{result_label}.reused must be a boolean")
            if seen_datasets != set(REPLAY_DATASETS):
                errors.append(f"{label}.datasets is missing a dataset")
        synthetic = entry.get("synthetic")
        if not isinstance(synthetic, dict):
            errors.append(f"{label}.synthetic must be an object")
        else:
            scenarios = synthetic.get("scenarios")
            if not isinstance(scenarios, dict):
                errors.append(f"{label}.synthetic.scenarios must be an object")
            else:
                for scenario in SCENARIO_NAMES:
                    values = scenarios.get(scenario)
                    if not isinstance(values, dict):
                        errors.append(
                            f"{label}.synthetic.scenarios.{scenario} is missing"
                        )
                        continue
                    for target_id in _SITE_TARGET_ORDER:
                        item = values.get(target_id)
                        if not isinstance(item, dict) or not isinstance(
                            item.get("requests_per_sec"), (int, float)
                        ):
                            errors.append(
                                f"{label}.synthetic.scenarios.{scenario}.{target_id} is missing"
                            )
            for key in ("peak_rss_kib", "rawResults", "reused"):
                mapping = synthetic.get(key)
                if not isinstance(mapping, dict) or any(
                    target_id not in mapping for target_id in _SITE_TARGET_ORDER
                ):
                    errors.append(
                        f"{label}.synthetic.{key} must cover every target"
                    )
            process_models = {
                str(target.get("id")): target.get("process_model")
                for target in (targets if isinstance(targets, list) else [])
                if isinstance(target, dict)
            }
            _validate_matrix_synthetic_workers(
                synthetic,
                target_ids,
                process_models,
                errors,
                f"{label}.synthetic",
            )
            _validate_matrix_synthetic_limitations(
                synthetic.get("limitations"),
                target_ids,
                errors,
                f"{label}.synthetic",
            )
            _validate_matrix_synthetic_inspection(
                synthetic.get("inspection"),
                target_ids,
                errors,
                f"{label}.synthetic",
            )
            if isinstance(synthetic.get("sha256"), str):
                body = {
                    key: value
                    for key, value in synthetic.items()
                    if key != "sha256"
                }
                if canonical_json_sha256(body) != synthetic["sha256"].lower():
                    errors.append(
                        f"{label}.synthetic.sha256 does not match canonical JSON"
                    )
            else:
                errors.append(f"{label}.synthetic.sha256 is missing")
        serialized = json.dumps(entry, ensure_ascii=False)
        for forbidden in (str(REPO_ROOT), "/home/"):
            if forbidden in serialized:
                errors.append(
                    f"{label} contains a local absolute path fragment: {forbidden}"
                )
    return errors


def validate_matrix_bundle(
    report: Path | str,
    *,
    manifest_path: Path | str | None = None,
) -> dict[str, Any]:
    requested = Path(report).expanduser().resolve()
    if requested.is_dir():
        summary_path = requested / "summary.json"
        bundle_dir = requested
    elif requested.name == "manifest.json":
        summary_path = requested.parent / "summary.json"
        bundle_dir = requested.parent
        if manifest_path is None:
            manifest_path = requested
    else:
        summary_path = requested
        bundle_dir = requested.parent
    report_md_path = bundle_dir / "report.md"
    site_entry_path = bundle_dir / "site-entry.json"
    manifest_file = (
        Path(manifest_path).expanduser().resolve()
        if manifest_path is not None
        else bundle_dir / "manifest.json"
    )
    errors: list[str] = []
    summary: Any = None
    summary_bytes: bytes | None = None
    if not summary_path.is_file():
        errors.append(f"summary.json not found at {summary_path}")
    else:
        try:
            summary_bytes = summary_path.read_bytes()
            summary = json.loads(summary_bytes.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"cannot read matrix summary: {exc}")
    if summary is not None:
        errors.extend(validate_matrix_report(summary))
    if not report_md_path.is_file():
        errors.append(f"report.md not found at {report_md_path}")
    manifest: Any = None
    if not manifest_file.is_file():
        errors.append(f"manifest.json not found at {manifest_file}")
    else:
        try:
            manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot read matrix manifest: {exc}")
    if isinstance(manifest, dict):
        if manifest.get("kind") != MATRIX_MANIFEST_KIND:
            errors.append(f"manifest.kind must be {MATRIX_MANIFEST_KIND!r}")
        if isinstance(summary, dict):
            for key in ("run_id", "date"):
                if manifest.get(key) != summary.get(key):
                    errors.append(f"manifest.{key} does not match summary")
            if bool(manifest.get("complete")) != bool(summary.get("complete")):
                errors.append("manifest.complete does not match summary")
        files = manifest.get("files")
        if not isinstance(files, dict):
            errors.append("manifest.files must be an object")
        else:
            expected_files = [
                ("summary", "summary.json"),
                ("report_md", "report.md"),
            ]
            if site_entry_path.is_file():
                expected_files.append(("site_entry", "site-entry.json"))
            for key, filename in expected_files:
                item = files.get(key)
                if not isinstance(item, dict):
                    errors.append(f"manifest.files.{key} is missing")
                    continue
                if item.get("path") != filename:
                    errors.append(
                        f"manifest.files.{key}.path must be {filename!r}"
                    )
                file_path = bundle_dir / filename
                if not file_path.is_file():
                    errors.append(f"{filename} listed in manifest is missing")
                    continue
                data = file_path.read_bytes()
                if item.get("size_bytes") != len(data):
                    errors.append(
                        f"manifest.files.{key}.size_bytes does not match {filename}"
                    )
                if item.get("sha256") != sha256_bytes(data):
                    errors.append(
                        f"manifest.files.{key}.sha256 does not match {filename}"
                    )
    site_entries: list[dict[str, Any]] | None = None
    if site_entry_path.is_file():
        try:
            loaded = json.loads(site_entry_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot read matrix site-entry.json: {exc}")
            loaded = None
        if loaded is not None:
            errors.extend(validate_matrix_site_index(loaded))
            if isinstance(loaded, list) and len(loaded) == 1 and isinstance(
                loaded[0], dict
            ):
                site_entries = loaded
                entry = loaded[0]
                if isinstance(summary, dict):
                    if entry.get("id") != summary.get("run_id"):
                        errors.append("site-entry id does not match summary")
                    if entry.get("date") != summary.get("date"):
                        errors.append("site-entry date does not match summary")
                    if summary_bytes is not None and entry.get(
                        "sha256"
                    ) != sha256_bytes(summary_bytes):
                        errors.append(
                            "site-entry sha256 does not match summary.json"
                        )
    elif isinstance(summary, dict) and summary.get("complete"):
        errors.append(
            "complete matrix report is missing site-entry.json"
        )
    complete = bool(
        isinstance(summary, dict) and summary.get("complete") and not errors
    )
    return {
        "summary": summary,
        "summary_bytes": summary_bytes,
        "summary_path": summary_path,
        "manifest": manifest,
        "manifest_path": manifest_file if manifest_file.is_file() else None,
        "report_md_path": report_md_path if report_md_path.is_file() else None,
        "site_entry_path": site_entry_path if site_entry_path.is_file() else None,
        "site_entries": site_entries,
        "errors": errors,
        "incomplete": [],
        "complete": complete,
    }


def render_matrix_markdown(summary: Mapping[str, Any]) -> str:
    lines: list[str] = []
    lines.append(
        f"# waf-bench matrix report: {_cell(summary.get('run_id'))}"
    )
    lines.append("")
    lines.append(
        f"- Status: **{_cell(summary.get('status'))}** "
        f"(complete: {_cell(summary.get('complete'))})"
    )
    lines.append(f"- Date: {_cell(summary.get('date'))}")
    lines.append(f"- Generated at: {_cell(summary.get('generated_at'))}")
    lines.append(
        "- Targets: 0waf, SecVec, SafeLine CE, Baota aaWAF, ModSecurity + OWASP CRS, native Nginx."
    )
    lines.append(
        "- Datasets: BlazeHTTP v0.3.0, WCP, SecVec wild payload, GoTestWAF, synthetic GET/POST."
    )
    scenario_config = (
        summary.get("provenance", {}).get("scenario", {})
        if isinstance(summary.get("provenance"), dict)
        else {}
    )
    if isinstance(scenario_config, dict):
        lines.append(
            "- Execution: "
            f"{_cell(scenario_config.get('nginx_workers'))} Nginx-family "
            "worker_processes; SecVec single Go process without a worker "
            "count."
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
        "cpu_count",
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
    lines.append(
        "| Target | Product | Version | Digest | Execution | Reused |"
    )
    lines.append("| --- | --- | --- | --- | ---: | --- |")
    targets = summary.get("targets") or []
    for target in targets:
        if not isinstance(target, dict):
            continue
        process_model = target.get("process_model")
        if process_model == PROCESS_MODEL_SINGLE_GO:
            execution = "single Go process"
        else:
            execution = _cell(target.get("worker_processes"))
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(target.get("id")),
                    _cell(target.get("product")),
                    _cell(target.get("version")),
                    _cell(target.get("digest")),
                    execution,
                    "yes" if target.get("reused") else "no",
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
            f"- Source: {_cell(dataset.get('source'))}; samples: "
            f"{_cell(dataset.get('samples'))} "
            f"({_cell(dataset.get('black'))} black / "
            f"{_cell(dataset.get('white'))} white); sha256: "
            f"{_cell(dataset.get('sha256'))}"
        )
        lines.append("")
        lines.append(
            "| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |")
        results = dataset.get("results") if isinstance(dataset.get("results"), dict) else {}
        for target in targets:
            if not isinstance(target, dict):
                continue
            target_id = str(target.get("id") or "")
            result = results.get(target_id)
            if not isinstance(result, dict):
                lines.append(
                    f"| {_cell(target_id)} | MISSING | MISSING | MISSING | MISSING | MISSING | MISSING | MISSING |"
                )
                continue
            metrics = (
                result.get("metrics")
                if isinstance(result.get("metrics"), dict)
                else {}
            )
            values = [
                _format_metric(metrics.get(metric_name), metric_name)
                for metric_name in REQUIRED_METRICS
            ]
            lines.append(
                f"| {_cell(target_id)} | "
                + " | ".join(_cell(value) for value in values)
                + f" | {'yes' if result.get('reused') else 'no'} |"
            )
        lines.append("")
    synthetic = summary.get("synthetic")
    if isinstance(synthetic, dict):
        lines.append("## Synthetic requests")
        lines.append("")
        lines.append(
            f"- Concurrency: {_cell(synthetic.get('concurrency'))}; "
            f"warmup: {_cell(synthetic.get('warmup'))}; "
            f"duration: {_cell(synthetic.get('duration'))}; "
            f"timeout: {_cell(synthetic.get('timeout'))}"
        )
        lines.append("")
        scenarios = (
            synthetic.get("scenarios")
            if isinstance(synthetic.get("scenarios"), dict)
            else {}
        )
        for scenario in SCENARIO_NAMES:
            values = scenarios.get(scenario)
            if not isinstance(values, dict):
                continue
            lines.append(f"### {scenario}")
            lines.append("")
            lines.append("| Target | RPS | P95 ms | Errors | Status counts |")
            lines.append("| --- | ---: | ---: | ---: | --- |")
            for target in targets:
                if not isinstance(target, dict):
                    continue
                target_id = str(target.get("id") or "")
                item = values.get(target_id)
                if not isinstance(item, dict):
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
                    f"| {_cell(target_id)} | "
                    f"{_cell(item.get('requests_per_sec'))} | "
                    f"{_cell(latency.get('p95'))} | "
                    f"{_cell(item.get('error_count'))} | "
                    f"{_cell(status_text)} |"
                )
            lines.append("")
        lines.append("### Synthetic peak RSS (KiB)")
        lines.append("")
        lines.append("| Target | Peak RSS KiB | Execution |")
        lines.append("| --- | ---: | ---: |")
        peak = (
            synthetic.get("peak_rss_kib")
            if isinstance(synthetic.get("peak_rss_kib"), dict)
            else {}
        )
        for target in targets:
            if not isinstance(target, dict):
                continue
            target_id = str(target.get("id") or "")
            if target.get("process_model") == PROCESS_MODEL_SINGLE_GO:
                execution = "single Go process"
            else:
                execution = _cell(
                    (
                        synthetic.get("worker_processes")
                        if isinstance(synthetic.get("worker_processes"), dict)
                        else {}
                    ).get(target_id)
                )
            lines.append(
                f"| {_cell(target_id)} | {_cell(peak.get(target_id))} | "
                f"{execution} |"
            )
        lines.append("")
        limitations = synthetic.get("limitations")
        if isinstance(limitations, dict) and limitations:
            lines.append("### Synthetic inspection limits")
            lines.append("")
            for target_id, detail in limitations.items():
                if not isinstance(detail, dict):
                    continue
                limits = detail.get("detection_limits")
                if isinstance(limits, dict):
                    lines.append(
                        f"- {_cell(target_id)} limits: "
                        + ", ".join(
                            f"{_cell(key)}={_cell(value)}"
                            for key, value in sorted(limits.items())
                        )
                    )
                scenario_limits = detail.get("scenarios")
                if isinstance(scenario_limits, dict):
                    for scenario, scenario_detail in scenario_limits.items():
                        if not isinstance(scenario_detail, dict):
                            continue
                        if scenario_detail.get("inspection") != "incomplete":
                            continue
                        lines.append(
                            f"- {_cell(target_id)} / {_cell(scenario)}: "
                            "incomplete"
                            + (
                                f" ({_cell(scenario_detail.get('reason'))})"
                                if scenario_detail.get("reason")
                                else ""
                            )
                            + (
                                f" — {_cell(scenario_detail.get('note'))}"
                                if scenario_detail.get("note")
                                else ""
                            )
                        )
            lines.append("")
        inspection = synthetic.get("inspection")
        if isinstance(inspection, dict) and inspection:
            lines.append("### Synthetic inspection coverage")
            lines.append("")
            for target_id, scenarios in inspection.items():
                if not isinstance(scenarios, dict):
                    continue
                for scenario, detail in scenarios.items():
                    if not isinstance(detail, dict):
                        continue
                    fields = [
                        f"{key}={_cell(detail.get(key))}"
                        for key in (
                            "mode",
                            "window_bytes",
                            "overlap_bytes",
                            "stream_limit_bytes",
                            "windows",
                            "scanned_bytes",
                        )
                        if detail.get(key) is not None
                    ]
                    lines.append(
                        f"- {_cell(target_id)} / {_cell(scenario)}: "
                        f"{_cell(detail.get('status'))}"
                        + (": " + ", ".join(fields) if fields else "")
                    )
            lines.append("")
    provenance = (
        summary.get("provenance")
        if isinstance(summary.get("provenance"), dict)
        else {}
    )
    command = provenance.get("command")
    command_text = (
        " ".join(str(item) for item in command)
        if isinstance(command, list)
        else command
    )
    scenario = (
        provenance.get("scenario")
        if isinstance(provenance.get("scenario"), dict)
        else {}
    )
    pinning = (
        scenario.get("cpu_pinning")
        if isinstance(scenario.get("cpu_pinning"), dict)
        else {}
    )
    cache = scenario.get("cache") if isinstance(scenario.get("cache"), dict) else {}
    lines.append("## Provenance and cache")
    lines.append("")
    lines.append(f"- Tool: {_cell(provenance.get('tool'))}")
    lines.append(f"- Command: {_cell(command_text)}")
    if pinning.get("enabled"):
        lines.append(
            f"- CPU pinning: targets "
            f"{_cell(format_cpu_list(pinning.get('target_cpus') or []))} "
            f"({_cell(pinning.get('target_physical_cores'))} physical cores), "
            f"replay/upstream "
            f"{_cell(format_cpu_list(pinning.get('client_cpus') or []))}."
        )
    else:
        lines.append("- CPU pinning: disabled.")
    lines.append(
        f"- Cache reuse: enabled={_cell(cache.get('reuse_enabled'))}; "
        f"reused={_cell(cache.get('reused_targets'))}; "
        f"computed={_cell(cache.get('computed_targets'))}; "
        "0waf is always rerun."
    )
    resume = (
        scenario.get("resume")
        if isinstance(scenario.get("resume"), dict)
        else {}
    )
    if resume.get("enabled"):
        lines.append(
            f"- Same-run resume: targets={_cell(resume.get('resumed_targets'))}; "
            f"datasets={_cell(resume.get('resumed_datasets'))}."
        )
    upstream = (
        scenario.get("upstream_check")
        if isinstance(scenario.get("upstream_check"), dict)
        else {}
    )
    if upstream:
        lines.append(
            f"- Upstream check: status={_cell(upstream.get('status'))}; "
            f"updates={_cell(upstream.get('updates_available'))}."
        )
    lines.append("")
    inputs = provenance.get("inputs") if isinstance(provenance.get("inputs"), list) else []
    if inputs:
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
        lines.append("")
    raw_results = (
        (summary.get("hashes") or {}).get("raw_results")
        if isinstance(summary.get("hashes"), dict)
        else None
    )
    if isinstance(raw_results, list) and raw_results:
        lines.append("| Raw result | SHA-256 |")
        lines.append("| --- | --- |")
        for item in raw_results:
            if isinstance(item, dict):
                lines.append(
                    f"| {_cell(item.get('path'))} | {_cell(item.get('sha256'))} |"
                )
        lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append(
        "- Single-host, same-environment measurements; no SLO or production claim is implied."
    )
    lines.append(
        "- Detection uses conservative full-scope metrics: HTTP 403 is blocked, unresolved requests count as non-blocks."
    )
    lines.append(
        "- Non-0waf targets are reused only when target version/digest, workload hashes, tool hashes, CPU partition, and host environment match exactly."
    )
    lines.append("")
    return "\n".join(lines)


def _write_json(path: Path, payload: Any) -> bytes:
    data = (
        json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    ).encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return data


def write_matrix_bundle(
    summary: Mapping[str, Any],
    output_dir: Path,
    *,
    command: list[str] | None = None,
    report_path: str | None = None,
) -> dict[str, Any]:
    summary = _sanitize_local_paths(dict(summary))
    errors = validate_matrix_report(summary)
    if errors:
        raise PerfFailure(
            "matrix report is invalid: " + "; ".join(errors)
        )
    output_dir = Path(output_dir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_hashes = list((summary.get("hashes") or {}).get("raw_results") or [])
    for item in raw_hashes:
        rel = str(item.get("path") or "")
        expected = str(item.get("sha256") or "")
        path = output_dir / rel
        if not path.is_file():
            raise PerfFailure(f"raw result file is missing: {path}")
        if sha256_file(path) != expected:
            raise PerfFailure(f"raw result SHA-256 mismatch: {path}")
    summary_bytes = _write_json(output_dir / "summary.json", summary)
    report_md = render_matrix_markdown(summary).encode("utf-8")
    (output_dir / "report.md").write_bytes(report_md)
    site_entry_path: Path | None = None
    site_entry_bytes: bytes | None = None
    if summary.get("complete") and summary.get("site_importable"):
        chosen_report_path = (
            report_path
            if report_path is not None
            else f"reports/{summary.get('run_id')}/summary.json"
        )
        entry = build_matrix_site_entry(
            summary,
            sha256_bytes(summary_bytes),
            report_path=chosen_report_path,
        )
        site_entry_path = output_dir / "site-entry.json"
        site_entry_bytes = _write_json(site_entry_path, [entry])
    else:
        stale_site_entry = output_dir / "site-entry.json"
        if stale_site_entry.is_file():
            stale_site_entry.unlink()
    files_payload: dict[str, Any] = {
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
    }
    if site_entry_bytes is not None:
        files_payload["site_entry"] = {
            "path": "site-entry.json",
            "size_bytes": len(site_entry_bytes),
            "sha256": sha256_bytes(site_entry_bytes),
        }
    manifest = {
        "schema_version": MATRIX_SCHEMA_VERSION,
        "kind": MATRIX_MANIFEST_KIND,
        "run_id": summary.get("run_id"),
        "date": summary.get("date"),
        "status": summary.get("status"),
        "complete": bool(summary.get("complete")),
        "files": files_payload,
        "hashes": summary.get("hashes") or {},
        "generator": {
            "tool": "waf-bench unified matrix runner",
            "generated_at": datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "command": list(command) if command is not None else [],
        },
    }
    _write_json(output_dir / "manifest.json", manifest)
    return {
        "output_dir": str(output_dir),
        "summary_path": str(output_dir / "summary.json"),
        "report_md_path": str(output_dir / "report.md"),
        "manifest_path": str(output_dir / "manifest.json"),
        "site_entry_path": str(site_entry_path) if site_entry_path else None,
        "summary": summary,
    }


def run_matrix(
    settings: MatrixSettings,
    *,
    command: list[str] | None = None,
    report_path: str | None = None,
) -> dict[str, Any]:
    settings = normalize_settings(settings)
    assert settings.output_dir is not None
    assert settings.rules_path is None or settings.rules_path.is_file()
    needs_docker = any(
        runner_id != "secvec" for runner_id in settings.targets
    )
    if needs_docker:
        ok, reason = harness.docker_available()
        if not ok:
            raise PerfSkip(f"Docker is unavailable ({reason}); matrix was not run")
    upstream_check_result: dict[str, Any] | None = None
    if settings.check_upstreams:
        upstream_check_result = run_upstream_checks(settings.env)
        check_payload = (
            json.dumps(upstream_check_result, ensure_ascii=False, indent=2)
            + "\n"
        )
        updates = list(upstream_check_result.get("updates_available") or [])
        if updates and not settings.allow_upstream_updates:
            blocked_path = (
                settings.output_dir.parent
                / f"{settings.run_id}.upstream-check.json"
            )
            blocked_path.parent.mkdir(parents=True, exist_ok=True)
            blocked_path.write_text(check_payload, encoding="utf-8")
            raise PerfFailure(
                "upstream updates detected for "
                + ", ".join(updates)
                + f"; inspect {blocked_path} or pass "
                "--allow-upstream-updates after review"
            )
        settings.output_dir.mkdir(parents=True, exist_ok=True)
        upstream_check_path = settings.output_dir / "upstream-check.json"
        upstream_check_path.write_text(check_payload, encoding="utf-8")
        log(
            "upstream check: "
            f"{upstream_check_result.get('status')}"
            + (
                f" (updates: {', '.join(upstream_check_result.get('updates_available') or [])})"
                if upstream_check_result.get("updates_available")
                else ""
            )
        )
    inputs = _prepare_dataset_inputs(settings)
    environment = collect_environment(
        origin=settings.origin,
        upstream=DEFAULT_UPSTREAM_DESCRIPTION,
    )
    harness.require_tools(["go"])
    raw_dir = settings.output_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="waf-bench-matrix-") as temp_name:
        tmp = Path(temp_name)
        build_env = go_build_env(settings.env)
        log("building replay, upstream, and synthetic loadgen binaries")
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
        loadgen_bin: Path | None = None
        loadgen_sha = ""
        if "synthetic" in settings.datasets:
            loadgen_bin = harness.build_go_binary(
                tmp,
                "./loadgen",
                "waf-loadgen",
                log_name="loadgen-build.log",
                env=build_env,
            )
            loadgen_sha = sha256_file(loadgen_bin)
        secvec_build: SecVecBuild | None = None
        if "secvec" in settings.targets:
            secvec_build = build_secvec_server(
                tmp / "secvec-build",
                block_mode=settings.secvec_block_mode,
                max_request_bytes=settings.secvec_max_request_bytes,
                env=settings.env,
            )
        context = SuiteContext(
            work_dir=tmp / "work",
            raw_dir=raw_dir,
            replay_bin=replay_bin,
            upstream_bin=upstream_bin,
            replay_sha256=sha256_file(replay_bin),
            upstream_sha256=sha256_file(upstream_bin),
            loadgen_bin=loadgen_bin,
            loadgen_sha256=loadgen_sha,
        )
        context.work_dir.mkdir(parents=True, exist_ok=True)
        target_results: dict[str, dict[str, Any]] = {}
        for runner_id in settings.targets:
            site_id = RUNNER_TO_SITE[runner_id]
            log(f"==> [{runner_id}] resolving target")
            resolved = resolve_target(
                runner_id,
                settings,
                secvec_build=secvec_build,
            )
            target_context = replace(
                context,
                work_dir=context.work_dir / site_id,
                raw_dir=raw_dir,
            )
            target_context.work_dir.mkdir(parents=True, exist_ok=True)
            target_results[runner_id] = measure_matrix_target(
                resolved,
                settings,
                inputs=inputs,
                context=target_context,
                environment=environment,
            )
        summary = build_matrix_summary(
            settings,
            target_results=target_results,
            dataset_inputs=inputs,
            context=context,
            environment=environment,
            secvec_build=secvec_build,
            command=command,
            upstream_check=upstream_check_result,
        )
        bundle = write_matrix_bundle(
            summary,
            settings.output_dir,
            command=command,
            report_path=report_path,
        )
        log(f"wrote matrix report bundle to {settings.output_dir}")
        return bundle
