"""Shared synthetic GET/POST workload used by four-target and baseline runs."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .errors import PerfFailure
from .proc import run_command

SCENARIOS: tuple[dict[str, Any], ...] = (
    {
        "name": "benign_get",
        "method": "GET",
        "path": "/",
        "body": None,
        "content_type": None,
        "expected_status": 200,
    },
    {
        "name": "attack_get",
        "method": "GET",
        "path": "/?id=1%27%20or%201=1--",
        "body": None,
        "content_type": None,
        "expected_status": None,
    },
    {
        "name": "body_4k_allow",
        "method": "POST",
        "path": "/",
        "body": "4k",
        "content_type": "application/x-www-form-urlencoded",
        "expected_status": 200,
    },
    {
        "name": "body_64k_allow",
        "method": "POST",
        "path": "/",
        "body": "64k",
        "content_type": "application/x-www-form-urlencoded",
        "expected_status": 200,
    },
    {
        "name": "body_1m_allow",
        "method": "POST",
        "path": "/",
        "body": "1m",
        "content_type": "application/x-www-form-urlencoded",
        "expected_status": 200,
    },
)
SCENARIO_NAMES = tuple(str(item["name"]) for item in SCENARIOS)


def prepare_bodies(directory: Path) -> dict[str, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    sizes = {"4k": 4 * 1024, "64k": 64 * 1024, "1m": 1024 * 1024}
    paths: dict[str, Path] = {}
    prefix = b"field="
    for key, size in sizes.items():
        if size < len(prefix):
            raise PerfFailure(f"synthetic body size too small: {size}")
        payload = prefix + b"a" * (size - len(prefix))
        path = directory / f"body_{key}.bin"
        path.write_bytes(payload)
        os.chmod(path, 0o600)
        paths[key] = path
    return paths


def normalize_result(payload: dict[str, Any]) -> dict[str, Any]:
    latency = payload.get("latency_ms")
    if not isinstance(latency, dict):
        raise PerfFailure("loadgen result is missing latency_ms")
    normalized = {
        "requests_per_sec": payload.get("requests_per_sec"),
        "elapsed_seconds": payload.get("elapsed_seconds"),
        "total_requests": payload.get("total_requests"),
        "completed_requests": payload.get("completed_requests"),
        "error_count": payload.get("error_count"),
        "status_counts": payload.get("status_counts"),
        "latency_ms": {
            key: latency.get(key)
            for key in ("mean", "p50", "p95", "p99")
        },
    }
    if payload.get("attempts_per_sec") is not None:
        normalized["attempts_per_sec"] = payload.get("attempts_per_sec")
    return normalized


def run_loadgen(
    binary: Path,
    *,
    name: str,
    url: str,
    method: str,
    concurrency: int,
    duration: str,
    timeout: str,
    body_path: Path | None = None,
    content_type: str | None = None,
    expected_status: int | None = None,
    expected_errors: int = 0,
) -> dict[str, Any]:
    args: list[Any] = [
        binary,
        "--name",
        name,
        "--url",
        url,
        "--method",
        method,
        "--concurrency",
        str(concurrency),
        "--duration",
        duration,
        "--timeout",
        timeout,
    ]
    if body_path is not None:
        args += ["--body-file", str(body_path)]
    if content_type:
        args += ["--header", f"Content-Type: {content_type}"]
    result = run_command(args, timeout=240)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-800:]
        raise PerfFailure(
            f"loadgen failed for {name} (exit {result.returncode})"
            + (f": {detail}" if detail else "")
        )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise PerfFailure(f"loadgen returned invalid JSON for {name}: {exc}") from exc
    if not isinstance(payload, dict):
        raise PerfFailure(f"loadgen returned a non-object for {name}")
    error_count = payload.get("error_count")
    if not isinstance(error_count, int) or error_count != expected_errors:
        raise PerfFailure(
            f"loadgen {name} reported error_count={error_count!r}, "
            f"expected {expected_errors}"
        )
    if expected_status is not None:
        status_counts = payload.get("status_counts")
        if not isinstance(status_counts, dict):
            raise PerfFailure(f"loadgen {name} returned no status_counts")
        expected_key = str(expected_status)
        unexpected = {
            code: count
            for code, count in status_counts.items()
            if str(code) != expected_key and count
        }
        if expected_key not in status_counts or unexpected:
            raise PerfFailure(
                f"loadgen {name} expected only HTTP {expected_status}, "
                f"got {status_counts}"
            )
    return payload


def run_scenarios(
    loadgen: Path,
    *,
    base_url: str,
    work_dir: Path,
    sampler: Any,
    concurrency: int,
    warmup: str,
    duration: str,
    timeout: str,
    attack_status: int,
    worker_processes: int | None = None,
) -> dict[str, Any]:
    bodies = prepare_bodies(work_dir / "bodies")
    results: dict[str, Any] = {}
    sampler.sample_once()
    sampler.start()
    try:
        run_loadgen(
            loadgen,
            name="warmup_benign_get",
            url=base_url + "/",
            method="GET",
            concurrency=concurrency,
            duration=warmup,
            timeout=timeout,
            expected_status=200,
        )
        for scenario in SCENARIOS:
            name = str(scenario["name"])
            expected = scenario["expected_status"]
            if expected is None:
                expected = attack_status
            body_key = scenario["body"]
            results[name] = normalize_result(
                run_loadgen(
                    loadgen,
                    name=name,
                    url=base_url + str(scenario["path"]),
                    method=str(scenario["method"]),
                    concurrency=concurrency,
                    duration=duration,
                    timeout=timeout,
                    body_path=bodies.get(str(body_key)) if body_key else None,
                    content_type=scenario["content_type"],
                    expected_status=int(expected),
                )
            )
    finally:
        sampler.stop()
        sampler.sample_once()
    peak = float(sampler.peak_kib)
    if peak <= 0:
        raise PerfFailure("synthetic run produced no positive container RSS sample")
    result: dict[str, Any] = {
        "scenarios": results,
        "peak_rss_kib": round(peak, 3),
    }
    if worker_processes is not None:
        result["worker_processes"] = int(worker_processes)
    return result


def _js_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        return json.dumps(value, allow_nan=False)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    raise TypeError(f"cannot canonicalize scalar {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Serialize JSON like the site's canonicalJson helper."""

    if isinstance(value, list):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(
                f"{_js_scalar(key)}:{canonical_json(value[key])}"
                for key in sorted(value.keys())
            )
            + "}"
        )
    return _js_scalar(value)


def canonical_json_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()
