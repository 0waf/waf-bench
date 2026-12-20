"""Live four-target BlazeHTTP benchmark and unified report assembly.

The suite starts each target sequentially on the same workstation, verifies
that traffic traverses the WAF to a disposable upstream, replays the full
BlazeHTTP corpus, samples target container memory, and builds a validated
four-target report bundle. Numbers are always taken from real measurements.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import socket
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from . import POLICY_FIXTURE, REPO_ROOT, log, targets
from . import runtime as harness
from .adapters import TARGET_ORDER, ResolveOptions, get_adapter
from .errors import PerfFailure, PerfSkip, UsageError
from .net import allocate_ports as net_allocate_ports
from .proc import run_command
from .report import (
    collect_environment,
    inspect_blazehttp_corpus,
    write_report_bundle,
)

DEFAULT_BLAZEHTTP_VERSION = "v0.3.0"
BLAZEHTTP_SOURCE = "https://github.com/chaitin/blazehttp"
DEFAULT_CONCURRENCY = 64
DEFAULT_RUNS = 1
DEFAULT_WARMUP = 0
DEFAULT_TIMEOUT = "30s"
DEFAULT_NGINX_WORKERS = 8
DEFAULT_ORIGIN = "self-hosted-workstation"
DEFAULT_UPSTREAM_DESCRIPTION = (
    "disposable Go HTTP upstream on loopback/host address (upstream/)"
)
_DEFAULT_FORBIDDEN_PORTS = (8080, 8443, 18080)
_UPSTREAM_MARKER = b"upstream-ok"
_SMOKE_BLOCK_PATH = "/?id=1%27%20or%201=1--"
_MEMORY_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)\s*$")
_MEMORY_UNITS_TO_KIB = {
    "B": 1.0 / 1024.0,
    "K": 1.0,
    "KB": 1000.0 / 1024.0,
    "KIB": 1.0,
    "M": 1024.0,
    "MB": (1000.0**2) / 1024.0,
    "MIB": 1024.0,
    "G": 1024.0**2,
    "GB": (1000.0**3) / 1024.0,
    "GIB": 1024.0**2,
    "T": 1024.0**3,
    "TB": (1000.0**4) / 1024.0,
    "TIB": 1024.0**3,
}


@dataclass
class SuiteSettings:
    corpus_dir: Path
    rules_path: Path
    rules_source: str
    output_dir: Path
    report_path: str | None = None
    run_id: str | None = None
    concurrency: int = DEFAULT_CONCURRENCY
    runs: int = DEFAULT_RUNS
    warmup: int = DEFAULT_WARMUP
    timeout: str = DEFAULT_TIMEOUT
    nginx_workers: int = DEFAULT_NGINX_WORKERS
    origin: str = DEFAULT_ORIGIN
    upstream_description: str = DEFAULT_UPSTREAM_DESCRIPTION
    raw_dir: Path | None = None
    use_cache: bool = False
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))


@dataclass
class TargetMeasurement:
    target_id: str
    resolution: dict[str, Any]
    metrics: dict[str, Any]
    raw_summary: dict[str, Any]
    raw_sha256: str
    rss_containers: list[str]
    worker_processes: int | None = None


@dataclass
class SuiteContext:
    work_dir: Path
    raw_dir: Path
    replay_bin: Path
    upstream_bin: Path
    replay_sha256: str
    upstream_sha256: str
    lan_ip: str | None = None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_memory_kib(text: str) -> float | None:
    """Parse a Docker ``MemUsage`` component such as ``12.3MiB`` into KiB."""

    match = _MEMORY_RE.match(text or "")
    if match is None:
        return None
    value = float(match.group(1))
    unit = match.group(2).upper()
    factor = _MEMORY_UNITS_TO_KIB.get(unit)
    if factor is None or not math.isfinite(value) or value < 0:
        return None
    return value * factor


def local_ipv4() -> str:
    """Return a non-loopback IPv4 address usable by host-network WAFs."""

    candidates: list[str] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        address = sock.getsockname()[0]
        if isinstance(address, str):
            candidates.append(address)
    except OSError:
        pass
    finally:
        sock.close()
    try:
        for address in socket.gethostbyname_ex(socket.gethostname())[2]:
            candidates.append(address)
    except OSError:
        pass
    for candidate in candidates:
        try:
            parsed = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if parsed.version == 4 and not parsed.is_loopback and not parsed.is_unspecified:
            return str(parsed)
    raise PerfFailure(
        "no non-loopback IPv4 address is available for SafeLine/aaWAF upstream"
    )


def pick_free_subnet_prefix(networks: list[str]) -> str:
    """Choose an unused private /24 prefix for the SafeLine compose bridge."""

    parsed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in networks:
        try:
            parsed.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    candidates = (
        [f"172.30.{index}" for index in range(200, 255)]
        + [f"172.31.{index}" for index in range(200, 255)]
        + [f"10.250.{index}" for index in range(1, 255)]
    )
    for prefix in candidates:
        candidate = ipaddress.ip_network(f"{prefix}.0/24")
        if not any(candidate.overlaps(existing) for existing in parsed):
            return prefix
    raise PerfFailure("could not find an unused private /24 for SafeLine")


def docker_network_subnets() -> list[str]:
    listing = run_command(["docker", "network", "ls", "-q"], timeout=20)
    if listing.returncode != 0:
        return []
    subnets: list[str] = []
    for network_id in listing.stdout.split():
        inspect = run_command(["docker", "network", "inspect", network_id], timeout=20)
        if inspect.returncode != 0:
            continue
        try:
            payload = json.loads(inspect.stdout)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, list):
            continue
        for network in payload:
            if not isinstance(network, dict):
                continue
            ipam = network.get("IPAM")
            configs = ipam.get("Config") if isinstance(ipam, dict) else None
            if not isinstance(configs, list):
                continue
            for config in configs:
                if isinstance(config, dict) and isinstance(config.get("Subnet"), str):
                    subnets.append(config["Subnet"])
    return subnets


def allocate_port(
    *,
    bind: str = "0.0.0.0",
    forbidden: tuple[int, ...] = _DEFAULT_FORBIDDEN_PORTS,
) -> int:
    try:
        return net_allocate_ports(
            1,
            bind=bind,
            forbidden=forbidden,
            attempts=100,
        )[0]
    except (OSError, RuntimeError) as exc:
        raise PerfFailure(f"failed to allocate a free port on {bind}: {exc}") from exc


def go_build_env(env: Mapping[str, str]) -> dict[str, str]:
    result = dict(env)
    result["GOWORK"] = "off"
    result["GOFLAGS"] = "-mod=readonly"
    return result


def _median(values: list[float]) -> float:
    if not values:
        raise PerfFailure("no values to aggregate")
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[middle])
    return (float(ordered[middle - 1]) + float(ordered[middle])) / 2.0


def metrics_from_replay(
    replay_summary: Mapping[str, Any],
    *,
    rss_kib: float,
    rss_containers: list[str],
) -> dict[str, Any]:
    """Convert a replay JSON report plus RSS sample into report metrics."""

    runs = replay_summary.get("runs")
    if not isinstance(runs, list) or not runs:
        raise PerfFailure("BlazeHTTP replay report contains no measured runs")
    detections: list[float] = []
    fp_rates: list[float] = []
    accuracies: list[float] = []
    rps_values: list[float] = []
    latency_values: dict[str, list[float]] = {
        "mean": [],
        "p50": [],
        "p95": [],
        "p99": [],
    }
    for run in runs:
        if not isinstance(run, dict):
            continue
        metrics = run.get("metrics")
        full = metrics.get("full") if isinstance(metrics, dict) else None
        conservative = (
            full.get("conservative") if isinstance(full, dict) else None
        )
        if not isinstance(conservative, dict):
            raise PerfFailure("replay run is missing full conservative metrics")
        for key, bucket in (
            ("detection_rate", detections),
            ("fp_rate", fp_rates),
            ("accuracy", accuracies),
        ):
            value = conservative.get(key)
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise PerfFailure(f"replay metric {key} is not numeric")
            numeric = float(value)
            if not math.isfinite(numeric) or not 0.0 <= numeric <= 1.0:
                raise PerfFailure(f"replay metric {key} is out of range: {value}")
            bucket.append(numeric)
        rps = run.get("requests_per_sec")
        if not isinstance(rps, (int, float)) or isinstance(rps, bool):
            raise PerfFailure("replay run is missing requests_per_sec")
        rps_values.append(float(rps))
        latency = run.get("latency_ms")
        if not isinstance(latency, dict):
            raise PerfFailure("replay run is missing latency_ms")
        for key in latency_values:
            value = latency.get(key)
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise PerfFailure(f"replay latency_ms.{key} is not numeric")
            numeric = float(value)
            if not math.isfinite(numeric) or numeric < 0:
                raise PerfFailure(f"replay latency_ms.{key} is invalid: {value}")
            latency_values[key].append(numeric)
    if not rps_values:
        raise PerfFailure("BlazeHTTP replay report contains no valid runs")
    rps_value = _median(rps_values)
    if not math.isfinite(rps_value) or rps_value <= 0:
        raise PerfFailure("BlazeHTTP replay produced no positive RPS value")
    rss_value = float(rss_kib)
    if not math.isfinite(rss_value) or rss_value <= 0:
        raise PerfFailure(
            "no positive container memory sample was collected for the target"
        )
    return {
        "detection": {
            "status": "measured",
            "value": _median(detections),
            "scope": "full",
            "basis": "conservative",
        },
        "false_positive_rate": {
            "status": "measured",
            "value": _median(fp_rates),
            "scope": "full",
            "basis": "conservative",
        },
        "accuracy": {
            "status": "measured",
            "value": _median(accuracies),
            "scope": "full",
            "basis": "conservative",
        },
        "rps": {
            "status": "measured",
            "value": rps_value,
            "scenario": "BlazeHTTP full-corpus keep-alive replay",
        },
        "latency_ms": {
            "status": "measured",
            "value": {key: _median(values) for key, values in latency_values.items()},
            "scenario": "BlazeHTTP full-corpus keep-alive replay",
        },
        "rss_kib": {
            "status": "measured",
            "value": round(rss_value, 3),
            "containers": list(rss_containers),
            "method": (
                "peak sum of docker stats MemUsage sampled during the replay"
            ),
        },
    }


class RssSampler:
    """Sample container memory during a replay and keep the peak total."""

    def __init__(self, containers: list[str], *, interval: float = 1.0) -> None:
        self.containers = [name for name in containers if name]
        self.interval = interval
        self.samples: list[float] = []
        self.errors: list[str] = []
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def sample_once(self) -> None:
        if not self.containers:
            self.errors.append("no container names configured for RSS sampling")
            return
        result = run_command(
            [
                "docker",
                "stats",
                "--no-stream",
                "--format",
                "{{.Name}}\t{{.MemUsage}}",
                *self.containers,
            ],
            timeout=30,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[-200:]
            with self._lock:
                self.errors.append(detail or "docker stats failed")
            return
        total = 0.0
        found = False
        for line in result.stdout.splitlines():
            if "\t" in line:
                name, usage = line.split("\t", 1)
            else:
                parts = line.split(None, 1)
                if len(parts) != 2:
                    continue
                name, usage = parts
            if not name.strip():
                continue
            memory = usage.split("/", 1)[0].strip()
            kib = parse_memory_kib(memory)
            if kib is None:
                continue
            total += kib
            found = True
        if found:
            with self._lock:
                self.samples.append(total)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.sample_once()

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._run,
            name="waf-bench-rss",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=15)
            self._thread = None

    @property
    def peak_kib(self) -> float:
        with self._lock:
            return max(self.samples) if self.samples else 0.0


def wait_for_target_smoke(base_url: str, *, timeout: float = 120.0) -> None:
    """Wait until the WAF forwards benign traffic and blocks a SQLi probe."""

    deadline = time.monotonic() + timeout
    last = "no response"
    while time.monotonic() < deadline:
        try:
            status, body = harness.http_request("GET", base_url + "/", timeout=5.0)
            if status == 200 and _UPSTREAM_MARKER in body:
                blocked, _ = harness.http_request(
                    "GET",
                    base_url + _SMOKE_BLOCK_PATH,
                    timeout=5.0,
                )
                if blocked == 403:
                    return
                last = f"block smoke returned HTTP {blocked} (expected 403)"
            else:
                last = (
                    f"allow smoke returned HTTP {status} without upstream marker"
                )
        except Exception as exc:  # noqa: BLE001 - readiness polling
            last = str(exc)
        time.sleep(0.5)
    raise PerfFailure(
        f"target did not pass allow/block smoke checks within {timeout:.0f}s: {last}"
    )


def select_rss_containers(target_id: str, started: Mapping[str, Any]) -> list[str]:
    containers = [
        str(item)
        for item in (started.get("containers") or [])
        if str(item).strip()
    ]
    if target_id == "safeline":
        return ["safeline-tengine", "safeline-detector"]
    if target_id == "baota-aawaf":
        openresty = [
            name for name in containers if "openresty" in name.lower()
        ]
        return openresty or containers
    return containers


def select_worker_container(target_id: str, started: Mapping[str, Any]) -> str | None:
    containers = [
        str(item)
        for item in (started.get("containers") or [])
        if str(item).strip()
    ]
    if target_id == "safeline":
        return "safeline-tengine"
    if target_id == "baota-aawaf":
        openresty = [
            name for name in containers if "openresty" in name.lower()
        ]
        return openresty[0] if openresty else None
    return containers[0] if containers else None


def count_worker_processes_from_top(output: str) -> int:
    """Count nginx/openresty worker processes in ``docker top`` output."""

    count = 0
    for line in output.splitlines():
        lowered = line.lower()
        if "worker process" in lowered and "shutting down" not in lowered:
            count += 1
    return count


def observe_worker_processes(
    target_id: str,
    started: Mapping[str, Any],
) -> int | None:
    container = select_worker_container(target_id, started)
    if container is None:
        return None
    try:
        result = run_command(
            ["docker", "top", container, "-eo", "pid,ppid,comm,args"],
            timeout=20,
        )
    except Exception as exc:  # noqa: BLE001 - worker count is evidence only
        log(f"[{target_id}] could not inspect worker processes: {exc}")
        return None
    if result.returncode != 0:
        return None
    count = count_worker_processes_from_top(result.stdout)
    return count if count > 0 else None


def build_0waf_pack(
    image_ref: str,
    *,
    rules_path: Path,
    work_dir: Path,
    block_level: str = "low",
) -> Path:
    work_dir.mkdir(parents=True, exist_ok=True)
    policy_path = work_dir / "policy.json"
    meta_path = work_dir / "policy-meta.json"
    pack_path = work_dir / "site_waf.pack"
    harness.perf_tool(
        "prepare_policy.py",
        str(POLICY_FIXTURE),
        str(policy_path),
        str(meta_path),
        block_level,
    )
    result = targets.build_pack_in_image(
        image_ref,
        policy_path=policy_path,
        rules_path=rules_path,
        out_path=pack_path,
        tmp_dir=work_dir,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-600:]
        raise PerfFailure(
            f"wafd pack in {image_ref} failed"
            + (f": {detail}" if detail else "")
        )
    if not pack_path.is_file():
        raise PerfFailure(f"wafd pack did not produce {pack_path.name}")
    return pack_path


def start_disposable_upstream(
    binary: Path,
    *,
    host: str,
    port: int,
    work_dir: Path,
    label: str,
) -> harness.BackgroundProcess:
    stdout_path = work_dir / f"upstream-{label}.out"
    stderr_path = work_dir / f"upstream-{label}.err"
    process = harness.BackgroundProcess(
        [str(binary), "-listen", f"{host}:{port}"],
        stdout_path=stdout_path,
        stderr_path=stderr_path,
    ).start()
    try:
        harness.wait_for_http(
            f"http://{host}:{port}/",
            timeout=20.0,
            alive=process.is_running,
            name=f"disposable upstream on {host}:{port}",
        )
    except Exception:
        process.stop()
        raise
    return process


def _target_options(
    target_id: str,
    settings: SuiteSettings,
    *,
    target_port: int,
    upstream_port: int | None = None,
    ssl_port: int | None = None,
    extra: dict[str, Any] | None = None,
) -> ResolveOptions:
    env = dict(settings.env)
    if target_id == "safeline" and not env.get("WAF_BENCH_SAFELINE_SUBNET_PREFIX"):
        env["WAF_BENCH_SAFELINE_SUBNET_PREFIX"] = pick_free_subnet_prefix(
            docker_network_subnets()
        )
    merged_extra = dict(extra or {})
    merged_extra["nginx_workers"] = settings.nginx_workers
    return ResolveOptions(
        env=env,
        use_cache=settings.use_cache,
        rules_path=settings.rules_path if target_id == "0waf" else None,
        rules_source=settings.rules_source if target_id == "0waf" else "",
        target_port=target_port,
        upstream_port=upstream_port,
        ssl_port=ssl_port,
        extra=merged_extra,
    )


def measure_target(
    target_id: str,
    settings: SuiteSettings,
    context: SuiteContext,
) -> TargetMeasurement:
    """Start one target, run the BlazeHTTP replay, and stop/clean it up."""

    if target_id not in TARGET_ORDER:
        raise UsageError(f"unknown target: {target_id}")
    adapter = get_adapter(target_id)
    target_port = allocate_port(bind="0.0.0.0")
    if target_id in {"safeline", "baota-aawaf"}:
        if context.lan_ip is None:
            context.lan_ip = local_ipv4()
        upstream_host = context.lan_ip
    else:
        upstream_host = "127.0.0.1"
    upstream_port = allocate_port(bind=upstream_host)
    ssl_port = (
        allocate_port(bind="0.0.0.0")
        if target_id == "nginx-modsecurity"
        else None
    )
    extra: dict[str, Any] = {}
    if target_id == "safeline":
        extra["mgt_port"] = allocate_port(bind="0.0.0.0")
    if target_id == "baota-aawaf":
        extra["mysql_port"] = allocate_port(bind="127.0.0.1")
    options = _target_options(
        target_id,
        settings,
        target_port=target_port,
        upstream_port=upstream_port,
        ssl_port=ssl_port,
        extra=extra,
    )
    prepared: dict[str, Any] | None = None
    upstream: harness.BackgroundProcess | None = None
    started: dict[str, Any] | None = None
    cleanup_failed = False
    try:
        log(f"[{target_id}] preparing and resolving target")
        prepared = adapter.prepare(options)
        resolution = prepared.get("resolution")
        if not isinstance(resolution, dict):
            raise PerfFailure(f"[{target_id}] prepare returned no resolution")
        missing = resolution.get("missing_evidence")
        if missing:
            raise PerfFailure(
                f"[{target_id}] resolution is missing required evidence: "
                + ", ".join(str(item) for item in missing)
            )
        if target_id == "0waf":
            image_ref = str((resolution.get("image") or {}).get("ref") or "")
            if not image_ref:
                raise PerfFailure("0waf resolution has no image reference")
            pack_path = build_0waf_pack(
                image_ref,
                rules_path=settings.rules_path,
                work_dir=context.work_dir / "pack-0waf",
            )
            options.extra["pack_path"] = str(pack_path)
        if target_id in {"safeline", "baota-aawaf"}:
            options.extra["site_port"] = target_port
            options.extra["upstream_url"] = (
                f"http://{upstream_host}:{upstream_port}"
            )

        log(
            f"[{target_id}] starting disposable upstream on "
            f"{upstream_host}:{upstream_port}"
        )
        upstream = start_disposable_upstream(
            context.upstream_bin,
            host=upstream_host,
            port=upstream_port,
            work_dir=context.work_dir,
            label=target_id,
        )

        log(
            f"[{target_id}] starting target on port {target_port} "
            f"(management ports: {extra})"
        )
        started = adapter.start(options)
        rss_containers = select_rss_containers(target_id, started)
        if not rss_containers:
            raise PerfFailure(f"[{target_id}] start returned no container names")
        base_url = f"http://127.0.0.1:{target_port}"
        wait_for_target_smoke(base_url)
        worker_processes = observe_worker_processes(target_id, started)
        if worker_processes is not None:
            log(f"[{target_id}] observed {worker_processes} worker processes")
        else:
            log(f"[{target_id}] worker process count unavailable")

        raw_path = context.raw_dir / f"{target_id}.json"
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        sampler = RssSampler(rss_containers)
        sampler.sample_once()
        sampler.start()
        log(
            f"[{target_id}] running BlazeHTTP full-corpus replay "
            f"(concurrency={settings.concurrency}, runs={settings.runs}, "
            f"warmup={settings.warmup}, timeout={settings.timeout})"
        )
        replay_cmd = [
            str(context.replay_bin),
            "--corpus",
            str(settings.corpus_dir),
            "--target",
            f"127.0.0.1:{target_port}",
            "--concurrency",
            str(settings.concurrency),
            "--runs",
            str(settings.runs),
            "--warmup",
            str(settings.warmup),
            "--timeout",
            settings.timeout,
            "--out",
            str(raw_path),
        ]
        try:
            replay_result = run_command(replay_cmd, timeout=7200)
        finally:
            sampler.stop()
            sampler.sample_once()
        if replay_result.returncode != 0:
            detail = (replay_result.stderr or replay_result.stdout).strip()[-600:]
            raise PerfFailure(
                f"[{target_id}] BlazeHTTP replay failed"
                + (f": {detail}" if detail else "")
            )
        if not raw_path.is_file():
            raise PerfFailure(f"[{target_id}] replay did not write its report")
        raw_bytes = raw_path.read_bytes()
        try:
            raw_summary = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PerfFailure(
                f"[{target_id}] replay report is not valid JSON: {exc}"
            ) from exc
        if not isinstance(raw_summary, dict):
            raise PerfFailure(f"[{target_id}] replay report must be an object")
        metrics = metrics_from_replay(
            raw_summary,
            rss_kib=sampler.peak_kib,
            rss_containers=rss_containers,
        )
        log(f"[{target_id}] measurement complete")
        return TargetMeasurement(
            target_id=target_id,
            resolution=resolution,
            metrics=metrics,
            raw_summary=raw_summary,
            raw_sha256=sha256_bytes(raw_bytes),
            rss_containers=rss_containers,
            worker_processes=worker_processes,
        )
    finally:
        if prepared is not None:
            try:
                adapter.cleanup(options)
            except Exception as exc:  # noqa: BLE001 - cleanup best effort
                cleanup_failed = True
                log(f"[{target_id}] cleanup warning: {exc}")
        if upstream is not None:
            try:
                upstream.stop()
            except Exception as exc:  # noqa: BLE001 - cleanup best effort
                cleanup_failed = True
                log(f"[{target_id}] upstream stop warning: {exc}")
        if cleanup_failed and sys.exc_info()[0] is None:
            raise PerfFailure(f"[{target_id}] cleanup did not complete cleanly")


def _corpus_metadata(
    settings: SuiteSettings,
    exclusions: list[str],
) -> dict[str, Any]:
    version = (
        str(settings.env.get("WAF_BENCH_BLAZEHTTP_VERSION", "")).strip()
        or DEFAULT_BLAZEHTTP_VERSION
    )
    revision: str | None = None
    for candidate in (
        settings.corpus_dir.parent / ".commit",
        settings.corpus_dir / ".commit",
    ):
        if candidate.is_file():
            text = candidate.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                revision = text
                break
    try:
        return inspect_blazehttp_corpus(
            settings.corpus_dir,
            version=version,
            source=BLAZEHTTP_SOURCE,
            revision=revision,
            effective_exclusions=exclusions,
        )
    except ValueError as exc:
        raise PerfFailure(f"invalid BlazeHTTP corpus or exclusions: {exc}") from exc


def _sanitized_command(settings: SuiteSettings) -> list[str]:
    return [
        "python3",
        "scripts/bench-four-targets.py",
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


def build_summary_input(
    settings: SuiteSettings,
    context: SuiteContext,
    measurements: dict[str, TargetMeasurement],
    *,
    date: str,
    run_id: str,
) -> dict[str, Any]:
    missing = [name for name in TARGET_ORDER if name not in measurements]
    if missing:
        raise PerfFailure("missing target measurements: " + ", ".join(missing))
    exclusion_sets: set[tuple[str, ...]] = set()
    raw_result_hashes: list[dict[str, str]] = []
    provenance_raw: list[dict[str, Any]] = []
    for target_id in TARGET_ORDER:
        measurement = measurements[target_id]
        corpus_info = measurement.raw_summary.get("corpus")
        effective = (
            corpus_info.get("effective_exclusions")
            if isinstance(corpus_info, dict)
            else None
        )
        exclusions = (
            effective.get("exclusions")
            if isinstance(effective, dict)
            else None
        )
        ids = tuple(
            sorted(
                str(item.get("id"))
                for item in (exclusions or [])
                if isinstance(item, dict) and item.get("id")
            )
        )
        exclusion_sets.add(ids)
        raw_name = f"raw-results/{target_id}.json"
        raw_result_hashes.append(
            {"path": raw_name, "sha256": measurement.raw_sha256}
        )
        provenance_raw.append(
            {
                "kind": "raw_result",
                "name": f"{target_id} BlazeHTTP replay summary",
                "reference": raw_name,
                "sha256": measurement.raw_sha256,
            }
        )
    if len(exclusion_sets) != 1:
        raise PerfFailure(
            "targets reported different effective exclusion sets; "
            "cannot build a consistent dataset scope"
        )
    effective_ids = list(next(iter(exclusion_sets)))
    dataset = _corpus_metadata(settings, effective_ids)
    dataset_sha = str(dataset["sha256"])

    targets_payload = [
        measurements[target_id].resolution for target_id in TARGET_ORDER
    ]
    zero_target = measurements["0waf"].resolution
    zero_rules = zero_target.get("rules") or {}
    rules_sha = str(zero_rules.get("sha256") or "")
    if not rules_sha:
        raise PerfFailure("0waf resolution does not include a rules SHA-256")
    ruleset = {
        "source": str(zero_rules.get("source") or settings.rules_source),
        "version": str(zero_rules.get("version") or ""),
        "sha256": rules_sha.lower(),
        "count": zero_rules.get("count"),
    }
    metrics = {
        target_id: measurements[target_id].metrics
        for target_id in TARGET_ORDER
    }
    environment = collect_environment(
        origin=settings.origin,
        upstream=settings.upstream_description,
    )
    provenance = {
        "tool": "waf-bench four-target live runner",
        "tool_version": "0.1.0",
        "command": _sanitized_command(settings),
        "inputs": [
            {
                "kind": "dataset",
                "name": str(dataset.get("name") or "BlazeHTTP"),
                "source": BLAZEHTTP_SOURCE,
                "sha256": dataset_sha,
            },
            {
                "kind": "rules",
                "name": "external rules catalog",
                "source": settings.rules_source,
                "sha256": rules_sha.lower(),
            },
            {
                "kind": "tool",
                "name": "waf-bench BlazeHTTP replay binary",
                "reference": "go build ./replay",
                "sha256": context.replay_sha256,
            },
            {
                "kind": "tool",
                "name": "waf-bench disposable upstream binary",
                "reference": "go build ./upstream",
                "sha256": context.upstream_sha256,
            },
            *provenance_raw,
        ],
        "scenario": {
            "dataset_version": str(dataset.get("version") or ""),
            "mode": "keepalive_full_corpus",
            "concurrency": settings.concurrency,
            "measured_runs": settings.runs,
            "warmup_runs": settings.warmup,
            "timeout": settings.timeout,
            "nginx_workers": settings.nginx_workers,
            "client_body_buffer_size": "20m",
            "upstream_keepalive": 128,
            "observed_worker_processes": {
                target_id: measurements[target_id].worker_processes
                for target_id in TARGET_ORDER
            },
            "primary_metrics": (
                "BlazeHTTP full scope, conservative basis: HTTP 403 is a WAF "
                "block; unresolved requests count as non-blocks"
            ),
            "effective_scope": (
                "full scope minus raw corpus samples excluded by the replay "
                "tool (missing_body_framing or url_fragment)"
            ),
            "rps_and_latency": (
                "full-corpus keep-alive replay summary (RPS = completed valid "
                "responses / elapsed wall time)"
            ),
            "rss": (
                "peak sum of docker stats MemUsage for the listed WAF "
                "containers sampled at least once per second during replay"
            ),
            "rss_containers": {
                target_id: measurements[target_id].rss_containers
                for target_id in TARGET_ORDER
            },
        },
    }
    hashes = {
        "ruleset": rules_sha.lower(),
        "datasets": [{"name": str(dataset.get("name") or "BlazeHTTP"), "sha256": dataset_sha}],
        "raw_results": raw_result_hashes,
    }
    return {
        "run_id": run_id,
        "date": date,
        "generated_at": datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        "environment": environment,
        "targets": targets_payload,
        "ruleset": ruleset,
        "datasets": [dataset],
        "metrics": metrics,
        "provenance": provenance,
        "hashes": hashes,
    }


def _normalize_settings(settings: SuiteSettings) -> SuiteSettings:
    corpus = Path(settings.corpus_dir).expanduser().resolve()
    if not corpus.is_dir():
        raise UsageError(f"BlazeHTTP corpus directory not found: {corpus}")
    if not any(
        path.is_file() and path.suffix in {".black", ".white"}
        for path in corpus.rglob("*")
    ):
        raise UsageError(f"no .black/.white samples found under: {corpus}")
    rules = Path(settings.rules_path).expanduser().resolve()
    if not rules.is_file():
        raise UsageError(f"external rules catalog not found: {rules}")
    if settings.concurrency <= 0:
        raise UsageError("--concurrency must be positive")
    if settings.runs <= 0:
        raise UsageError("--runs must be positive")
    if settings.warmup < 0:
        raise UsageError("--warmup must be non-negative")
    if settings.nginx_workers <= 0:
        raise UsageError("--nginx-workers must be positive")
    timeout_seconds = harness.parse_duration_seconds(settings.timeout)
    if timeout_seconds is None or timeout_seconds <= 0:
        raise UsageError("--timeout must be a positive seconds or Go duration")
    normalized = harness.normalize_duration(settings.timeout)
    output_dir = Path(settings.output_dir).expanduser().resolve()
    if settings.run_id:
        run_id = settings.run_id.strip()
    else:
        run_id = "four-target-" + datetime.now(timezone.utc).strftime(
            "%Y%m%d-%H%M%S"
        )
    return SuiteSettings(
        corpus_dir=corpus,
        rules_path=rules,
        rules_source=settings.rules_source.strip()
        or f"local:{rules.name}",
        output_dir=output_dir,
        report_path=settings.report_path,
        run_id=run_id,
        concurrency=settings.concurrency,
        runs=settings.runs,
        warmup=settings.warmup,
        timeout=normalized,
        nginx_workers=settings.nginx_workers,
        origin=settings.origin,
        upstream_description=settings.upstream_description,
        raw_dir=(
            Path(settings.raw_dir).expanduser().resolve()
            if settings.raw_dir is not None
            else None
        ),
        use_cache=settings.use_cache,
        env=dict(settings.env),
    )


def run_suite(settings: SuiteSettings) -> dict[str, Any]:
    settings = _normalize_settings(settings)
    run_id = settings.run_id or "four-target-run"
    date = datetime.now(timezone.utc).date().isoformat()
    with tempfile.TemporaryDirectory(prefix="waf-bench-suite-") as tmp_name:
        tmp = Path(tmp_name)
        build_env = go_build_env(settings.env)
        log("building BlazeHTTP replay and disposable upstream binaries")
        replay_bin = harness.build_go_binary(
            tmp,
            "./replay",
            "waf-blazehttp-replay",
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
        raw_dir = settings.raw_dir or (tmp / "raw-results")
        raw_dir.mkdir(parents=True, exist_ok=True)
        context = SuiteContext(
            work_dir=tmp / "work",
            raw_dir=raw_dir,
            replay_bin=replay_bin,
            upstream_bin=upstream_bin,
            replay_sha256=sha256_file(replay_bin),
            upstream_sha256=sha256_file(upstream_bin),
        )
        context.work_dir.mkdir(parents=True, exist_ok=True)
        measurements: dict[str, TargetMeasurement] = {}
        for target_id in TARGET_ORDER:
            measurements[target_id] = measure_target(
                target_id,
                settings,
                context,
            )
        summary_input = build_summary_input(
            settings,
            context,
            measurements,
            date=date,
            run_id=run_id,
        )
        bundle = write_report_bundle(
            summary_input,
            settings.output_dir,
            report_path=settings.report_path,
        )
        if not bundle.get("complete"):
            validation = bundle.get("validation")
            incomplete = (
                getattr(validation, "incomplete", None)
                if validation is not None
                else None
            )
            raise PerfFailure(
                "generated report is not complete"
                + (": " + "; ".join(incomplete) if incomplete else "")
            )
        log(f"wrote complete report bundle to {settings.output_dir}")
        return bundle


def _parse_positive(value: str, name: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise UsageError(f"{name} must be a positive integer") from exc
    if number <= 0:
        raise UsageError(f"{name} must be a positive integer")
    return number


def _parse_nonnegative(value: str, name: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise UsageError(f"{name} must be a non-negative integer") from exc
    if number < 0:
        raise UsageError(f"{name} must be a non-negative integer")
    return number


def build_parser():
    import argparse

    parser = argparse.ArgumentParser(
        prog="scripts/bench-four-targets.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Run a real four-target BlazeHTTP benchmark (0waf, SafeLine CE, "
            "aaWAF, ModSecurity+CRS) and write a validated report bundle. "
            "All four targets must be measured; an incomplete run fails."
        ),
        epilog="""\
Environment overrides use the same variables as scripts/targetctl.py:
  WAF_BENCH_0WAF_IMAGE, WAF_BENCH_RULES, WAF_BENCH_RULES_SOURCE,
  WAF_BENCH_SAFELINE_COMPOSE_URL/PATH, WAF_BENCH_SAFELINE_IMAGE_TAG,
  WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE/IMAGES_PACKAGE,
  WAF_BENCH_MODSECURITY_IMAGE, WAF_CORPUS_DIR.

The run starts only one target at a time, creates its own disposable upstream,
checks benign forwarding (HTTP 200) and SQLi blocking (HTTP 403), replays the
full BlazeHTTP corpus, samples Docker memory usage, and cleans every target up.
No corpus, rules, images, or raw results are committed by this script.
""",
    )
    parser.add_argument(
        "--corpus",
        default=os.environ.get("WAF_CORPUS_DIR", ""),
        help="BlazeHTTP corpus directory (default: WAF_CORPUS_DIR or repo .data/blazehttp/testcases)",
    )
    parser.add_argument(
        "--rules",
        default=os.environ.get("WAF_BENCH_RULES", ""),
        help="external 0waf rules catalog JSON (required; not bundled)",
    )
    parser.add_argument(
        "--rules-source",
        default=os.environ.get("WAF_BENCH_RULES_SOURCE", ""),
        help="human-readable 0waf external rules source label",
    )
    parser.add_argument(
        "--output-dir",
        default="",
        help="report bundle directory (default: reports/<run-id>)",
    )
    parser.add_argument(
        "--report-path",
        default=None,
        help="safe relative reportPath embedded in site-entry.json",
    )
    parser.add_argument("--run-id", default="", help="report run_id")
    parser.add_argument(
        "--concurrency",
        default=str(DEFAULT_CONCURRENCY),
        help=f"client concurrency (default: {DEFAULT_CONCURRENCY})",
    )
    parser.add_argument(
        "--runs",
        default=str(DEFAULT_RUNS),
        help=f"measured full-corpus runs per target (default: {DEFAULT_RUNS})",
    )
    parser.add_argument(
        "--warmup",
        default=str(DEFAULT_WARMUP),
        help=f"warmup runs per target (default: {DEFAULT_WARMUP})",
    )
    parser.add_argument(
        "--timeout",
        default=DEFAULT_TIMEOUT,
        help=f"per-request timeout in seconds or Go duration (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--nginx-workers",
        default=str(DEFAULT_NGINX_WORKERS),
        help=(
            "Nginx/Tengine/OpenResty worker_processes value applied to all "
            f"four targets (default: {DEFAULT_NGINX_WORKERS})"
        ),
    )
    parser.add_argument(
        "--origin",
        default=DEFAULT_ORIGIN,
        help="environment.origin value recorded in the report",
    )
    parser.add_argument(
        "--raw-dir",
        default="",
        help="optional directory to keep raw replay JSON files (outside the repo or under .data/)",
    )
    parser.add_argument(
        "--use-cache",
        action="store_true",
        help="reuse cached SafeLine compose / aaWAF packages without refreshing",
    )
    parser.add_argument(
        "--0waf-image",
        dest="zero_waf_image",
        default="",
        help="override 0waf image (sets WAF_BENCH_0WAF_IMAGE)",
    )
    parser.add_argument(
        "--safeline-image-tag",
        default="",
        help="override SafeLine image tag (sets WAF_BENCH_SAFELINE_IMAGE_TAG)",
    )
    parser.add_argument(
        "--safeline-compose-path",
        default="",
        help="SafeLine local compose file (sets WAF_BENCH_SAFELINE_COMPOSE)",
    )
    parser.add_argument(
        "--aawaf-cloudwaf-package",
        default="",
        help="local aaWAF program package (sets WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE)",
    )
    parser.add_argument(
        "--aawaf-images-package",
        default="",
        help="local aaWAF image package (sets WAF_BENCH_AAWAF_IMAGES_PACKAGE)",
    )
    parser.add_argument(
        "--modsecurity-image",
        default="",
        help="override ModSecurity image (sets WAF_BENCH_MODSECURITY_IMAGE)",
    )
    return parser


def settings_from_args(args: Any) -> SuiteSettings:
    env = dict(os.environ)
    for env_name, value in (
        ("WAF_BENCH_0WAF_IMAGE", args.zero_waf_image),
        ("WAF_BENCH_SAFELINE_IMAGE_TAG", args.safeline_image_tag),
        ("WAF_BENCH_SAFELINE_COMPOSE", args.safeline_compose_path),
        ("WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE", args.aawaf_cloudwaf_package),
        ("WAF_BENCH_AAWAF_IMAGES_PACKAGE", args.aawaf_images_package),
        ("WAF_BENCH_MODSECURITY_IMAGE", args.modsecurity_image),
    ):
        if value:
            env[env_name] = value
    corpus_raw = args.corpus.strip() or str(
        REPO_ROOT / ".data" / "blazehttp" / "testcases"
    )
    rules_raw = args.rules.strip()
    if not rules_raw:
        raise UsageError(
            "external rules catalog is required via --rules or WAF_BENCH_RULES"
        )
    run_id = args.run_id.strip() or None
    output_raw = args.output_dir.strip()
    if output_raw:
        output_dir = Path(output_raw)
    else:
        if run_id is None:
            run_id = "four-target-" + datetime.now(timezone.utc).strftime(
                "%Y%m%d-%H%M%S"
            )
        output_dir = REPO_ROOT / "reports" / run_id
    report_path = args.report_path
    if report_path is None and output_dir.resolve().is_relative_to(REPO_ROOT.resolve()):
        try:
            report_path = (
                output_dir.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
                + "/summary.json"
            )
        except ValueError:
            report_path = None
    return SuiteSettings(
        corpus_dir=Path(corpus_raw),
        rules_path=Path(rules_raw),
        rules_source=args.rules_source.strip(),
        output_dir=output_dir,
        report_path=report_path,
        run_id=run_id,
        concurrency=_parse_positive(args.concurrency, "--concurrency"),
        runs=_parse_positive(args.runs, "--runs"),
        warmup=_parse_nonnegative(args.warmup, "--warmup"),
        timeout=args.timeout.strip(),
        nginx_workers=_parse_positive(args.nginx_workers, "--nginx-workers"),
        origin=args.origin.strip() or DEFAULT_ORIGIN,
        raw_dir=Path(args.raw_dir) if args.raw_dir.strip() else None,
        use_cache=bool(args.use_cache),
        env=env,
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = settings_from_args(args)
        bundle = run_suite(settings)
    except UsageError as exc:
        print(f"scripts/bench-four-targets.py: {exc}", file=sys.stderr)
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
        f"manifest: {bundle['manifest_path']}\n"
        f"report: {bundle['report_md_path']}\n"
        f"site-entry: {bundle.get('site_entry_path')}"
    )
    return 0
