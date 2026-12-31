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
from .adapters import TARGET_ORDER, TARGET_TO_SITE, ResolveOptions, get_adapter
from .corpus_pack import (
    CorpusPackError,
    read_corpus_pack_header,
    verify_corpus_pack,
)
from .cpu_pinning import (
    affinity_command,
    format_cpu_list,
    pin_target_containers,
    run_affinity_command,
    verify_containers_affinity,
    wait_for_pid_affinity,
)
from .errors import PerfFailure, PerfSkip, UsageError
from .net import allocate_ports as net_allocate_ports
from .proc import run_command
from .report import (
    collect_environment,
    inspect_blazehttp_corpus,
    inspect_external_corpus,
    write_report_bundle,
)
from .synthetic import (
    SCENARIO_NAMES,
    canonical_json_sha256,
    run_scenarios as run_synthetic_scenarios,
)

DEFAULT_BLAZEHTTP_VERSION = "v0.3.0"
BLAZEHTTP_SOURCE = "https://github.com/chaitin/blazehttp"
DEFAULT_CONCURRENCY = 64
DEFAULT_RUNS = 1
DEFAULT_WARMUP = 0
DEFAULT_TIMEOUT = "30s"
DEFAULT_NGINX_WORKERS = 12
DEFAULT_SYNTHETIC_CONCURRENCY = 64
DEFAULT_SYNTHETIC_WARMUP = "2s"
DEFAULT_SYNTHETIC_DURATION = "10s"
DEFAULT_SYNTHETIC_TIMEOUT = "60s"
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
_EXTRA_CORPUS_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_RESERVED_EXTRA_CORPUS_NAMES = frozenset({"synthetic"})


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
    synthetic: bool = True
    synthetic_concurrency: int = DEFAULT_SYNTHETIC_CONCURRENCY
    synthetic_warmup: str = DEFAULT_SYNTHETIC_WARMUP
    synthetic_duration: str = DEFAULT_SYNTHETIC_DURATION
    synthetic_timeout: str = DEFAULT_SYNTHETIC_TIMEOUT
    origin: str = DEFAULT_ORIGIN
    upstream_description: str = DEFAULT_UPSTREAM_DESCRIPTION
    raw_dir: Path | None = None
    use_cache: bool = False
    extra_corpora: tuple[tuple[str, Path], ...] = ()
    extra_limit: int | None = None
    target_cpus: tuple[int, ...] = ()
    client_cpus: tuple[int, ...] = ()
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))


@dataclass
class ExtraMeasurement:
    name: str
    metrics: dict[str, Any]
    raw_summary: dict[str, Any]
    raw_sha256: str


@dataclass
class TargetMeasurement:
    target_id: str
    resolution: dict[str, Any]
    metrics: dict[str, Any]
    raw_summary: dict[str, Any]
    raw_sha256: str
    rss_containers: list[str]
    worker_processes: int | None = None
    synthetic: dict[str, Any] | None = None
    synthetic_peak_rss_kib: float | None = None
    synthetic_sha256: str = ""
    extra_measurements: dict[str, ExtraMeasurement] = field(default_factory=dict)


@dataclass
class SuiteContext:
    work_dir: Path
    raw_dir: Path
    replay_bin: Path
    upstream_bin: Path
    replay_sha256: str
    upstream_sha256: str
    loadgen_bin: Path | None = None
    loadgen_sha256: str = ""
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
    bind: str = "127.0.0.1",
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
    result["GOFLAGS"] = "-mod=readonly -buildvcs=false"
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
    rss_pids: list[int] | None = None,
    scenario_label: str = "BlazeHTTP full-corpus keep-alive replay",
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
            "no positive target memory sample was collected"
        )
    rss_metric: dict[str, Any] = {
        "status": "measured",
        "value": round(rss_value, 3),
        "containers": list(rss_containers),
    }
    if rss_pids:
        rss_metric["processes"] = [int(pid) for pid in rss_pids]
        rss_metric["method"] = (
            "peak VmRSS sum sampled from /proc/<pid>/status during the replay"
        )
    else:
        rss_metric["method"] = (
            "peak sum of docker stats MemUsage sampled during the replay"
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
            "scenario": scenario_label,
        },
        "latency_ms": {
            "status": "measured",
            "value": {key: _median(values) for key, values in latency_values.items()},
            "scenario": scenario_label,
        },
        "rss_kib": rss_metric,
    }


def _scenario_label(dataset_name: str, *, full: bool) -> str:
    qualifier = "full-corpus" if full else "sampled"
    return f"{dataset_name} {qualifier} keep-alive replay"


def parse_proc_status_rss_kib(text: str) -> float | None:
    for line in text.splitlines():
        if not line.startswith("VmRSS:"):
            continue
        parts = line.split()
        if len(parts) < 3 or parts[2] != "kB":
            return None
        try:
            value = float(parts[1])
        except ValueError:
            return None
        return value if math.isfinite(value) and value >= 0 else None
    return None


def read_process_rss_kib(pid: int) -> float | None:
    try:
        text = Path(f"/proc/{int(pid)}/status").read_text(
            encoding="utf-8", errors="replace"
        )
    except OSError:
        return None
    return parse_proc_status_rss_kib(text)


class RssSampler:
    """Sample container or process memory during a replay and keep the peak."""

    def __init__(
        self,
        containers: list[str],
        *,
        pids: list[int] | None = None,
        interval: float = 1.0,
    ) -> None:
        self.containers = [name for name in containers if name]
        self.pids = [int(pid) for pid in (pids or []) if int(pid) > 0]
        self.interval = interval
        self.samples: list[float] = []
        self.errors: list[str] = []
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def sample_once(self) -> None:
        if not self.containers and not self.pids:
            with self._lock:
                self.errors.append(
                    "no container names or process IDs configured for RSS sampling"
                )
            return
        total = 0.0
        found = False
        if self.containers:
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
            else:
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
        for pid in self.pids:
            kib = read_process_rss_kib(pid)
            if kib is None:
                with self._lock:
                    self.errors.append(
                        f"could not read VmRSS for process {pid}"
                    )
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
    cpus: tuple[int, ...] = (),
) -> harness.BackgroundProcess:
    stdout_path = work_dir / f"upstream-{label}.out"
    stderr_path = work_dir / f"upstream-{label}.err"
    command = [
        str(binary),
        "-listen",
        f"{host}:{port}",
        "-idle-timeout",
        "5m",
    ]
    if cpus:
        command = affinity_command(command, cpus)
    process = harness.BackgroundProcess(
        command,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
    ).start()
    try:
        if cpus:
            wait_for_pid_affinity(
                process.pid,
                cpus,
                label=f"disposable upstream on {host}:{port}",
                require_exact=True,
            )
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


class RunningTarget:
    """Context manager for one prepared and started WAF target."""

    def __init__(
        self,
        target_id: str,
        settings: SuiteSettings,
        context: SuiteContext,
    ) -> None:
        if target_id not in TARGET_ORDER:
            raise UsageError(f"unknown target: {target_id}")
        self.target_id = target_id
        self.settings = settings
        self.context = context
        self.adapter: Any = None
        self.options: Any = None
        self.prepared: dict[str, Any] | None = None
        self.upstream: harness.BackgroundProcess | None = None
        self.target_port = 0
        self.upstream_port = 0
        self.upstream_host = "127.0.0.1"
        self.resolution: dict[str, Any] = {}
        self.rss_containers: list[str] = []
        self.worker_processes: int | None = None
        self.base_url = ""
        self.started: dict[str, Any] = {}
        self.pinned_containers: list[str] = []
        self.pin_evidence: dict[str, Any] = {}

    def __enter__(self) -> "RunningTarget":
        self.adapter = get_adapter(self.target_id)
        self.target_port = allocate_port(bind="127.0.0.1")
        if self.target_id == "safeline":
            if self.context.lan_ip is None:
                self.context.lan_ip = local_ipv4()
            self.upstream_host = self.context.lan_ip
        self.upstream_port = allocate_port(bind=self.upstream_host)
        ssl_port = (
            allocate_port(bind="127.0.0.1")
            if self.target_id == "nginx-modsecurity"
            else None
        )
        extra: dict[str, Any] = {}
        if self.target_id == "safeline":
            extra["mgt_port"] = allocate_port(bind="127.0.0.1")
        if self.target_id == "baota-aawaf":
            extra["mysql_port"] = allocate_port(bind="127.0.0.1")
        self.options = _target_options(
            self.target_id,
            self.settings,
            target_port=self.target_port,
            upstream_port=self.upstream_port,
            ssl_port=ssl_port,
            extra=extra,
        )
        try:
            log(f"[{self.target_id}] preparing and resolving target")
            self.prepared = self.adapter.prepare(self.options)
            resolution = self.prepared.get("resolution")
            if not isinstance(resolution, dict):
                raise PerfFailure(
                    f"[{self.target_id}] prepare returned no resolution"
                )
            missing = resolution.get("missing_evidence")
            if missing:
                raise PerfFailure(
                    f"[{self.target_id}] resolution is missing required evidence: "
                    + ", ".join(str(item) for item in missing)
                )
            self.resolution = resolution
            if self.target_id == "0waf":
                image_ref = str((resolution.get("image") or {}).get("ref") or "")
                if not image_ref:
                    raise PerfFailure("0waf resolution has no image reference")
                pack_path = build_0waf_pack(
                    image_ref,
                    rules_path=self.settings.rules_path,
                    work_dir=self.context.work_dir / "pack-0waf",
                )
                self.options.extra["pack_path"] = str(pack_path)
            if self.target_id in {"safeline", "baota-aawaf"}:
                self.options.extra["site_port"] = self.target_port
                self.options.extra["upstream_url"] = (
                    f"http://{self.upstream_host}:{self.upstream_port}"
                )

            log(
                f"[{self.target_id}] starting disposable upstream on "
                f"{self.upstream_host}:{self.upstream_port}"
            )
            if self.upstream_host not in {"127.0.0.1", "::1"}:
                log(
                    f"[{self.target_id}] SafeLine console rejects loopback upstreams; "
                    f"upstream is bound to {self.upstream_host}:{self.upstream_port} for "
                    "this run only. Restrict host-network access with a firewall "
                    "or run the benchmark on an isolated workstation/network."
                )
            self.upstream = start_disposable_upstream(
                self.context.upstream_bin,
                host=self.upstream_host,
                port=self.upstream_port,
                work_dir=self.context.work_dir,
                label=self.target_id,
                cpus=self.settings.client_cpus,
            )

            log(
                f"[{self.target_id}] starting target on port {self.target_port} "
                f"(management ports: {extra})"
            )
            started = self.adapter.start(self.options)
            self.started = started
            if self.settings.target_cpus:
                pin_evidence = pin_target_containers(
                    self.target_id,
                    started,
                    self.settings.target_cpus,
                )
                self.pinned_containers = list(
                    pin_evidence.get("container_names") or []
                )
                self.pin_evidence = pin_evidence
                log(
                    f"[{self.target_id}] pinned target CPUs to "
                    f"{format_cpu_list(self.settings.target_cpus)} and verified "
                    f"{len(self.pinned_containers)} containers"
                )
            self.rss_containers = select_rss_containers(self.target_id, started)
            if not self.rss_containers:
                raise PerfFailure(
                    f"[{self.target_id}] start returned no container names"
                )
            self.base_url = f"http://127.0.0.1:{self.target_port}"
            wait_for_target_smoke(self.base_url)
            self.worker_processes = observe_worker_processes(self.target_id, started)
            if self.worker_processes is None:
                raise PerfFailure(
                    f"[{self.target_id}] could not observe worker processes; "
                    "refusing to measure an unverified worker count"
                )
            if self.worker_processes != self.settings.nginx_workers:
                raise PerfFailure(
                    f"[{self.target_id}] observed {self.worker_processes} worker processes, "
                    f"expected {self.settings.nginx_workers}"
                )
            log(
                f"[{self.target_id}] observed {self.worker_processes} worker processes"
            )
            return self
        except BaseException:
            self._cleanup(raise_on_failure=False)
            raise

    def verify_cpu_pinning(self) -> dict[str, Any] | None:
        if not self.settings.target_cpus and not self.settings.client_cpus:
            return None
        evidence: dict[str, Any] = {}
        if self.settings.target_cpus:
            containers = self.pinned_containers or [
                str(name)
                for name in (self.pin_evidence.get("container_names") or [])
                if str(name).strip()
            ]
            if not containers:
                raise PerfFailure(
                    f"[{self.target_id}] no pinned containers were recorded"
                )
            evidence["target"] = verify_containers_affinity(
                containers,
                self.settings.target_cpus,
            )
        if self.settings.client_cpus:
            if self.upstream is None:
                raise PerfFailure(
                    f"[{self.target_id}] upstream is unavailable for CPU verification"
                )
            evidence["upstream"] = wait_for_pid_affinity(
                self.upstream.pid,
                self.settings.client_cpus,
                label=f"[{self.target_id}] upstream",
                require_exact=True,
            )
        return evidence

    def _cleanup(self, *, raise_on_failure: bool) -> None:
        cleanup_failed = False
        if self.prepared is not None:
            try:
                self.adapter.cleanup(self.options)
            except Exception as exc:  # noqa: BLE001 - cleanup best effort
                cleanup_failed = True
                log(f"[{self.target_id}] cleanup warning: {exc}")
        if self.upstream is not None:
            try:
                self.upstream.stop()
            except Exception as exc:  # noqa: BLE001 - cleanup best effort
                cleanup_failed = True
                log(f"[{self.target_id}] upstream stop warning: {exc}")
        if raise_on_failure and cleanup_failed:
            raise PerfFailure(
                f"[{self.target_id}] cleanup did not complete cleanly"
            )

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self._cleanup(raise_on_failure=exc_type is None)


def _replay_corpus(
    target_id: str,
    *,
    corpus_path: Path,
    raw_path: Path,
    settings: SuiteSettings,
    context: SuiteContext,
    target_port: int,
    rss_containers: list[str],
    rss_pids: list[int] | None = None,
    corpus_label: str,
    scenario_name: str,
    log_label: str | None = None,
    limit: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    if limit is not None and limit <= 0:
        raise PerfFailure("replay limit must be positive")
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    sampler = (
        RssSampler(rss_containers, pids=rss_pids)
        if rss_pids
        else RssSampler(rss_containers)
    )
    sampler.sample_once()
    sampler.start()
    log(
        f"[{target_id}] running {log_label or corpus_label} replay "
        f"(concurrency={settings.concurrency}, runs={settings.runs}, "
        f"warmup={settings.warmup}, timeout={settings.timeout})"
    )
    replay_cmd = [
        str(context.replay_bin),
        "--corpus",
        str(corpus_path),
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
    if limit is not None:
        replay_cmd.extend(["--limit", str(limit)])
    try:
        if settings.client_cpus:
            replay_result = run_affinity_command(
                replay_cmd,
                settings.client_cpus,
                timeout=7200,
            )
        else:
            replay_result = run_command(replay_cmd, timeout=7200)
    finally:
        sampler.stop()
        sampler.sample_once()
    if replay_result.returncode != 0:
        detail = (replay_result.stderr or replay_result.stdout).strip()[-600:]
        raise PerfFailure(
            f"[{target_id}] {corpus_label} replay failed"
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
    corpus_info = raw_summary.get("corpus")
    selection = (
        corpus_info.get("selection") if isinstance(corpus_info, dict) else None
    )
    full_replay = selection == "all" or (selection is None and limit is None)
    metrics = metrics_from_replay(
        raw_summary,
        rss_kib=sampler.peak_kib,
        rss_containers=rss_containers,
        rss_pids=rss_pids,
        scenario_label=_scenario_label(scenario_name, full=full_replay),
    )
    return metrics, raw_summary, sha256_bytes(raw_bytes)


def measure_target(
    target_id: str,
    settings: SuiteSettings,
    context: SuiteContext,
) -> TargetMeasurement:
    """Start one target, run the BlazeHTTP replay, and stop/clean it up."""

    with RunningTarget(target_id, settings, context) as running:
        metrics, raw_summary, raw_sha256 = _replay_corpus(
            target_id,
            corpus_path=settings.corpus_dir,
            raw_path=context.raw_dir / f"{target_id}.json",
            settings=settings,
            context=context,
            target_port=running.target_port,
            rss_containers=running.rss_containers,
            corpus_label="BlazeHTTP",
            scenario_name="BlazeHTTP",
            log_label="BlazeHTTP full-corpus",
        )
        extra_measurements: dict[str, ExtraMeasurement] = {}
        for extra_name, extra_corpus in settings.extra_corpora:
            extra_metrics, extra_summary, extra_sha256 = _replay_corpus(
                target_id,
                corpus_path=extra_corpus,
                raw_path=context.raw_dir / f"{target_id}-{extra_name}.json",
                settings=settings,
                context=context,
                target_port=running.target_port,
                rss_containers=running.rss_containers,
                corpus_label=f"external test set {extra_name}",
                scenario_name=extra_name,
                limit=settings.extra_limit,
            )
            extra_measurements[extra_name] = ExtraMeasurement(
                name=extra_name,
                metrics=extra_metrics,
                raw_summary=extra_summary,
                raw_sha256=extra_sha256,
            )
        synthetic: dict[str, Any] | None = None
        synthetic_peak_rss_kib: float | None = None
        synthetic_sha256 = ""
        if settings.synthetic:
            if context.loadgen_bin is None:
                raise PerfFailure("loadgen binary is unavailable")
            log(f"[{target_id}] running synthetic GET/POST scenarios")
            synthetic_result = run_synthetic_scenarios(
                context.loadgen_bin,
                base_url=running.base_url,
                work_dir=context.work_dir / f"synthetic-{target_id}",
                sampler=RssSampler(running.rss_containers),
                concurrency=settings.synthetic_concurrency,
                warmup=settings.synthetic_warmup,
                duration=settings.synthetic_duration,
                timeout=settings.synthetic_timeout,
                attack_status=403,
                worker_processes=running.worker_processes,
            )
            synthetic = synthetic_result["scenarios"]
            synthetic_peak_rss_kib = float(synthetic_result["peak_rss_kib"])
            synthetic_raw_record = {
                "target": target_id,
                "site_target": TARGET_TO_SITE[target_id],
                "worker_processes": running.worker_processes,
                "peak_rss_kib": synthetic_peak_rss_kib,
                "scenarios": synthetic,
            }
            synthetic_raw_bytes = (
                json.dumps(synthetic_raw_record, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
            synthetic_raw_path = context.raw_dir / f"{target_id}-synthetic.json"
            synthetic_raw_path.write_bytes(synthetic_raw_bytes)
            synthetic_sha256 = sha256_bytes(synthetic_raw_bytes)
        log(f"[{target_id}] measurement complete")
        return TargetMeasurement(
            target_id=target_id,
            resolution=running.resolution,
            metrics=metrics,
            raw_summary=raw_summary,
            raw_sha256=raw_sha256,
            rss_containers=running.rss_containers,
            worker_processes=running.worker_processes,
            synthetic=synthetic,
            synthetic_peak_rss_kib=synthetic_peak_rss_kib,
            synthetic_sha256=synthetic_sha256,
            extra_measurements=extra_measurements,
        )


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


def _normalize_extra_corpora(
    items: tuple[tuple[str, Path], ...],
) -> tuple[tuple[str, Path], ...]:
    normalized: list[tuple[str, Path]] = []
    seen_names: set[str] = set()
    seen_paths: set[Path] = set()
    for raw_name, raw_path in items:
        name = str(raw_name).strip()
        if not _EXTRA_CORPUS_NAME_RE.fullmatch(name):
            raise UsageError(
                "extra corpus name must use lowercase letters, digits, dot, "
                f"underscore, or hyphen: {raw_name!r}"
            )
        if name in seen_names:
            raise UsageError(f"duplicate extra corpus name: {name}")
        if name in _RESERVED_EXTRA_CORPUS_NAMES:
            raise UsageError(f"extra corpus name is reserved: {name}")
        path = Path(raw_path).expanduser().resolve()
        if not path.is_file():
            raise UsageError(f"extra corpus pack not found: {path}")
        try:
            header = read_corpus_pack_header(path)
        except CorpusPackError as exc:
            raise UsageError(f"invalid extra corpus pack {path}: {exc}") from exc
        if str(header.get("id")) != name:
            raise UsageError(
                f"extra corpus name {name!r} does not match pack id "
                f"{header.get('id')!r}"
            )
        if "blazehttp" in str(header.get("name") or "").lower():
            raise UsageError(
                "extra corpus must not duplicate the primary BlazeHTTP dataset"
            )
        if path in seen_paths:
            raise UsageError(f"duplicate extra corpus path: {path}")
        seen_names.add(name)
        seen_paths.add(path)
        normalized.append((name, path))
    return tuple(normalized)


def parse_extra_corpus_specs(values: list[str]) -> tuple[tuple[str, Path], ...]:
    items: list[tuple[str, Path]] = []
    for raw in values:
        if "=" not in raw:
            raise UsageError(
                f"--extra-corpus must be NAME=PATH, got {raw!r}"
            )
        name, path_text = raw.split("=", 1)
        if not path_text.strip():
            raise UsageError(
                f"--extra-corpus must be NAME=PATH, got {raw!r}"
            )
        items.append((name, Path(path_text)))
    return _normalize_extra_corpora(tuple(items))


def _replay_exclusion_ids(raw_summary: Mapping[str, Any]) -> tuple[str, ...]:
    corpus_info = raw_summary.get("corpus")
    effective = (
        corpus_info.get("effective_exclusions")
        if isinstance(corpus_info, dict)
        else None
    )
    exclusions = effective.get("exclusions") if isinstance(effective, dict) else None
    return tuple(
        sorted(
            str(item.get("id"))
            for item in (exclusions or [])
            if isinstance(item, dict) and item.get("id")
        )
    )


def _sanitized_command(settings: SuiteSettings) -> list[str]:
    command = [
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
    if settings.synthetic:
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
    if settings.extra_limit is not None:
        command.extend(["--extra-limit", str(settings.extra_limit)])
    return command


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
        exclusion_sets.add(_replay_exclusion_ids(measurement.raw_summary))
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
        for extra_name, _ in settings.extra_corpora:
            extra = measurement.extra_measurements.get(extra_name)
            if extra is None:
                raise PerfFailure(
                    f"[{target_id}] external test set {extra_name} results are missing"
                )
            extra_raw_name = f"raw-results/{target_id}-{extra_name}.json"
            raw_result_hashes.append(
                {"path": extra_raw_name, "sha256": extra.raw_sha256}
            )
            provenance_raw.append(
                {
                    "kind": "raw_result",
                    "name": f"{target_id} {extra_name} replay summary",
                    "reference": extra_raw_name,
                    "sha256": extra.raw_sha256,
                }
            )
        if settings.synthetic:
            if measurement.synthetic is None or not measurement.synthetic_sha256:
                raise PerfFailure(
                    f"[{target_id}] synthetic results are missing"
                )
            synthetic_raw_name = f"raw-results/{target_id}-synthetic.json"
            raw_result_hashes.append(
                {"path": synthetic_raw_name, "sha256": measurement.synthetic_sha256}
            )
            provenance_raw.append(
                {
                    "kind": "raw_result",
                    "name": f"{target_id} synthetic scenario results",
                    "reference": synthetic_raw_name,
                    "sha256": measurement.synthetic_sha256,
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
    datasets_payload: list[dict[str, Any]] = [dataset]
    dataset_hash_entries: list[dict[str, str]] = [
        {"name": str(dataset.get("name") or "BlazeHTTP"), "sha256": dataset_sha}
    ]
    extra_dataset_inputs: list[dict[str, Any]] = []
    extra_dataset_provenance: list[dict[str, Any]] = []
    for extra_name, extra_path in settings.extra_corpora:
        extra_exclusion_sets = {
            _replay_exclusion_ids(
                measurements[target_id].extra_measurements[extra_name].raw_summary
            )
            for target_id in TARGET_ORDER
        }
        if len(extra_exclusion_sets) != 1:
            raise PerfFailure(
                f"targets reported different effective exclusion sets for "
                f"external test set {extra_name}"
            )
        try:
            extra_dataset = inspect_external_corpus(
                extra_path,
                effective_exclusions=list(next(iter(extra_exclusion_sets))),
            )
        except (ValueError, CorpusPackError) as exc:
            raise PerfFailure(
                f"invalid external test set {extra_name}: {exc}"
            ) from exc
        extra_dataset["results"] = {
            target_id: measurements[target_id]
            .extra_measurements[extra_name]
            .metrics
            for target_id in TARGET_ORDER
        }
        if settings.extra_limit is not None:
            extra_dataset["sampling"] = {"limit": settings.extra_limit}
            extra_dataset["selected"] = {
                target_id: measurements[target_id]
                .extra_measurements[extra_name]
                .raw_summary.get("corpus", {})
                .get("selected")
                for target_id in TARGET_ORDER
            }
        datasets_payload.append(extra_dataset)
        extra_sha = str(extra_dataset["sha256"])
        dataset_hash_entries.append(
            {"name": str(extra_dataset["name"]), "sha256": extra_sha}
        )
        extra_dataset_inputs.append(
            {
                "kind": "dataset",
                "name": str(extra_dataset["name"]),
                "source": str(extra_dataset["source"]),
                "reference": str(extra_dataset.get("pack_file") or extra_path.name),
                "sha256": extra_sha,
            }
        )
        extra_dataset_provenance.append(
            {
                "name": extra_name,
                "id": extra_dataset.get("id"),
                "version": extra_dataset.get("version"),
                "samples": extra_dataset.get("samples"),
                "black": extra_dataset.get("black"),
                "white": extra_dataset.get("white"),
                "sha256": extra_sha,
                "pack_file": extra_dataset.get("pack_file"),
                "projection": extra_dataset.get("projection"),
            }
        )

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
    synthetic_payload: dict[str, Any] | None = None
    if settings.synthetic:
        synthetic_scenarios: dict[str, dict[str, Any]] = {
            scenario: {} for scenario in SCENARIO_NAMES
        }
        synthetic_peak_rss: dict[str, float] = {}
        synthetic_workers: dict[str, int] = {}
        synthetic_raw_results: dict[str, str] = {}
        for target_id in TARGET_ORDER:
            measurement = measurements[target_id]
            if measurement.synthetic is None or measurement.synthetic_peak_rss_kib is None:
                raise PerfFailure(f"[{target_id}] synthetic results are missing")
            site_target = TARGET_TO_SITE[target_id]
            for scenario in SCENARIO_NAMES:
                result = measurement.synthetic.get(scenario)
                if not isinstance(result, dict):
                    raise PerfFailure(
                        f"[{target_id}] synthetic scenario {scenario} is missing"
                    )
                synthetic_scenarios[scenario][site_target] = result
            synthetic_peak_rss[site_target] = measurement.synthetic_peak_rss_kib
            synthetic_workers[site_target] = (
                measurement.worker_processes or settings.nginx_workers
            )
            synthetic_raw_results[site_target] = measurement.synthetic_sha256
        modsec_nofiles_limit = (
            str(settings.env.get("WAF_BENCH_MODSECURITY_REQ_BODY_NOFILES_LIMIT", "")).strip()
        )
        synthetic_notes = [
            "Controlled synthetic keep-alive HTTP requests against a disposable loopback or host-network Go upstream on one workstation.",
            "benign_get sends GET / (expects 200) and attack_get sends GET /?id=1%27%20or%201=1-- (expects 403).",
            "POST body scenarios send benign application/x-www-form-urlencoded bodies of 4 KiB, 64 KiB, and 1 MiB (expect 200).",
            f"All four targets are pinned to {settings.nginx_workers} worker processes and the observed counts are recorded in the report; client_body_buffer_size=20m, client_header_buffer_size=8k, and large_client_header_buffers 4 64k are normalized across targets.",
            "0waf, aaWAF, and ModSecurity use an upstream keepalive pool of 128; SafeLine uses its packaged detector/upstream path.",
            "Peak RSS sums Docker MemUsage for the WAF data-plane containers listed in the BlazeHTTP report across all synthetic scenarios; aaWAF MySQL is excluded.",
        ]
        if modsec_nofiles_limit:
            synthetic_notes.append(
                "ModSecurity benchmark env overrides MODSEC_REQ_BODY_NOFILES_LIMIT="
                f"{modsec_nofiles_limit} so the 1 MiB POST body is inspected "
                "instead of rejected at the 128 KiB image default."
            )
        synthetic_payload = {
            "runId": f"{date}-four-target-synthetic",
            "date": date,
            "command": (
                "waf-bench four-target live runner (synthetic GET + POST bodies, "
                "client_body_buffer_size=20m, client_header_buffer_size=8k, "
                "large_client_header_buffers=4 64k, "
                f"concurrency {settings.synthetic_concurrency}, "
                f"{settings.nginx_workers} workers, "
                f"{settings.synthetic_warmup} warmup, "
                f"{settings.synthetic_duration} per scenario)"
            ),
            "concurrency": settings.synthetic_concurrency,
            "warmup": settings.synthetic_warmup,
            "duration": settings.synthetic_duration,
            "environment": environment,
            "scenarios": synthetic_scenarios,
            "peak_rss_kib": synthetic_peak_rss,
            "worker_processes": synthetic_workers,
            "rawResults": synthetic_raw_results,
            "notes": synthetic_notes,
        }
        synthetic_payload["sha256"] = canonical_json_sha256(synthetic_payload)
    provenance = {
        "tool": "waf-bench four-target live runner",
        "tool_version": "0.1.3",
        "command": _sanitized_command(settings),
        "inputs": [
            {
                "kind": "dataset",
                "name": str(dataset.get("name") or "BlazeHTTP"),
                "source": BLAZEHTTP_SOURCE,
                "sha256": dataset_sha,
            },
            *extra_dataset_inputs,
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
            *(
                [
                    {
                        "kind": "tool",
                        "name": "waf-bench loadgen binary",
                        "reference": "go build ./loadgen",
                        "sha256": context.loadgen_sha256,
                    }
                ]
                if context.loadgen_bin is not None
                else []
            ),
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
            "client_header_buffer_size": "8k",
            "large_client_header_buffers": "4 64k",
            "upstream_keepalive": 128,
            "upstream_keepalive_targets": [
                "0waf",
                "baota-aawaf",
                "nginx-modsecurity",
            ],
            "modsecurity_req_body_nofiles_limit": (
                str(
                    settings.env.get(
                        "WAF_BENCH_MODSECURITY_REQ_BODY_NOFILES_LIMIT", ""
                    )
                ).strip()
                or None
            ),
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
            "extra_datasets": extra_dataset_provenance,
        },
    }
    hashes = {
        "ruleset": rules_sha.lower(),
        "datasets": dataset_hash_entries,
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
        "datasets": datasets_payload,
        "metrics": metrics,
        **({"synthetic": synthetic_payload} if synthetic_payload is not None else {}),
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
    if settings.extra_limit is not None and settings.extra_limit <= 0:
        raise UsageError("--extra-limit must be positive")
    if settings.synthetic_concurrency <= 0:
        raise UsageError("--synthetic-concurrency must be positive")
    timeout_seconds = harness.parse_duration_seconds(settings.timeout)
    if timeout_seconds is None or timeout_seconds <= 0:
        raise UsageError("--timeout must be a positive seconds or Go duration")
    for name, value in (
        ("--synthetic-warmup", settings.synthetic_warmup),
        ("--synthetic-duration", settings.synthetic_duration),
        ("--synthetic-timeout", settings.synthetic_timeout),
    ):
        seconds = harness.parse_duration_seconds(value)
        if seconds is None or seconds <= 0:
            raise UsageError(
                f"{name} must be a positive seconds or Go duration"
            )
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
        synthetic=settings.synthetic,
        synthetic_concurrency=settings.synthetic_concurrency,
        synthetic_warmup=harness.normalize_duration(settings.synthetic_warmup),
        synthetic_duration=harness.normalize_duration(settings.synthetic_duration),
        synthetic_timeout=harness.normalize_duration(settings.synthetic_timeout),
        origin=settings.origin,
        upstream_description=settings.upstream_description,
        raw_dir=(
            Path(settings.raw_dir).expanduser().resolve()
            if settings.raw_dir is not None
            else None
        ),
        use_cache=settings.use_cache,
        extra_corpora=_normalize_extra_corpora(settings.extra_corpora),
        extra_limit=settings.extra_limit,
        env=dict(settings.env),
    )


def run_suite(settings: SuiteSettings) -> dict[str, Any]:
    settings = _normalize_settings(settings)
    for extra_name, extra_path in settings.extra_corpora:
        try:
            verify_corpus_pack(extra_path, full=True)
        except CorpusPackError as exc:
            raise PerfFailure(
                f"external test set {extra_name} failed integrity verification: {exc}"
            ) from exc
    run_id = settings.run_id or "four-target-run"
    date = datetime.now(timezone.utc).date().isoformat()
    with tempfile.TemporaryDirectory(prefix="waf-bench-suite-") as tmp_name:
        tmp = Path(tmp_name)
        build_env = go_build_env(settings.env)
        log("building benchmark binaries (replay, upstream, synthetic loadgen)")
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
        loadgen_bin: Path | None = None
        loadgen_sha256 = ""
        if settings.synthetic:
            loadgen_bin = harness.build_go_binary(
                tmp,
                "./loadgen",
                "waf-loadgen",
                log_name="loadgen-build.log",
                env=build_env,
            )
            loadgen_sha256 = sha256_file(loadgen_bin)
        raw_dir = settings.raw_dir or (tmp / "raw-results")
        raw_dir.mkdir(parents=True, exist_ok=True)
        context = SuiteContext(
            work_dir=tmp / "work",
            raw_dir=raw_dir,
            replay_bin=replay_bin,
            upstream_bin=upstream_bin,
            replay_sha256=sha256_file(replay_bin),
            upstream_sha256=sha256_file(upstream_bin),
            loadgen_bin=loadgen_bin,
            loadgen_sha256=loadgen_sha256,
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
            "aaWAF, ModSecurity+CRS), synthetic GET/POST scenarios by "
            "default, and write a validated report bundle. "
            "All four targets must be measured; an incomplete run fails."
        ),
        epilog="""\
Environment overrides use the same variables as scripts/targetctl.py:
  WAF_BENCH_0WAF_IMAGE, WAF_BENCH_RULES, WAF_BENCH_RULES_SOURCE,
  WAF_BENCH_SAFELINE_COMPOSE_URL/PATH, WAF_BENCH_SAFELINE_IMAGE_TAG,
  WAF_BENCH_SAFELINE_COMPOSE_SHA256, WAF_BENCH_SAFELINE_TRUST_COMPOSE,
  WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE/IMAGES_PACKAGE,
  WAF_BENCH_MODSECURITY_IMAGE, WAF_CORPUS_DIR.

The run starts only one target at a time, creates its own disposable upstream,
checks benign forwarding (HTTP 200) and SQLi blocking (HTTP 403), replays the
full BlazeHTTP corpus, runs the synthetic GET/4K/64K/1M body scenarios, samples
Docker memory usage, and cleans every target up. Use --raw-dir DIR to retain
raw JSON results (outside the repo or under .data/). No corpus, rules, images,
or raw results are committed by this script.

Repeatable --extra-corpus NAME=PATH adds waf-bench .wbcorpus test sets. Their
per-target metrics are recorded as datasets[].results while top-level metrics
remain the BlazeHTTP primary metrics required for complete site reports.
""",
    )
    parser.add_argument(
        "--corpus",
        default=os.environ.get("WAF_CORPUS_DIR", ""),
        help="BlazeHTTP corpus directory (default: WAF_CORPUS_DIR or repo .data/blazehttp/testcases)",
    )
    parser.add_argument(
        "--extra-corpus",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help=(
            "repeatable supplementary .wbcorpus test set (for example "
            "wcp=.data/corpora/wcp.wbcorpus)"
        ),
    )
    parser.add_argument(
        "--extra-limit",
        default="",
        help=(
            "optional deterministic proportional sample limit per extra "
            "corpus per target (smoke/local runs)"
        ),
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
        "--no-synthetic",
        dest="synthetic",
        action="store_false",
        default=True,
        help="skip the synthetic GET/POST scenarios and omit the synthetic section",
    )
    parser.add_argument(
        "--synthetic-concurrency",
        default=str(DEFAULT_SYNTHETIC_CONCURRENCY),
        help=f"synthetic scenario concurrency (default: {DEFAULT_SYNTHETIC_CONCURRENCY})",
    )
    parser.add_argument(
        "--synthetic-warmup",
        default=DEFAULT_SYNTHETIC_WARMUP,
        help=f"synthetic warmup duration (default: {DEFAULT_SYNTHETIC_WARMUP})",
    )
    parser.add_argument(
        "--synthetic-duration",
        default=DEFAULT_SYNTHETIC_DURATION,
        help=f"synthetic duration per scenario (default: {DEFAULT_SYNTHETIC_DURATION})",
    )
    parser.add_argument(
        "--synthetic-timeout",
        default=DEFAULT_SYNTHETIC_TIMEOUT,
        help=f"synthetic per-request timeout (default: {DEFAULT_SYNTHETIC_TIMEOUT})",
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
        "--safeline-compose-sha256",
        default="",
        help=(
            "SafeLine compose SHA-256 pin "
            "(sets WAF_BENCH_SAFELINE_COMPOSE_SHA256)"
        ),
    )
    parser.add_argument(
        "--safeline-trust-compose",
        action="store_true",
        help=(
            "explicitly trust an unpinned SafeLine compose source "
            "(sets WAF_BENCH_SAFELINE_TRUST_COMPOSE=1)"
        ),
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
        (
            "WAF_BENCH_SAFELINE_COMPOSE_SHA256",
            getattr(args, "safeline_compose_sha256", ""),
        ),
        ("WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE", args.aawaf_cloudwaf_package),
        ("WAF_BENCH_AAWAF_IMAGES_PACKAGE", args.aawaf_images_package),
        ("WAF_BENCH_MODSECURITY_IMAGE", args.modsecurity_image),
    ):
        if value:
            env[env_name] = value
    if getattr(args, "safeline_trust_compose", False):
        env["WAF_BENCH_SAFELINE_TRUST_COMPOSE"] = "1"
    extra_limit_raw = getattr(args, "extra_limit", "").strip()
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
        synthetic=bool(args.synthetic),
        synthetic_concurrency=_parse_positive(
            args.synthetic_concurrency, "--synthetic-concurrency"
        ),
        synthetic_warmup=args.synthetic_warmup.strip(),
        synthetic_duration=args.synthetic_duration.strip(),
        synthetic_timeout=args.synthetic_timeout.strip(),
        origin=args.origin.strip() or DEFAULT_ORIGIN,
        raw_dir=Path(args.raw_dir) if args.raw_dir.strip() else None,
        use_cache=bool(args.use_cache),
        extra_corpora=parse_extra_corpus_specs(
            list(getattr(args, "extra_corpus", []) or [])
        ),
        extra_limit=(
            _parse_positive(extra_limit_raw, "--extra-limit")
            if extra_limit_raw
            else None
        ),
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
