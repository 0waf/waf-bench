"""Strict CPU affinity planning and verification for benchmark targets."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .errors import PerfFailure, UsageError
from .proc import run_command

DEFAULT_PIN_CORES = 12
SYS_CPU_ROOT = Path("/sys/devices/system/cpu")
SAFELINE_CONTAINERS = (
    "safeline-pg",
    "safeline-mgt",
    "safeline-detector",
    "safeline-tengine",
    "safeline-luigi",
    "safeline-fvm",
    "safeline-chaos",
)
SAFELINE_REQUIRED_CONTAINERS = ("safeline-tengine", "safeline-detector")


def parse_cpu_list(value: str | Iterable[int]) -> tuple[int, ...]:
    """Parse a Linux CPU list such as ``0,2-4`` into sorted unique CPUs."""

    if not isinstance(value, str):
        try:
            cpus = {int(item) for item in value}
        except (TypeError, ValueError) as exc:
            raise ValueError("CPU list contains a non-integer value") from exc
        if not cpus or any(cpu < 0 for cpu in cpus):
            raise ValueError("CPU list must contain non-negative CPUs")
        return tuple(sorted(cpus))

    cpus: set[int] = set()
    for raw_part in value.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if "-" in part:
            pieces = part.split("-")
            if len(pieces) != 2 or not pieces[0] or not pieces[1]:
                raise ValueError(f"invalid CPU range: {part!r}")
            try:
                start = int(pieces[0])
                end = int(pieces[1])
            except ValueError as exc:
                raise ValueError(f"invalid CPU range: {part!r}") from exc
            if start < 0 or end < start:
                raise ValueError(f"invalid CPU range: {part!r}")
            cpus.update(range(start, end + 1))
            continue
        try:
            cpu = int(part)
        except ValueError as exc:
            raise ValueError(f"invalid CPU: {part!r}") from exc
        if cpu < 0:
            raise ValueError(f"invalid CPU: {part!r}")
        cpus.add(cpu)
    if not cpus:
        raise ValueError("CPU list must not be empty")
    return tuple(sorted(cpus))


def format_cpu_list(cpus: Iterable[int]) -> str:
    """Format CPUs in Linux list notation, collapsing contiguous runs."""

    ordered = sorted({int(cpu) for cpu in cpus})
    if not ordered:
        return ""
    ranges: list[tuple[int, int]] = []
    start = previous = ordered[0]
    for cpu in ordered[1:]:
        if cpu == previous + 1:
            previous = cpu
            continue
        ranges.append((start, previous))
        start = previous = cpu
    ranges.append((start, previous))
    return ",".join(
        str(first) if first == last else f"{first}-{last}"
        for first, last in ranges
    )


def available_cpus() -> tuple[int, ...]:
    """Return the CPUs currently allowed for this process."""

    try:
        affinity = sorted(os.sched_getaffinity(0))
    except (AttributeError, OSError) as exc:
        raise UsageError(f"could not read current CPU affinity: {exc}") from exc
    if not affinity:
        raise UsageError("current CPU affinity is empty")
    return tuple(affinity)


def _read_int(path: Path) -> int | None:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


@dataclass(frozen=True)
class PhysicalCore:
    package: int
    core: int
    cpus: tuple[int, ...]


def physical_cores(
    allowed: Iterable[int] | None = None,
    *,
    sys_cpu_root: Path = SYS_CPU_ROOT,
) -> tuple[PhysicalCore, ...]:
    """Group allowed CPUs by physical package/core topology."""

    allowed_set = set(available_cpus() if allowed is None else allowed)
    if not allowed_set:
        raise UsageError("CPU affinity is empty")
    groups: dict[tuple[int, int], list[int]] = {}
    for cpu in sorted(allowed_set):
        topology = sys_cpu_root / f"cpu{cpu}" / "topology"
        package = _read_int(topology / "physical_package_id")
        core = _read_int(topology / "core_id")
        if package is None or core is None:
            package, core = 0, cpu
        groups.setdefault((package, core), []).append(cpu)
    return tuple(
        PhysicalCore(package, core, tuple(sorted(cpus)))
        for (package, core), cpus in sorted(groups.items())
    )


@dataclass(frozen=True)
class CpuPartition:
    requested_cores: int
    target_cpus: tuple[int, ...]
    client_cpus: tuple[int, ...]
    target_physical_cores: int
    client_physical_cores: int
    shared_physical_cores: bool
    mode: str = "strict-auto"

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "mode": self.mode,
            "requested_physical_cores": self.requested_cores,
            "target_cpus": list(self.target_cpus),
            "client_cpus": list(self.client_cpus),
            "target_cpu_count": len(self.target_cpus),
            "client_cpu_count": len(self.client_cpus),
            "target_physical_cores": self.target_physical_cores,
            "client_physical_cores": self.client_physical_cores,
            "shared_physical_cores": self.shared_physical_cores,
        }


def plan_cpu_partition(
    requested_cores: int,
    *,
    allowed: Iterable[int] | None = None,
    sys_cpu_root: Path = SYS_CPU_ROOT,
) -> CpuPartition:
    """Assign physical cores to targets and complementary CPUs to clients."""

    if requested_cores <= 0:
        raise UsageError("--pin-cores must be a positive integer")
    allowed_tuple = tuple(
        sorted(set(available_cpus() if allowed is None else allowed))
    )
    if not allowed_tuple:
        raise UsageError("CPU affinity is empty")
    cores = physical_cores(allowed_tuple, sys_cpu_root=sys_cpu_root)
    if len(cores) < requested_cores:
        raise UsageError(
            f"strict CPU pinning requested {requested_cores} physical cores, "
            f"but only {len(cores)} are available in this cpuset"
        )
    selected = cores[:requested_cores]
    selected_keys = {(core.package, core.core) for core in selected}
    target_cpus = tuple(sorted(core.cpus[0] for core in selected))
    target_set = set(target_cpus)

    unselected_cpus = tuple(
        sorted(
            cpu
            for core in cores
            if (core.package, core.core) not in selected_keys
            for cpu in core.cpus
        )
    )
    if unselected_cpus:
        client_cpus = unselected_cpus
        client_physical_cores = len(cores) - len(selected)
        shared_physical_cores = False
    else:
        client_cpus = tuple(cpu for cpu in allowed_tuple if cpu not in target_set)
        if not client_cpus:
            raise UsageError(
                f"strict CPU pinning with {requested_cores} physical cores leaves "
                "no disjoint CPUs for replay and upstream; choose fewer cores"
            )
        client_physical_cores = len(selected)
        shared_physical_cores = True

    if target_set & set(client_cpus):
        raise PerfFailure("strict CPU partition overlaps target and client CPUs")
    return CpuPartition(
        requested_cores=requested_cores,
        target_cpus=target_cpus,
        client_cpus=client_cpus,
        target_physical_cores=len(selected),
        client_physical_cores=client_physical_cores,
        shared_physical_cores=shared_physical_cores,
    )


def validate_cpu_partition(partition: CpuPartition) -> None:
    if not partition.target_cpus:
        raise UsageError("strict CPU pinning requires at least one target CPU")
    if not partition.client_cpus:
        raise UsageError("strict CPU pinning requires at least one client CPU")
    if set(partition.target_cpus) & set(partition.client_cpus):
        raise UsageError("target and client CPU sets must be disjoint")


def taskset_path() -> str:
    path = shutil.which("taskset")
    if not path:
        raise PerfFailure(
            "strict CPU pinning requires util-linux taskset on PATH"
        )
    return path


def affinity_command(
    args: Sequence[Any], cpus: Iterable[int] | None
) -> list[str]:
    command = [str(arg) for arg in args]
    if not cpus:
        return command
    return [taskset_path(), "-c", format_cpu_list(cpus), *command]


def read_allowed_cpus(pid: int) -> tuple[int, ...]:
    path = Path(f"/proc/{pid}/status")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PerfFailure(f"could not read {path}: {exc}") from exc
    for line in text.splitlines():
        if line.startswith("Cpus_allowed_list:"):
            try:
                return parse_cpu_list(line.split(":", 1)[1])
            except ValueError as exc:
                raise PerfFailure(
                    f"invalid Cpus_allowed_list for pid {pid}: {exc}"
                ) from exc
    raise PerfFailure(f"pid {pid} did not expose Cpus_allowed_list")


def verify_pid_affinity(
    pid: int,
    allowed_cpus: Iterable[int],
    *,
    label: str,
    require_exact: bool = False,
    allow_missing: bool = False,
) -> dict[str, Any]:
    expected = set(allowed_cpus)
    if not expected:
        raise PerfFailure(f"{label}: expected CPU set is empty")
    if allow_missing and not Path(f"/proc/{pid}").exists():
        return {
            "pid": int(pid),
            "verified_threads": 0,
            "observed_cpus": [],
            "missing": True,
        }
    try:
        tids = sorted(
            int(entry) for entry in os.listdir(f"/proc/{pid}/task")
        )
    except OSError as exc:
        if allow_missing and not Path(f"/proc/{pid}/task").exists():
            return {
                "pid": int(pid),
                "verified_threads": 0,
                "observed_cpus": [],
                "missing": True,
            }
        raise PerfFailure(f"could not inspect threads for {label}: {exc}") from exc
    if not tids:
        raise PerfFailure(f"{label}: pid {pid} has no visible threads")
    verified = 0
    observed_masks: set[str] = set()
    for tid in tids:
        try:
            actual = set(read_allowed_cpus(tid))
        except PerfFailure:
            if not Path(f"/proc/{pid}/task/{tid}").exists():
                continue
            raise
        if not actual:
            raise PerfFailure(f"{label}: tid {tid} has an empty CPU mask")
        if actual - expected:
            raise PerfFailure(
                f"{label}: pid {pid} tid {tid} allows CPUs outside the pinned "
                f"set ({format_cpu_list(actual)} vs {format_cpu_list(expected)})"
            )
        if require_exact and actual != expected:
            raise PerfFailure(
                f"{label}: pid {pid} tid {tid} has CPU mask "
                f"{format_cpu_list(actual)}, expected {format_cpu_list(expected)}"
            )
        observed_masks.add(format_cpu_list(actual))
        verified += 1
    if verified == 0:
        raise PerfFailure(f"{label}: no live threads could be verified for pid {pid}")
    return {
        "pid": int(pid),
        "verified_threads": verified,
        "observed_cpus": sorted(observed_masks),
    }


def wait_for_pid_affinity(
    pid: int,
    allowed_cpus: Iterable[int],
    *,
    label: str,
    timeout: float = 5.0,
    require_exact: bool = True,
) -> dict[str, Any]:
    expected = tuple(sorted(set(allowed_cpus)))
    deadline = time.monotonic() + timeout
    last_error: PerfFailure | None = None
    while True:
        if not Path(f"/proc/{pid}").exists():
            raise PerfFailure(
                f"{label}: pid {pid} exited before CPU affinity could be verified"
            )
        try:
            return verify_pid_affinity(
                pid,
                expected,
                label=label,
                require_exact=require_exact,
            )
        except PerfFailure as exc:
            last_error = exc
        if time.monotonic() >= deadline:
            assert last_error is not None
            raise last_error
        time.sleep(0.01)


def run_affinity_command(
    args: Sequence[Any],
    cpus: Iterable[int] | None,
    *,
    cwd: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    command = affinity_command(args, cpus)
    if not cpus:
        return run_command(
            command,
            cwd=cwd,
            env=dict(env) if env is not None else None,
            timeout=timeout,
        )
    process = subprocess.Popen(
        command,
        cwd=str(cwd) if cwd is not None else None,
        env=dict(env) if env is not None else None,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for_pid_affinity(
            process.pid,
            cpus,
            label=f"pinned command {Path(str(args[0])).name}",
            require_exact=True,
        )
        stdout, stderr = process.communicate(timeout=timeout)
    except BaseException:
        if process.poll() is None:
            process.kill()
        try:
            process.communicate(timeout=5)
        except Exception:
            pass
        raise
    return subprocess.CompletedProcess(
        process.args,
        process.returncode,
        stdout,
        stderr,
    )


def _docker(
    args: Sequence[Any],
    *,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    try:
        result = run_command(["docker", *args], timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise PerfFailure(f"docker command failed: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-500:]
        raise PerfFailure(
            f"docker {' '.join(str(item) for item in args[:3])} failed"
            + (f": {detail}" if detail else "")
        )
    return result


def running_container_names() -> set[str]:
    result = _docker(["ps", "--format", "{{.Names}}"], timeout=15)
    return {
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip()
    }


def select_target_containers(
    target_id: str,
    started: Mapping[str, Any],
) -> list[str]:
    started_names = [
        str(name).strip()
        for name in (started.get("containers") or [])
        if str(name).strip()
    ]
    if target_id == "safeline":
        running = running_container_names()
        names = [name for name in SAFELINE_CONTAINERS if name in running]
        missing = [
            name for name in SAFELINE_REQUIRED_CONTAINERS if name not in names
        ]
        if missing:
            raise PerfFailure(
                "SafeLine CPU pinning could not find required containers: "
                + ", ".join(missing)
            )
        return names
    if not started_names:
        raise PerfFailure(
            f"[{target_id}] start returned no containers for CPU pinning"
        )
    return started_names


def container_host_pids(container: str) -> list[int]:
    result = _docker(["top", container, "-eo", "pid"], timeout=20)
    pids: list[int] = []
    for line in result.stdout.splitlines():
        text = line.strip()
        if text.isdigit():
            pids.append(int(text))
    if not pids:
        raise PerfFailure(
            f"container {container} did not expose any host PIDs for CPU verification"
        )
    return sorted(set(pids))


def verify_containers_affinity(
    containers: Sequence[str],
    target_cpus: Iterable[int],
) -> dict[str, Any]:
    expected = tuple(sorted(set(target_cpus)))
    if not expected:
        raise PerfFailure("target CPU set is empty")
    expected_text = format_cpu_list(expected)
    evidence: dict[str, Any] = {}
    for container in containers:
        configured_raw = _docker(
            [
                "inspect",
                "--format",
                "{{.HostConfig.CpusetCpus}}",
                container,
            ],
            timeout=20,
        ).stdout.strip()
        try:
            configured = set(parse_cpu_list(configured_raw)) if configured_raw else set()
        except ValueError as exc:
            raise PerfFailure(
                f"container {container} reported an invalid cpuset: {configured_raw!r}"
            ) from exc
        if configured != set(expected):
            raise PerfFailure(
                f"container {container} cpuset is "
                f"{format_cpu_list(configured) or 'empty'}, expected {expected_text}"
            )
        pids = container_host_pids(container)
        verified_threads = 0
        observed_masks: set[str] = set()
        for pid in pids:
            item = verify_pid_affinity(
                pid,
                expected,
                label=f"container {container}",
                require_exact=False,
                allow_missing=True,
            )
            verified_threads += int(item["verified_threads"])
            observed_masks.update(str(value) for value in item["observed_cpus"])
        if verified_threads == 0:
            raise PerfFailure(
                f"container {container} exposed no live threads for CPU verification"
            )
        evidence[container] = {
            "configured_cpus": expected_text,
            "pids": len(pids),
            "verified_threads": verified_threads,
            "observed_cpus": sorted(observed_masks),
        }
    return {
        "container_count": len(containers),
        "containers": evidence,
    }


def pin_and_verify_containers(
    containers: Sequence[str],
    target_cpus: Iterable[int],
) -> dict[str, Any]:
    expected = tuple(sorted(set(target_cpus)))
    if not expected:
        raise PerfFailure("target CPU set is empty")
    cpu_text = format_cpu_list(expected)
    for container in containers:
        _docker(["update", "--cpuset-cpus", cpu_text, container], timeout=30)
    evidence = verify_containers_affinity(containers, expected)
    evidence["container_names"] = list(containers)
    evidence["target_cpus"] = list(expected)
    return evidence


def pin_target_containers(
    target_id: str,
    started: Mapping[str, Any],
    target_cpus: Iterable[int],
) -> dict[str, Any]:
    containers = select_target_containers(target_id, started)
    return pin_and_verify_containers(containers, target_cpus)
