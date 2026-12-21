"""Container, process, and CLI helpers for the performance benchmarks."""

from __future__ import annotations

import errno
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from . import REPO_ROOT, TOOLS_DIR, log
from .errors import PerfFailure, PerfSkip, UsageError
from .net import allocate_ports as _allocate_ports
from .net import http_request as _http_request
from .proc import run_command, wait_for as _wait_for
from .targets import ApplianceImage, resolve_appliance_image

CONTAINER_PREFIX = "/tmp/waf-perf"
NGINX_BIN = "/usr/local/sbin/nginx"
NGINX_MODULE = "/usr/local/nginx/modules/ngx_http_waf_module.so"
RUNTIME_DIR_NAMES = (
    "client_body_temp",
    "proxy_temp",
    "fastcgi_temp",
    "uwsgi_temp",
    "scgi_temp",
)
DEFAULT_FORBIDDEN_PORTS = (8080, 8443, 18080)

_DURATION_UNITS = {
    "ns": 1e-9,
    "us": 1e-6,
    "µs": 1e-6,
    "μs": 1e-6,
    "ms": 1e-3,
    "s": 1.0,
    "m": 60.0,
    "h": 3600.0,
}
_DURATION_TOKEN = re.compile(r"([0-9]+(?:\.[0-9]+)?)(ns|us|µs|μs|ms|s|m|h)")
_PLAIN_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?")
_SAFE_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_SAFE_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_SAFE_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DIAGNOSTIC_READ_LIMIT = 4 * 1024 * 1024


def run_logged(
    label: str,
    args: list[Any],
    *,
    cwd: Path | str | None = None,
    log_path: Path | None = None,
    timeout: float | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    result = run_command(args, cwd=cwd, env=env, timeout=timeout)
    combined = result.stdout + result.stderr
    if log_path is not None:
        log_path.write_text(combined, encoding="utf-8", errors="replace")
    if result.returncode != 0:
        tail = "\n".join(combined.strip().splitlines()[-80:])
        raise PerfFailure(
            f"{label} failed (exit {result.returncode})"
            + (f":\n{tail}" if tail else "")
        )
    return result


def perf_tool(
    name: str,
    *args: Any,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    result = run_command([sys.executable, TOOLS_DIR / name, *args])
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-600:]
        raise PerfFailure(f"tools/{name} failed: {detail}")
    return result


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def sha256_hex_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_duration_seconds(value: str) -> float | None:
    text = value.strip()
    if not text:
        return None
    if _PLAIN_NUMBER.fullmatch(text):
        return float(text)
    total = 0.0
    position = 0
    while position < len(text):
        match = _DURATION_TOKEN.match(text, position)
        if match is None:
            return None
        total += float(match.group(1)) * _DURATION_UNITS[match.group(2)]
        position = match.end()
    return total


def normalize_duration(value: str) -> str:
    text = value.strip()
    if _PLAIN_NUMBER.fullmatch(text):
        return f"{text}s"
    return text


def parse_positive_duration(name: str, raw: str) -> tuple[str, float]:
    seconds = parse_duration_seconds(raw)
    if seconds is None or seconds <= 0:
        raise UsageError(f"{name} must be a positive seconds value or Go duration")
    return normalize_duration(raw), seconds


def parse_optional_duration(name: str, raw: str) -> str:
    seconds = parse_duration_seconds(raw)
    if seconds is None:
        raise UsageError(f"{name} must be seconds or a Go duration (0 disables)")
    if seconds == 0:
        return ""
    return normalize_duration(raw)


def parse_positive_int(name: str, value: str) -> int:
    text = value.strip()
    if not re.fullmatch(r"[1-9][0-9]*", text):
        raise UsageError(f"{name} must be a positive integer")
    return int(text)


def parse_nonnegative_int(name: str, value: str) -> int:
    text = value.strip()
    if not re.fullmatch(r"(0|[1-9][0-9]*)", text):
        raise UsageError(f"{name} must be a non-negative integer")
    return int(text)


def c_compiler() -> str:
    return os.environ.get("CC") or "cc"


def require_tools(names: list[str]) -> None:
    missing = [name for name in names if shutil.which(name) is None]
    if missing:
        raise PerfSkip(f"required tool not found: {', '.join(missing)}")


def docker_available() -> tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker CLI not found in PATH"
    result = run_command(["docker", "info"], timeout=15)
    if result.returncode != 0:
        lines = (result.stderr or result.stdout).strip().splitlines()
        detail = lines[-1] if lines else "docker info failed"
        return False, f"Docker daemon is not reachable: {detail}"
    return True, ""


def require_proc() -> None:
    if not Path("/proc/self/stat").is_file():
        raise PerfSkip("/proc is unavailable; worker and RSS checks require /proc")


def install_signal_handlers() -> None:
    """Turn termination signals into KeyboardInterrupt so cleanup runs."""

    def _handle(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    for name in ("SIGTERM", "SIGHUP"):
        signum = getattr(signal, name, None)
        if signum is not None:
            signal.signal(signum, _handle)


def allocate_ports(
    count: int,
    *,
    forbid: tuple[int, ...] = DEFAULT_FORBIDDEN_PORTS,
    attempts: int = 50,
) -> list[int]:
    try:
        return _allocate_ports(
            count,
            bind="127.0.0.1",
            forbidden=forbid,
            attempts=attempts,
        )
    except RuntimeError as exc:
        raise PerfFailure(str(exc)) from exc


def http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
) -> tuple[int, bytes]:
    response = _http_request(
        method,
        url,
        headers=headers,
        body=body,
        timeout=timeout,
    )
    return response.status, response.body


def wait_for(
    predicate: Callable[[], Any],
    *,
    timeout: float = 20.0,
    interval: float = 0.1,
    message: str = "condition",
) -> Any:
    return _wait_for(
        predicate,
        timeout=timeout,
        interval=interval,
        message=message,
        error_cls=PerfFailure,
    )


def wait_for_http(
    url: str,
    *,
    timeout: float = 20.0,
    alive: Callable[[], bool] | None = None,
    name: str = "service",
) -> None:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if alive is not None and not alive():
            raise PerfFailure(f"{name} exited before becoming ready")
        try:
            status, _ = http_request("GET", url, timeout=2.0)
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
        else:
            if status < 500:
                return
            last_error = PerfFailure(f"HTTP {status} from {url}")
        time.sleep(0.1)
    detail = f": {last_error}" if last_error else ""
    raise PerfFailure(f"{name} did not become ready at {url}{detail}")


def fetch_status(
    url: str,
    destination: Path,
    *,
    timeout: float = 15.0,
) -> bytes:
    status, body = http_request("GET", url, timeout=timeout)
    if status != 200:
        raise PerfFailure(f"could not read {url}: HTTP {status}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(body)
    return body


def go_version() -> str:
    result = run_command(["go", "version"], timeout=30)
    fields = result.stdout.split()
    if result.returncode == 0 and len(fields) >= 3:
        return fields[2]
    return "unknown"


def proc_stat(pid: int) -> tuple[str, str] | None:
    try:
        data = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    open_paren = data.find("(")
    close_paren = data.rfind(")")
    if open_paren < 0 or close_paren < 0:
        return None
    fields = data[close_paren + 2 :].split()
    if len(fields) < 2:
        return None
    return data[open_paren + 1 : close_paren], fields[0]


def pid_alive(pid: int) -> bool:
    if not pid:
        return False
    info = proc_stat(pid)
    return info is not None and info[1] not in ("Z", "X")


def wait_pids_gone(pids: list[int], *, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not any(pid_alive(pid) for pid in pids):
            return True
        time.sleep(0.05)
    return not any(pid_alive(pid) for pid in pids)


def _ensure_private_dir(path: Path, mode: int = 0o700) -> Path:
    """Create or verify a real directory owned by the host harness."""

    path = Path(path)
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise PerfFailure(
            f"failed to create private directory {path.name}: {exc}"
        ) from exc
    try:
        fd = os.open(
            path,
            os.O_RDONLY | os.O_DIRECTORY | _SAFE_NOFOLLOW | _SAFE_CLOEXEC,
        )
    except OSError as exc:
        raise PerfFailure(
            f"refusing symlink or non-directory private path: {path.name}"
        ) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise PerfFailure(
                f"refusing non-directory private path: {path.name}"
            )
        os.fchmod(fd, mode)
    finally:
        os.close(fd)
    return path


def prepare_host_log_dir(path: Path) -> Path:
    """Create a host-only diagnostics directory that is never container-mounted."""

    return _ensure_private_dir(path, 0o700)


def _open_regular_for_read(path: Path) -> tuple[int, int]:
    path = Path(path)
    flags = os.O_RDONLY | _SAFE_NOFOLLOW | _SAFE_CLOEXEC | _SAFE_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PerfFailure(f"refusing to read symlink: {path.name}") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise PerfFailure(f"refusing to read non-regular file: {path.name}")
    except BaseException:
        os.close(fd)
        raise
    return fd, info.st_size


def read_regular_file_bytes(
    path: Path,
    *,
    max_bytes: int = 64 * 1024 * 1024,
    tail: bool = False,
) -> bytes:
    """Read a regular file without following symlinks."""

    fd, size = _open_regular_for_read(path)
    try:
        if tail and size > max_bytes:
            os.lseek(fd, size - max_bytes, os.SEEK_SET)
        limit = max_bytes if tail else max_bytes + 1
        data = bytearray()
        while len(data) < limit:
            chunk = os.read(fd, min(1024 * 1024, limit - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if not tail and len(data) > max_bytes:
            raise PerfFailure(
                f"file exceeds the {max_bytes}-byte read limit: {Path(path).name}"
            )
        return bytes(data)
    finally:
        os.close(fd)


def read_regular_file_text_tail(
    path: Path,
    *,
    max_bytes: int = _DIAGNOSTIC_READ_LIMIT,
) -> str:
    return read_regular_file_bytes(path, max_bytes=max_bytes, tail=True).decode(
        "utf-8", errors="replace"
    )


def regular_file_exists(path: Path | None) -> bool:
    if path is None:
        return False
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode)


def safe_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write bytes without following a pre-existing symlink."""

    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=path.parent,
        )
    except OSError as exc:
        raise PerfFailure(f"failed to create temporary file for {path.name}: {exc}") from exc
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, mode)
        handle = os.fdopen(fd, "wb")
        fd = -1
        with handle:
            handle.write(data)
        os.replace(temp_path, path)
        temp_path = None
    except OSError as exc:
        raise PerfFailure(f"failed to write {path.name}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


def safe_write_text(
    path: Path,
    text: str,
    *,
    mode: int = 0o600,
    errors: str = "strict",
) -> None:
    safe_write_bytes(path, text.encode("utf-8", errors=errors), mode=mode)


def safe_copy_file(
    source: Path,
    destination: Path,
    *,
    mode: int = 0o644,
    max_bytes: int = 512 * 1024 * 1024,
) -> None:
    """Copy a regular source file to an atomically replaced destination."""

    source = Path(source)
    destination = Path(destination)
    src_fd, size = _open_regular_for_read(source)
    dst_fd = -1
    temp_path: Path | None = None
    try:
        if size > max_bytes:
            raise PerfFailure(
                f"file exceeds the {max_bytes}-byte copy limit: {source.name}"
            )
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            dst_fd, temp_name = tempfile.mkstemp(
                prefix=f".{destination.name}.",
                suffix=".tmp",
                dir=destination.parent,
            )
        except OSError as exc:
            raise PerfFailure(
                f"failed to create temporary file for {destination.name}: {exc}"
            ) from exc
        temp_path = Path(temp_name)
        os.fchmod(dst_fd, mode)
        remaining = size
        while remaining > 0:
            chunk = os.read(src_fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            os.write(dst_fd, chunk)
            remaining -= len(chunk)
        os.close(dst_fd)
        dst_fd = -1
        os.replace(temp_path, destination)
        temp_path = None
    except OSError as exc:
        raise PerfFailure(f"failed to copy {source.name}: {exc}") from exc
    finally:
        os.close(src_fd)
        if dst_fd >= 0:
            os.close(dst_fd)
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


def dump_file(label: str, path: Path | None, lines: int = 80) -> bool:
    if path is None:
        return False
    path = Path(path)
    try:
        text = read_regular_file_text_tail(path)
    except FileNotFoundError:
        return False
    except (PerfFailure, OSError) as exc:
        print(
            f"--- {label} ({path}) skipped: {exc} ---",
            file=sys.stderr,
        )
        return False
    selected = text.splitlines()[-lines:]
    print(f"--- {label} ({path}) ---", file=sys.stderr)
    if selected:
        print("\n".join(selected), file=sys.stderr)
    return True


def build_go_binary(
    tmp: Path,
    package: str,
    name: str,
    *,
    log_name: str,
    env: dict[str, str] | None = None,
) -> Path:
    binary = tmp / name
    log(f"building {package} in temporary workspace")
    run_logged(
        f"go build {package}",
        ["go", "build", "-o", binary, package],
        cwd=REPO_ROOT,
        log_path=tmp / log_name,
        timeout=600,
        env=env,
    )
    if not binary.is_file():
        raise PerfFailure(f"{name} was not produced at {binary}")
    return binary


def dump_diagnostics(
    tmp: Path,
    nginx: NginxContainer | None,
    *,
    extra_files: tuple[tuple[str, Path, int], ...] = (),
) -> None:
    if nginx is not None:
        error_log = getattr(
            nginx, "error_log", tmp / "nginx-run" / "error.log"
        )
        logs_dir = Path(getattr(nginx, "logs_dir", tmp / "nginx-run-logs"))
        container_log_path = logs_dir / "container.log"
    else:
        error_log = tmp / "nginx-run" / "error.log"
        container_log_path = tmp / "nginx-run-logs" / "container.log"
    files = [
        ("Pack build stderr", tmp / "pack-build.err", 80),
        ("NGINX config test error log", tmp / "nginx-test-run" / "error.log", 80),
        ("NGINX error log", error_log, 120),
        ("NGINX container log", container_log_path, 80),
        ("upstream stderr", tmp / "upstream.err", 80),
        *extra_files,
    ]
    container_log = nginx.logs(120) if nginx is not None else ""
    if not container_log and not any(
        regular_file_exists(path) for _, path, _ in files
    ):
        return
    print("--- diagnostics ---", file=sys.stderr)
    for label, path, lines in files:
        dump_file(label, path, lines)
    if container_log:
        print("--- NGINX container logs ---", file=sys.stderr)
        print(container_log, file=sys.stderr)


class BackgroundProcess:
    def __init__(
        self,
        args: list[Any],
        *,
        cwd: Path | str | None = None,
        stdout_path: Path | None = None,
        stderr_path: Path | None = None,
    ) -> None:
        self.args = [str(arg) for arg in args]
        self.cwd = str(cwd) if cwd is not None else None
        self.stdout_path = stdout_path
        self.stderr_path = stderr_path
        self._stdout = None
        self._stderr = None
        self.proc: subprocess.Popen[bytes] | None = None

    def start(self) -> BackgroundProcess:
        if self.stdout_path is not None:
            self.stdout_path.parent.mkdir(parents=True, exist_ok=True)
            self._stdout = self.stdout_path.open("wb")
            stdout: Any = self._stdout
        else:
            stdout = subprocess.DEVNULL
        if self.stderr_path is not None:
            self.stderr_path.parent.mkdir(parents=True, exist_ok=True)
            self._stderr = self.stderr_path.open("wb")
            stderr: Any = self._stderr
        else:
            stderr = subprocess.DEVNULL
        try:
            self.proc = subprocess.Popen(
                self.args,
                cwd=self.cwd,
                stdout=stdout,
                stderr=stderr,
            )
        except OSError as exc:
            self._close_files()
            raise PerfFailure(f"failed to start {self.args[0]}: {exc}") from exc
        return self

    @property
    def pid(self) -> int:
        if self.proc is None:
            raise PerfFailure("process has not been started")
        return self.proc.pid

    def poll(self) -> int | None:
        if self.proc is None:
            return None
        return self.proc.poll()

    def is_running(self) -> bool:
        return self.poll() is None

    def stop(self, *, timeout: float = 5.0) -> bool:
        if self.proc is None:
            self._close_files()
            return True
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    pass
        stopped = self.proc.poll() is not None
        self._close_files()
        return stopped

    def _close_files(self) -> None:
        for handle in (self._stdout, self._stderr):
            if handle is not None:
                handle.close()
        self._stdout = None
        self._stderr = None


def prepare_runtime_dir(path: Path) -> Path:
    _ensure_private_dir(path, 0o700)
    for name in RUNTIME_DIR_NAMES:
        _ensure_private_dir(Path(path) / name, 0o700)
    return path


def remove_image(image: ApplianceImage | None) -> None:
    if image is not None and image.owned:
        run_command(["docker", "image", "rm", "--force", image.image], timeout=60)


def nginx_config_test(
    image: str,
    workdir: Path,
    conf_name: str,
    runtime_dir: Path,
    *,
    prefix: str = CONTAINER_PREFIX,
) -> tuple[int, str]:
    prepare_runtime_dir(runtime_dir)
    command = f"exec {NGINX_BIN} -t -c /test/{conf_name} -p {prefix}/"
    result = run_command(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{workdir}:/test:ro",
            "-v",
            f"{runtime_dir}:{prefix}",
            "--entrypoint",
            "/bin/sh",
            image,
            "-c",
            command,
        ],
        timeout=60,
    )
    return result.returncode, result.stdout + result.stderr


def _parse_proc_stat_text(pid: int, data: str) -> dict[str, Any] | None:
    open_paren = data.find("(")
    close_paren = data.rfind(")")
    if open_paren < 0 or close_paren < 0:
        return None
    fields = data[close_paren + 2 :].split()
    if len(fields) < 2:
        return None
    try:
        ppid = int(fields[1])
    except ValueError:
        return None
    parsed = {
        "pid": pid,
        "comm": data[open_paren + 1 : close_paren],
        "state": fields[0],
        "ppid": ppid,
    }
    if len(fields) >= 13:
        try:
            utime = int(fields[11])
            stime = int(fields[12])
        except ValueError:
            pass
        else:
            parsed["utime_ticks"] = utime
            parsed["stime_ticks"] = stime
            parsed["cpu_ticks"] = utime + stime
    return parsed


def _rss_entry(pid: int, entry: dict[str, Any] | None) -> dict[str, Any] | None:
    if entry is None or entry.get("stat") is None:
        return None
    values = entry.get("status", {})
    stat = entry["stat"]
    result = {
        "pid": pid,
        "vm_rss_kib": values.get("VmRSS", 0),
        "vm_hwm_kib": values.get("VmHWM", 0),
        "rss_anon_kib": values.get("RssAnon", 0),
        "rss_file_kib": values.get("RssFile", 0),
        "rss_shmem_kib": values.get("RssShmem", 0),
        "vm_size_kib": values.get("VmSize", 0),
    }
    for key in ("utime_ticks", "stime_ticks", "cpu_ticks"):
        if key in stat:
            result[key] = stat[key]
    return result


_CONTAINER_PROC_SCRIPT = r"""
for d in /proc/[0-9]*; do
    [ -r "$d/stat" ] || continue
    pid=${d##*/}
    printf 'PID %s\n' "$pid"
    printf 'STAT '
    cat "$d/stat" 2>/dev/null
    echo
    if [ -r "$d/status" ]; then
        while IFS= read -r line; do
            case "$line" in
                VmRSS:*|VmHWM:*|RssAnon:*|RssFile:*|RssShmem:*|VmSize:*)
                    printf 'STATUS %s\n' "$line"
                    ;;
            esac
        done < "$d/status"
    fi
done
"""


class NginxContainer:
    """Runs the image's NGINX in a host-network container with mounted config."""

    def __init__(
        self,
        image: str,
        *,
        workdir: Path,
        conf_name: str,
        ready_url: str,
        runtime_dir: Path,
        name_prefix: str = "waf-perf-nginx",
        prefix: str = CONTAINER_PREFIX,
    ) -> None:
        self.image = image
        self.workdir = workdir
        self.conf_name = conf_name
        self.ready_url = ready_url
        self.runtime_dir = prepare_runtime_dir(runtime_dir)
        self.logs_dir = prepare_host_log_dir(
            Path(runtime_dir).parent / f"{Path(runtime_dir).name}-logs"
        )
        self.prefix = prefix
        self.name = (
            f"{name_prefix}-{os.getpid()}-{int(time.time() * 1000) % 100000}"
        )
        self.container_id = ""
        self.master_pid = 0
        self.started = False
        self.proc_in_container = False

    def __enter__(self) -> NginxContainer:
        command = f"exec {NGINX_BIN} -c /test/{self.conf_name} -p {self.prefix}/"
        result = run_command(
            [
                "docker",
                "run",
                "-d",
                "--name",
                self.name,
                "--network",
                "host",
                "-v",
                f"{self.workdir}:/test:ro",
                "-v",
                f"{self.runtime_dir}:{self.prefix}",
                "--entrypoint",
                "/bin/sh",
                self.image,
                "-c",
                command,
            ],
            timeout=60,
        )
        if result.returncode != 0:
            raise PerfFailure(
                "failed to start containerized NGINX: "
                f"{(result.stderr or result.stdout).strip()[-400:]}"
            )
        self.container_id = result.stdout.strip()
        self.started = True
        try:
            wait_for_http(
                self.ready_url,
                timeout=30,
                alive=self.is_running,
                name="containerized NGINX",
            )
            self.master_pid = self._inspect_pid()
            if proc_stat(self.master_pid) is not None:
                wait_for(
                    lambda: (proc_stat(self.master_pid) or ("", ""))[0] == "nginx",
                    timeout=5,
                    message="nginx master process",
                )
            else:
                # Docker daemon may run in a sibling PID namespace; read the
                # container's own /proc instead.  The exec'ed nginx is PID 1.
                self.proc_in_container = True
                self.master_pid = 1
                wait_for(
                    lambda: (self._container_proc_stat(self.master_pid) or {}).get("comm")
                    == "nginx",
                    timeout=5,
                    message="nginx master process",
                )
            if not self.is_running():
                raise PerfFailure("containerized NGINX exited after becoming ready")
        except Exception:
            container_log = self.logs(120)
            if container_log:
                try:
                    self.write_container_log(container_log)
                except (OSError, PerfFailure):
                    pass
            self.stop()
            raise
        return self

    def write_container_log(self, text: str) -> Path:
        """Persist container logs in the host-only diagnostics directory."""

        path = self.logs_dir / "container.log"
        safe_write_text(path, text, mode=0o600, errors="replace")
        return path

    def __exit__(self, *_exc: Any) -> None:
        self.stop()

    def _inspect(self, format_text: str) -> subprocess.CompletedProcess[str]:
        target = self.container_id or self.name
        return run_command(
            ["docker", "inspect", "--format", format_text, target],
            timeout=10,
        )

    def _inspect_pid(self) -> int:
        result = self._inspect("{{.State.Pid}}")
        if result.returncode != 0:
            raise PerfFailure(
                f"could not inspect NGINX container PID: {result.stderr.strip()[-300:]}"
            )
        try:
            return int(result.stdout.strip())
        except ValueError as exc:
            raise PerfFailure(
                f"invalid NGINX container PID: {result.stdout!r}"
            ) from exc

    def _container_proc_entries(self) -> dict[int, dict[str, Any]]:
        if not self.container_id:
            return {}
        result = run_command(
            ["docker", "exec", self.container_id, "sh", "-c", _CONTAINER_PROC_SCRIPT],
            timeout=15,
        )
        if result.returncode != 0:
            return {}
        entries: dict[int, dict[str, Any]] = {}
        current: int | None = None
        for line in result.stdout.splitlines():
            if line.startswith("PID "):
                try:
                    current = int(line.split()[1])
                except (IndexError, ValueError):
                    current = None
                if current is not None:
                    entries[current] = {"stat": None, "status": {}}
            elif line.startswith("STAT ") and current is not None:
                entries[current]["stat"] = _parse_proc_stat_text(
                    current, line[5:]
                )
            elif line.startswith("STATUS ") and current is not None:
                key, sep, rest = line[7:].partition(":")
                if not sep:
                    continue
                parts = rest.strip().split()
                if parts:
                    try:
                        entries[current]["status"][key] = int(parts[0])
                    except ValueError:
                        pass
        return entries

    def _container_proc_stat(self, pid: int) -> dict[str, Any] | None:
        return self._container_proc_entries().get(pid, {}).get("stat")

    def pid_alive(self, pid: int) -> bool:
        if self.proc_in_container:
            if not self.container_id:
                return False
            result = run_command(
                [
                    "docker",
                    "exec",
                    self.container_id,
                    "sh",
                    "-c",
                    f"test -d /proc/{pid}",
                ],
                timeout=5,
            )
            if result.returncode != 0:
                return False
            stat = self._container_proc_stat(pid)
            return stat is not None and stat.get("state") not in ("Z", "X")
        return pid_alive(pid)

    def workers_snapshot(self, requested: int) -> tuple[str, dict[str, Any]]:
        if not self.proc_in_container:
            result = perf_tool(
                "proc_workers.py",
                "check",
                self.master_pid,
                requested,
                check=False,
            )
            try:
                payload = json.loads(result.stdout)
            except json.JSONDecodeError as exc:
                raise PerfFailure(
                    f"could not parse proc_workers output: {result.stdout[:300]}"
                ) from exc
            return result.stdout, payload

        deadline = time.monotonic() + 5.0
        entries: dict[int, dict[str, Any]] = {}
        children: list[dict[str, Any]] = []
        master: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            entries = self._container_proc_entries()
            master = entries.get(self.master_pid, {}).get("stat")
            if master is None or master.get("state") == "Z":
                break
            children = [
                entry["stat"]
                for pid, entry in entries.items()
                if pid != self.master_pid
                and entry.get("stat") is not None
                and entry["stat"]["ppid"] == self.master_pid
                and entry["stat"]["state"] != "Z"
            ]
            nginx_children = [item for item in children if item["comm"] == "nginx"]
            if len(nginx_children) == requested:
                children = nginx_children
                break
            time.sleep(0.05)
        nginx_children = [item for item in children if item["comm"] == "nginx"]
        payload = {
            "master_pid": self.master_pid,
            "master_alive": master is not None and master.get("state") != "Z",
            "master_comm": master["comm"] if master else None,
            "requested_workers": requested,
            "observed_workers": len(nginx_children),
            "workers": nginx_children,
            "other_children": [
                item for item in children if item["comm"] != "nginx"
            ],
            "source": "container /proc/<pid>/stat",
        }
        return json.dumps(payload, indent=2), payload

    def snapshot_rss(self) -> dict[str, Any]:
        if not self.proc_in_container:
            result = perf_tool(
                "proc_workers.py", "rss", self.master_pid
            )
            try:
                return json.loads(result.stdout)
            except json.JSONDecodeError as exc:
                raise PerfFailure(
                    f"could not parse proc_workers RSS output: {result.stdout[:300]}"
                ) from exc
        entries = self._container_proc_entries()
        master = _rss_entry(self.master_pid, entries.get(self.master_pid))
        if master is None:
            raise PerfFailure(f"process {self.master_pid} is not running")
        workers = []
        for pid, entry in sorted(entries.items()):
            stat = entry.get("stat")
            if (
                pid != self.master_pid
                and stat is not None
                and stat["ppid"] == self.master_pid
            ):
                item = _rss_entry(pid, entry)
                if item is not None:
                    workers.append(item)
        total_rss = master["vm_rss_kib"] + sum(
            worker["vm_rss_kib"] for worker in workers
        )
        total_cpu = master.get("cpu_ticks", 0) + sum(
            worker.get("cpu_ticks", 0) for worker in workers
        )
        return {
            "master": master,
            "workers": workers,
            "total_rss_kib": total_rss,
            "total_cpu_ticks": total_cpu,
            "note": "summing per-process RSS double-counts shared pages",
        }

    def is_running(self) -> bool:
        if not self.container_id:
            return False
        result = self._inspect("{{.State.Running}}")
        return result.returncode == 0 and result.stdout.strip() == "true"

    def logs(self, tail: int = 120) -> str:
        if not self.container_id:
            return ""
        result = run_command(
            ["docker", "logs", "--tail", str(tail), self.container_id],
            timeout=20,
        )
        if result.returncode != 0:
            return ""
        return result.stdout + result.stderr

    @property
    def error_log(self) -> Path:
        return self.runtime_dir / "error.log"

    def stop(self) -> bool:
        if not self.started and not self.container_id:
            return True
        target = self.container_id or self.name
        run_command(["docker", "stop", "-t", "5", target], timeout=15)
        run_command(["docker", "rm", "--force", target], timeout=15)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            inspect = run_command(["docker", "inspect", target], timeout=5)
            if inspect.returncode != 0 and not self.pid_alive(self.master_pid):
                break
            time.sleep(0.05)
        container_gone = (
            run_command(["docker", "inspect", target], timeout=5).returncode != 0
        )
        master_gone = not self.pid_alive(self.master_pid)
        if container_gone and master_gone:
            self.container_id = ""
        self.started = False
        return container_gone and master_gone


class PerfSession:
    """Temporary workspace and container lifecycle shared by benchmarks."""

    def __init__(
        self,
        prefix: str,
        *,
        diagnostic_files: tuple[tuple[str, str, int], ...] = (),
        image: str | None = None,
    ) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix=prefix)).resolve()
        self.workdir = self.tmp / "work"
        self.image: ApplianceImage | None = None
        self.upstream: BackgroundProcess | None = None
        self.nginx: NginxContainer | None = None
        self.diagnostic_files = diagnostic_files
        self._image_override = image or ""

    def __enter__(self) -> PerfSession:
        try:
            self.image = resolve_appliance_image(image_override=self._image_override)
            write_json(self.tmp / "image.json", self.image.to_dict())
            log(
                f"target image: {self.image.image} "
                f"(id={self.image.image_id}"
                + (
                    f", digest={self.image.digest}"
                    if self.image.digest
                    else ""
                )
                + ")"
            )
            self.workdir.mkdir(parents=True, exist_ok=True)
            self.workdir.chmod(0o755)
        except BaseException as exc:
            self._finish(exc)
            raise
        return self

    def __exit__(
        self,
        _exc_type: Any,
        exc: BaseException | None,
        _tb: Any,
    ) -> None:
        self._finish(exc)

    def start_upstream(self, args: list[Any], *, url: str, name: str) -> None:
        self.upstream = BackgroundProcess(
            args,
            stdout_path=self.tmp / "upstream.out",
            stderr_path=self.tmp / "upstream.err",
        ).start()
        wait_for_http(
            url,
            timeout=20,
            alive=self.upstream.is_running,
            name=name,
        )

    def start_nginx(self, *, ready_url: str) -> NginxContainer:
        if self.image is None:
            raise PerfFailure("appliance image has not been resolved")
        log("checking NGINX configuration with nginx -t in the appliance container")
        config_rc, config_output = nginx_config_test(
            self.image.image,
            self.workdir,
            "nginx.conf",
            self.tmp / "nginx-test-run",
        )
        if config_rc != 0:
            raise PerfFailure(
                "containerized nginx -t failed:\n"
                + "\n".join(config_output.strip().splitlines()[-60:])
            )
        nginx = NginxContainer(
            self.image.image,
            workdir=self.workdir,
            conf_name="nginx.conf",
            ready_url=ready_url,
            runtime_dir=self.tmp / "nginx-run",
        )
        self.nginx = nginx
        nginx.__enter__()
        return nginx

    def stop_upstream(self) -> bool:
        if self.upstream is None:
            return True
        stopped = self.upstream.stop()
        if stopped:
            self.upstream = None
        return stopped

    def stop_nginx(self) -> bool:
        if self.nginx is None:
            return True
        stopped = self.nginx.stop()
        if stopped:
            self.nginx = None
        return stopped

    def _finish(self, exc: BaseException | None) -> None:
        try:
            if isinstance(exc, Exception) and not isinstance(exc, PerfSkip):
                extra_files = tuple(
                    (label, self.tmp / rel, lines)
                    for label, rel, lines in self.diagnostic_files
                )
                dump_diagnostics(
                    self.tmp,
                    self.nginx,
                    extra_files=extra_files,
                )
        finally:
            if self.upstream is not None:
                self.upstream.stop()
                self.upstream = None
            if self.nginx is not None:
                self.nginx.stop()
                self.nginx = None
            remove_image(self.image)
            self.image = None
            shutil.rmtree(self.tmp, ignore_errors=True)
