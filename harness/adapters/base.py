"""Shared target-adapter contract, lifecycle state, and version helpers."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .. import REPO_ROOT
from ..errors import PerfFailure, UsageError
from . import docker as docker_utils
from .docker import DockerImage

TARGET_ORDER = ("0waf", "safeline", "baota-aawaf", "nginx-modsecurity")
SITE_TARGET_ORDER = ("0waf", "safeline", "aawaf", "modsecurity")
TARGET_TO_SITE = {
    "0waf": "0waf",
    "safeline": "safeline",
    "baota-aawaf": "aawaf",
    "nginx-modsecurity": "modsecurity",
}
SITE_TO_TARGET = {value: key for key, value in TARGET_TO_SITE.items()}

NON_EXACT_VALUES = frozenset(
    {
        "latest",
        "unknown",
        "tbd",
        "todo",
        "n/a",
        "na",
        "placeholder",
        "none",
        "null",
    }
)

_SHA256_RE = re.compile(r"^[a-f0-9]{64}$", re.IGNORECASE)
_DIGEST_RE = re.compile(r"^(?:sha256:)?[a-f0-9]{64}$", re.IGNORECASE)


@dataclass
class ResolveOptions:
    """Operator overrides and workspace configuration for a target operation."""

    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    cache_dir: Path | None = None
    state_dir: Path | None = None
    runtime_dir: Path | None = None
    offline: bool = False
    pull: bool = True
    use_cache: bool = False
    image: str = ""
    image_prefix: str = ""
    image_tag: str = ""
    compose_url: str = ""
    compose_path: Path | None = None
    compose_sha256: str = ""
    trust_compose: bool = False
    urls: dict[str, str] = field(default_factory=dict)
    local_packages: dict[str, Path] = field(default_factory=dict)
    rules_path: Path | None = None
    rules_source: str = ""
    target_port: int | None = None
    upstream_port: int | None = None
    ssl_port: int | None = None
    pack_path: Path | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class TargetBusyError(PerfFailure):
    """Raised when another benchmark target is currently active."""


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def env_value(options: ResolveOptions, name: str) -> str:
    value = options.env.get(name)
    return str(value).strip() if value is not None else ""


def is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


def is_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(_DIGEST_RE.fullmatch(value))


def bare_sha256(value: str) -> str:
    """Return a bare 64-hex SHA-256 from a digest value."""

    if value.lower().startswith("sha256:"):
        return value.split(":", 1)[1].lower()
    return value.lower()


def is_exact_version(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return False
    return stripped.lower() not in NON_EXACT_VALUES


def version_from_evidence(value: str | None) -> str | None:
    if not is_exact_version(value):
        return None
    return str(value).strip()


def version_from_labels(labels: Mapping[str, Any]) -> str | None:
    for key in (
        "org.opencontainers.image.version",
        "0waf.version",
        "io.0waf.version",
    ):
        value = labels.get(key)
        if is_exact_version(value):
            return str(value).strip()
    return None


def tag_version(ref: str) -> str | None:
    """Return an explicit, non-floating version tag, if present."""

    _, tag, digest = docker_utils.image_tag(ref)
    if digest or not tag:
        return None
    if tag.lower() in docker_utils.ROLLING_IMAGE_TAGS:
        return None
    return tag


def ensure_workspace_path(path: Path, *, label: str) -> Path:
    """Resolve a local cache/state path and keep it out of tracked repo files.

    Cache, runtime, and state data may live outside the repository or under
    the git-ignored ``.data/`` directory, never in tracked repository paths.
    """

    resolved = Path(path).expanduser().resolve()
    repo = REPO_ROOT.resolve()
    data_dir = (repo / ".data").resolve()
    inside_repo = resolved == repo or repo in resolved.parents
    inside_data = resolved == data_dir or data_dir in resolved.parents
    if inside_repo and not inside_data:
        raise UsageError(
            f"{label} must be outside the repository or under .data/: {resolved}"
        )
    return resolved


def default_cache_root(env: Mapping[str, str]) -> Path:
    raw = str(env.get("WAF_BENCH_CACHE_DIR", "")).strip()
    if raw:
        return ensure_workspace_path(Path(raw), label="WAF_BENCH_CACHE_DIR")
    return (REPO_ROOT / ".data" / "cache").resolve()


def default_state_root(env: Mapping[str, str]) -> Path:
    raw = str(env.get("WAF_BENCH_STATE_DIR", "")).strip()
    if raw:
        return ensure_workspace_path(Path(raw), label="WAF_BENCH_STATE_DIR")
    return (REPO_ROOT / ".data" / "run-state").resolve()


def write_bytes_atomic(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Write ``data`` through an unpredictable, exclusively-created temp file."""

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temp = Path(temp_name)
    try:
        os.fchmod(fd, mode)
        handle = os.fdopen(fd, "wb")
        fd = -1
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        temp = None
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    finally:
        if temp is not None:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass


def write_json_atomic(path: Path, payload: Any, *, mode: int | None = None) -> None:
    data = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    write_bytes_atomic(path, data, mode=mode if mode is not None else 0o600)


def read_regular_file_bytes(path: Path, *, label: str) -> bytes:
    """Read a regular file without following symlinks."""

    path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags | nofollow)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PerfFailure(f"refusing to read symlink for {label}") from exc
        raise PerfFailure(f"failed to read {label}: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise PerfFailure(
                f"refusing to read non-regular file for {label}"
            )
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            return handle.read()
    finally:
        if fd >= 0:
            os.close(fd)


def read_json_safe(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def load_manifest(target_id: str) -> dict[str, Any]:
    """Load a target manifest from ``targets/<target>/target.json``."""

    if target_id not in TARGET_ORDER:
        raise UsageError(f"unknown target: {target_id}")
    path = REPO_ROOT / "targets" / target_id / "target.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PerfFailure(f"cannot load target manifest {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise PerfFailure(f"target manifest must be an object: {path}")
    if payload.get("name") != target_id:
        raise PerfFailure(
            f"target manifest name mismatch in {path}: {payload.get('name')!r}"
        )
    return payload


class TargetRunLock:
    """Persistent single-target lease across separate CLI invocations.

    A short-lived file lock serialises lease changes, while the owner marker
    persists after ``targetctl start`` exits so a second target cannot start
    until ``stop`` or ``cleanup`` releases it.
    """

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.lock_path = self.state_dir / "active-target.lock"
        self.owner_path = self.state_dir / "active-target.json"

    def _with_lock(self, callback: Any) -> Any:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            return callback()
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def read_owner(self) -> dict[str, Any] | None:
        def _read() -> dict[str, Any] | None:
            data = read_json_safe(self.owner_path)
            return data if isinstance(data, dict) else None

        return self._with_lock(_read)

    def acquire(self, target: str) -> dict[str, Any]:
        def _acquire() -> dict[str, Any]:
            existing = read_json_safe(self.owner_path)
            if isinstance(existing, dict) and existing.get("target"):
                if existing["target"] != target:
                    raise TargetBusyError(
                        "another target is already running: "
                        f"{existing['target']} (only one target may run at a time; "
                        "stop or clean it up first)"
                    )
                raise PerfFailure(
                    f"target {target} is already marked active; run status, stop, "
                    "or cleanup before starting it again"
                )
            owner = {
                "target": target,
                "pid": os.getpid(),
                "started_at": utc_now(),
                "lease_id": uuid.uuid4().hex,
            }
            write_json_atomic(self.owner_path, owner, mode=0o600)
            return owner

        return self._with_lock(_acquire)

    def release(self, target: str) -> dict[str, Any] | None:
        def _release() -> dict[str, Any] | None:
            existing = read_json_safe(self.owner_path)
            if not isinstance(existing, dict):
                return None
            if existing.get("target") != target:
                raise TargetBusyError(
                    "cannot release active target "
                    f"{existing.get('target')!r} while managing {target}"
                )
            try:
                self.owner_path.unlink(missing_ok=True)
            except OSError:
                pass
            return existing

        return self._with_lock(_release)

    @classmethod
    def current_owner(cls, state_dir: Path) -> dict[str, Any] | None:
        return cls(state_dir).read_owner()


def _state_file(state_dir: Path, target: str) -> Path:
    return Path(state_dir) / f"{target}.json"


def read_target_state(state_dir: Path, target: str) -> dict[str, Any] | None:
    data = read_json_safe(_state_file(state_dir, target))
    return data if isinstance(data, dict) else None


def write_target_state(state_dir: Path, target: str, payload: dict[str, Any]) -> None:
    write_json_atomic(_state_file(state_dir, target), payload, mode=0o600)


def source_record(
    kind: str,
    reference: str,
    *,
    url: str | None = None,
    override: str | None = None,
    latest: bool = False,
    resolved_at: str | None = None,
) -> dict[str, Any]:
    return {
        "kind": kind,
        "reference": reference,
        "url": url,
        "override": override,
        "latest": latest,
        "resolved_at": resolved_at or utc_now(),
    }


def image_evidence(
    image: DockerImage,
    *,
    version: str | None = None,
    role: str | None = None,
) -> dict[str, Any]:
    payload = image.to_dict()
    if role is not None:
        payload["role"] = role
    payload["version"] = version
    return payload


class BaseAdapter(ABC):
    """Common prepare/resolve/start/stop/cleanup/status contract."""

    target_id: str = ""
    site_target: str = ""

    def manifest(self) -> dict[str, Any]:
        return load_manifest(self.target_id)

    def cache_dir(self, options: ResolveOptions) -> Path:
        target_env = {
            "0waf": "WAF_BENCH_0WAF_CACHE_DIR",
            "safeline": "WAF_BENCH_SAFELINE_CACHE_DIR",
            "baota-aawaf": "WAF_BENCH_AAWAF_CACHE_DIR",
            "nginx-modsecurity": "WAF_BENCH_MODSECURITY_CACHE_DIR",
        }.get(self.target_id, "")
        raw = env_value(options, target_env) if target_env else ""
        if options.cache_dir is not None:
            return ensure_workspace_path(options.cache_dir, label="--cache-dir")
        if raw:
            return ensure_workspace_path(
                Path(raw), label=target_env
            )
        return ensure_workspace_path(
            default_cache_root(options.env) / self.target_id,
            label="cache_dir",
        )

    def state_dir(self, options: ResolveOptions) -> Path:
        if options.state_dir is not None:
            return ensure_workspace_path(options.state_dir, label="--state-dir")
        return ensure_workspace_path(
            default_state_root(options.env),
            label="WAF_BENCH_STATE_DIR",
        )

    def runtime_dir(self, options: ResolveOptions) -> Path:
        if options.runtime_dir is not None:
            return ensure_workspace_path(options.runtime_dir, label="--runtime-dir")
        return ensure_workspace_path(
            self.state_dir(options) / "runtime" / self.target_id,
            label="runtime_dir",
        )

    @abstractmethod
    def resolve(self, options: ResolveOptions) -> dict[str, Any]:
        """Resolve the current target version, image/package, and evidence."""

    def _prepare(
        self,
        options: ResolveOptions,
        resolution: dict[str, Any],
        state_dir: Path,
        runtime_dir: Path,
    ) -> dict[str, Any]:
        return {
            "target": self.target_id,
            "state": "prepared",
            "site_target": self.site_target,
            "resolution": resolution,
            "cache_dir": str(self.cache_dir(options)),
            "runtime_dir": str(runtime_dir),
            "artifacts": {},
            "updated_at": utc_now(),
        }

    def prepare(self, options: ResolveOptions) -> dict[str, Any]:
        state_dir = self.state_dir(options)
        runtime_dir = self.runtime_dir(options)
        existing = read_target_state(state_dir, self.target_id)
        if existing and existing.get("state") == "running":
            raise PerfFailure(
                f"target {self.target_id} is running; stop or clean it up "
                "before preparing again"
            )
        runtime_dir.mkdir(parents=True, exist_ok=True)
        resolution = self.resolve(options)
        state = self._prepare(options, resolution, state_dir, runtime_dir)
        state.setdefault("target", self.target_id)
        state.setdefault("site_target", self.site_target)
        state["resolution"] = resolution
        state["state"] = "prepared"
        state["updated_at"] = utc_now()
        state["runtime_dir"] = str(runtime_dir)
        state["cache_dir"] = str(self.cache_dir(options))
        write_target_state(state_dir, self.target_id, state)
        return state

    def _start(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        raise PerfFailure(
            f"lifecycle start is not implemented for target {self.target_id}"
        )

    def start(self, options: ResolveOptions) -> dict[str, Any]:
        state_dir = self.state_dir(options)
        lock = TargetRunLock(state_dir)
        owner = lock.acquire(self.target_id)
        state: dict[str, Any] | None = None
        try:
            state = read_target_state(state_dir, self.target_id)
            if state and state.get("state") == "running":
                raise PerfFailure(
                    f"target {self.target_id} state is already running; run stop "
                    "or cleanup before starting it again"
                )
            if (
                not state
                or not isinstance(state.get("resolution"), dict)
                or state.get("state") != "prepared"
            ):
                state = self.prepare(options)
            started = self._start(options, state)
            state.update(started or {})
            state["state"] = "running"
            state["updated_at"] = utc_now()
            state["owner"] = owner
            write_target_state(state_dir, self.target_id, state)
            return {
                "target": self.target_id,
                "state": "running",
                "active_target": owner,
                "ports": state.get("ports") or {},
                "containers": state.get("containers") or [],
                "runtime": self._runtime_status(options, state),
                "resolution": state.get("resolution"),
            }
        except Exception:
            if state and state.get("state") == "prepared":
                state["state"] = "failed"
                state["updated_at"] = utc_now()
                write_target_state(state_dir, self.target_id, state)
            lock.release(self.target_id)
            raise

    def _stop(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        return {}

    def stop(self, options: ResolveOptions) -> dict[str, Any]:
        state_dir = self.state_dir(options)
        lock = TargetRunLock(state_dir)
        owner = lock.read_owner()
        if owner and owner.get("target") != self.target_id:
            raise TargetBusyError(
                f"cannot stop {self.target_id}: {owner.get('target')} is active"
            )
        state = read_target_state(state_dir, self.target_id) or {
            "target": self.target_id,
            "state": "not_initialized",
        }
        stopped = self._stop(options, state) or {}
        if owner and owner.get("target") == self.target_id:
            lock.release(self.target_id)
        state.update(stopped)
        state["state"] = "stopped"
        state["updated_at"] = utc_now()
        write_target_state(state_dir, self.target_id, state)
        return {
            "target": self.target_id,
            "state": "stopped",
            "stopped": stopped,
        }

    def _cleanup(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        runtime_dir = Path(state.get("runtime_dir") or self.runtime_dir(options))
        removed = False
        if runtime_dir.exists():
            self._remove_runtime_tree(runtime_dir, state)
            removed = True
        return {"runtime_removed": removed}

    def _cleanup_image_refs(self, state: dict[str, Any]) -> list[str]:
        resolution = state.get("resolution")
        if not isinstance(resolution, dict):
            return []
        refs: list[str] = []
        image = resolution.get("image")
        if isinstance(image, dict) and isinstance(image.get("ref"), str):
            refs.append(image["ref"])
        images = resolution.get("images")
        if isinstance(images, list):
            for item in images:
                if not isinstance(item, dict):
                    continue
                ref = item.get("ref")
                if isinstance(ref, str) and ref.strip():
                    refs.append(ref)
                    continue
                tags = item.get("repo_tags")
                if isinstance(tags, list):
                    for tag in tags:
                        if isinstance(tag, str) and tag.strip():
                            refs.append(tag)
                            break
        seen: set[str] = set()
        ordered: list[str] = []
        for ref in refs:
            if ref not in seen:
                seen.add(ref)
                ordered.append(ref)
        return ordered

    def _remove_runtime_tree(
        self,
        runtime_dir: Path,
        state: dict[str, Any],
    ) -> None:
        try:
            shutil.rmtree(runtime_dir)
            return
        except PermissionError:
            pass
        # MySQL/PostgreSQL inside target containers can create files owned by
        # container UIDs (for example MySQL uid 999). Remove those files from
        # a disposable root container using an already-pulled target image,
        # then remove the now-empty host-side directory tree.
        for image_ref in self._cleanup_image_refs(state):
            try:
                result = docker_utils.run_docker(
                    [
                        "run",
                        "--rm",
                        "--network",
                        "none",
                        "--user",
                        "0:0",
                        "--entrypoint",
                        "/bin/sh",
                        "-v",
                        f"{runtime_dir}:/cleanup:rw",
                        image_ref,
                        "-c",
                        "rm -rf /cleanup/* /cleanup/.[!.]* /cleanup/..?* "
                        "2>/dev/null || true",
                    ],
                    timeout=120,
                )
            except PerfFailure:
                continue
            if result.returncode != 0:
                continue
            try:
                shutil.rmtree(runtime_dir)
                return
            except PermissionError:
                continue
        if runtime_dir.exists():
            try:
                shutil.rmtree(runtime_dir)
            except OSError as exc:
                raise PerfFailure(
                    f"cannot remove target runtime directory {runtime_dir.name}: {exc}"
                ) from exc

    def cleanup(self, options: ResolveOptions) -> dict[str, Any]:
        state_dir = self.state_dir(options)
        lock = TargetRunLock(state_dir)
        owner = lock.read_owner()
        if owner and owner.get("target") != self.target_id:
            raise TargetBusyError(
                f"cannot clean up {self.target_id}: {owner.get('target')} is active"
            )
        state = read_target_state(state_dir, self.target_id) or {
            "target": self.target_id,
            "state": "not_initialized",
        }
        cleanup_result = self._cleanup(options, state) or {}
        if owner and owner.get("target") == self.target_id:
            lock.release(self.target_id)
        state.update(cleanup_result)
        state["state"] = "cleaned"
        state["updated_at"] = utc_now()
        state.pop("owner", None)
        state["resolution"] = state.get("resolution")
        write_target_state(state_dir, self.target_id, state)
        return {
            "target": self.target_id,
            "state": "cleaned",
            "cleanup": cleanup_result,
        }

    def _runtime_status(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        containers = state.get("containers") or []
        if not containers:
            return {"containers": {}}
        statuses: dict[str, Any] = {}
        for name in containers:
            try:
                statuses[name] = {"running": docker_utils.container_running(name)}
            except PerfFailure as exc:
                statuses[name] = {"running": None, "error": str(exc)}
        return {"containers": statuses}

    def status(
        self,
        options: ResolveOptions,
        *,
        check_runtime: bool = True,
    ) -> dict[str, Any]:
        state_dir = self.state_dir(options)
        owner = TargetRunLock.current_owner(state_dir)
        state = read_target_state(state_dir, self.target_id) or {
            "target": self.target_id,
            "state": "not_initialized",
        }
        runtime = (
            self._runtime_status(options, state) if check_runtime else {"skipped": True}
        )
        resolution = state.get("resolution") if isinstance(state.get("resolution"), dict) else None
        return {
            "target": self.target_id,
            "site_target": self.site_target,
            "state": state.get("state", "not_initialized"),
            "is_active": bool(owner and owner.get("target") == self.target_id),
            "active_target": owner,
            "updated_at": state.get("updated_at"),
            "runtime": runtime,
            "ports": state.get("ports") or {},
            "resolution": resolution,
        }


def get_adapter(target_id: str) -> BaseAdapter:
    """Instantiate the adapter for one of the four target identifiers."""

    if target_id not in TARGET_ORDER:
        raise UsageError(
            f"unknown target {target_id!r}; expected one of "
            + ", ".join(TARGET_ORDER)
        )
    if target_id == "0waf":
        from .zero_waf import ZeroWafAdapter

        return ZeroWafAdapter()
    if target_id == "safeline":
        from .safeline import SafeLineAdapter

        return SafeLineAdapter()
    if target_id == "baota-aawaf":
        from .aawaf import AaWafAdapter

        return AaWafAdapter()
    from .modsecurity import ModSecurityAdapter

    return ModSecurityAdapter()


def list_targets() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for target_id in TARGET_ORDER:
        manifest = load_manifest(target_id)
        items.append(
            {
                "name": target_id,
                "site_target": TARGET_TO_SITE[target_id],
                "product": manifest.get("product"),
                "status": manifest.get("status"),
                "summary": manifest.get("summary"),
                "manifest": f"targets/{target_id}/target.json",
            }
        )
    return items
