"""Baota aaWAF target adapter for official public packages."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import tarfile
import tempfile
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from ..errors import PerfFailure, PerfSkip
from . import docker as docker_utils
from . import http as http_utils
from .base import (
    BaseAdapter,
    ResolveOptions,
    env_value,
    is_exact_version,
    sha256_bytes,
    sha256_file,
    source_record,
    tag_version,
    utc_now,
)

_HEX_SUFFIX_RE = re.compile(r"([a-f0-9]{64})(?:\.json)?$", re.IGNORECASE)
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_BENCH_VHOST_NAME = "99-waf-bench.conf"
_BENCH_WAF_CONF_WORKER_LINE = "init_worker_by_lua_file /etc/nginx/waf/worker.lua;"
_BENCH_WAF_CONF_INIT_WORKER = """\
init_worker_by_lua_block {
    -- waf-bench benchmark profile (generated for single-IP corpus replay):
    -- disable persistent source-IP bans and expose silent 444 blocks as the
    -- configured HTTP block response so every sample is evaluated independently.
    if _G.IpInfo then
        _G.IpInfo.drop = function() return true end
    end
    local orig_exit = ngx.exit
    ngx.exit = function(status)
        if status == 444 and _G.Public and _G.WF_RULES then
            local block_status = 403
            if _G.Config and tonumber(_G.Config.black_status) then
                block_status = tonumber(_G.Config.black_status)
                if block_status == 444 then
                    block_status = 403
                end
            end
            return _G.Public.return_html(block_status, _G.WF_RULES.balck_page)
        end
        return orig_exit(status)
    end
    local chunk = assert(loadfile("/etc/nginx/waf/worker.lua"))
    chunk()
}"""
_BENCH_ATTACK_RETRY = 100000000
_BENCH_BLOCK_STATUS = 403
_MAX_TEXT_MEMBER = 64 * 1024
_MAX_MANIFEST_MEMBER = 2 * 1024 * 1024
_MAX_CONFIG_MEMBER = 8 * 1024 * 1024
_MAX_EXTRACT_BYTES = 4 * 1024 * 1024 * 1024
_MAX_EXTRACT_MEMBER_BYTES = 2 * 1024 * 1024 * 1024
_MAX_TMP_BYTES = 4 * 1024 * 1024 * 1024
_MAX_ARCHIVE_MEMBERS = 100_000
_MAX_NESTED_MEMBERS = 100_000
_MAX_NESTED_ARCHIVES = 64
_MAX_ARCHIVE_DEPTH = 16
_MAX_ARCHIVE_PATH_LENGTH = 4096
_MAX_ARCHIVE_SECONDS = 300.0
_ARCHIVE_READ_CHUNK = 1024 * 1024


def _safe_parts(name: str) -> tuple[str, ...]:
    if not isinstance(name, str) or len(name) > _MAX_ARCHIVE_PATH_LENGTH:
        raise PerfFailure("archive member path is too long")
    path = PurePosixPath(name)
    if path.is_absolute():
        raise PerfFailure(f"archive member has an absolute path: {name!r}")
    parts = tuple(part for part in path.parts if part not in ("", "."))
    if not parts or any(part == ".." for part in parts):
        raise PerfFailure(f"archive member has an unsafe path: {name!r}")
    if len(parts) > _MAX_ARCHIVE_DEPTH:
        raise PerfFailure(
            f"archive member path exceeds the depth limit: {name!r}"
        )
    return parts


def _safe_member_name(name: str) -> str:
    parts = _safe_parts(name)
    return "/".join(parts)


def _read_member_bytes(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    *,
    limit: int,
    deadline: float | None = None,
) -> bytes:
    if not member.isfile():
        raise PerfFailure(
            f"archive member {member.name} is not a regular file"
        )
    if member.size > limit:
        raise PerfFailure(
            f"archive member {member.name} exceeds {limit} bytes"
        )
    if deadline is not None:
        _check_archive_deadline(deadline)
    handle = archive.extractfile(member)
    if handle is None:
        raise PerfFailure(f"cannot read archive member {member.name}")
    data = handle.read(limit + 1)
    if deadline is not None:
        _check_archive_deadline(deadline)
    if len(data) > limit:
        raise PerfFailure(
            f"archive member {member.name} exceeds {limit} bytes"
        )
    return data


def _archive_deadline() -> float:
    return time.monotonic() + _MAX_ARCHIVE_SECONDS


def _check_archive_deadline(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise PerfFailure("archive processing exceeded the configured time limit")


class _ArchiveBudget:
    __slots__ = ("max_bytes", "max_members", "deadline", "members", "declared_bytes")

    def __init__(
        self,
        *,
        max_bytes: int,
        max_members: int,
        deadline: float,
    ) -> None:
        self.max_bytes = max_bytes
        self.max_members = max_members
        self.deadline = deadline
        self.members = 0
        self.declared_bytes = 0

    def account(self, member: tarfile.TarInfo) -> None:
        self._check_time()
        self.members += 1
        if self.members > self.max_members:
            raise PerfFailure(
                "archive exceeds the configured member count limit"
            )
        size = int(member.size)
        if size < 0 or size > _MAX_EXTRACT_MEMBER_BYTES:
            raise PerfFailure(
                f"archive member {member.name} exceeds the single-member size limit"
            )
        self.declared_bytes += size
        if self.declared_bytes > self.max_bytes:
            raise PerfFailure(
                "archive exceeds the configured total size limit"
            )

    def _check_time(self) -> None:
        _check_archive_deadline(self.deadline)


def _require_member_type(member: tarfile.TarInfo, *, action: str) -> None:
    if not (member.isfile() or member.isdir()):
        raise PerfFailure(
            f"archive member type is not permitted during {action}: {member.name}"
        )


def _copy_stream_limited(
    source: Any,
    handle: Any,
    *,
    max_bytes: int,
    deadline: float,
    label: str,
    hasher: Any | None = None,
) -> int:
    copied = 0
    while True:
        _check_archive_deadline(deadline)
        chunk = source.read(_ARCHIVE_READ_CHUNK)
        if not chunk:
            return copied
        copied += len(chunk)
        if copied > max_bytes:
            raise PerfFailure(
                f"{label} exceeds the configured size limit"
            )
        handle.write(chunk)
        if hasher is not None:
            hasher.update(chunk)


def inspect_program_archive(path: Path) -> dict[str, Any]:
    """Read ``.ver`` and bundled engine version from the cloudwaf archive."""

    version_path: str | None = None
    version_value: str | None = None
    engine_path: str | None = None
    engine_value: str | None = None
    member_count = 0
    deadline = _archive_deadline()
    budget = _ArchiveBudget(
        max_bytes=_MAX_EXTRACT_BYTES,
        max_members=_MAX_ARCHIVE_MEMBERS,
        deadline=deadline,
    )
    try:
        with tarfile.open(path, "r:gz") as archive:
            for member in archive:
                budget.account(member)
                normalized = _safe_member_name(member.name)
                _require_member_type(member, action="inspection")
                if not member.isfile():
                    continue
                member_count += 1
                parts = PurePosixPath(normalized).parts
                if not parts:
                    continue
                if parts[-1] == ".ver":
                    raw = _read_member_bytes(
                        archive,
                        member,
                        limit=_MAX_TEXT_MEMBER,
                        deadline=deadline,
                    ).decode("utf-8", errors="replace").strip()
                    candidate_ok = bool(raw)
                    preferred = normalized == "console/.ver" or normalized.endswith(
                        "/console/.ver"
                    )
                    if candidate_ok and (version_value is None or preferred):
                        version_path = normalized
                        version_value = raw
                        if preferred:
                            continue
                if normalized.endswith("/waf/version") or normalized == "waf/version":
                    raw = _read_member_bytes(
                        archive,
                        member,
                        limit=_MAX_TEXT_MEMBER,
                        deadline=deadline,
                    ).decode("utf-8", errors="replace").strip()
                    if raw:
                        engine_path = normalized
                        engine_value = raw
    except (OSError, tarfile.TarError) as exc:
        raise PerfFailure(f"failed to inspect cloudwaf archive {path.name}: {exc}") from exc
    if not version_value:
        raise PerfFailure(
            f"cloudwaf archive {path.name} does not contain a non-empty .ver file"
        )
    return {
        "version_file": {"path": version_path, "value": version_value},
        "engine_version_file": (
            {"path": engine_path, "value": engine_value} if engine_value else None
        ),
        "member_count": member_count,
    }


def _find_inner_member(
    members: list[tarfile.TarInfo], config_path: str
) -> tarfile.TarInfo | None:
    normalized = config_path[2:] if config_path.startswith("./") else config_path
    for member in members:
        candidate = (
            member.name[2:] if member.name.startswith("./") else member.name
        )
        if candidate == normalized or member.name == config_path:
            return member
    base = PurePosixPath(normalized).name
    matches = [
        member
        for member in members
        if PurePosixPath(member.name).name == base
    ]
    return matches[0] if len(matches) == 1 else None


def _version_from_image_config(
    config: dict[str, Any],
    repo_tags: list[str],
) -> tuple[str | None, str | None]:
    raw_config = config.get("config")
    labels = raw_config.get("Labels") if isinstance(raw_config, dict) else None
    if isinstance(labels, dict):
        for key in ("org.opencontainers.image.version", "version"):
            value = labels.get(key)
            if is_exact_version(value):
                return str(value).strip(), f"label:{key}"
    for tag in repo_tags:
        value = tag_version(tag)
        if value:
            return value, f"repo_tag:{tag}"
    return None, None


def inspect_image_archive(path: Path) -> list[dict[str, Any]]:
    """Inspect nested image tars and record repo tags plus verified image IDs."""

    results: list[dict[str, Any]] = []
    deadline = _archive_deadline()
    outer_budget = _ArchiveBudget(
        max_bytes=_MAX_EXTRACT_BYTES,
        max_members=_MAX_ARCHIVE_MEMBERS,
        deadline=deadline,
    )
    inner_budget = _ArchiveBudget(
        max_bytes=_MAX_TMP_BYTES,
        max_members=_MAX_NESTED_MEMBERS,
        deadline=deadline,
    )
    nested_count = 0
    tmp_total = 0
    try:
        with tempfile.TemporaryDirectory(prefix="waf-bench-aawaf-images-") as tmp:
            tmp_dir = Path(tmp)
            with tarfile.open(path, "r:gz") as outer:
                for member_index, member in enumerate(outer):
                    outer_budget.account(member)
                    _safe_member_name(member.name)
                    _require_member_type(member, action="inspection")
                    if not member.isfile():
                        continue
                    if not member.name.endswith(".tar"):
                        continue
                    nested_count += 1
                    if nested_count > _MAX_NESTED_ARCHIVES:
                        raise PerfFailure(
                            "image archive exceeds the nested archive count limit"
                        )
                    nested_name = _safe_member_name(member.name)
                    if tmp_total + member.size > _MAX_TMP_BYTES:
                        raise PerfFailure(
                            "image archive exceeds the temporary directory size limit"
                        )
                    nested_path = tmp_dir / f"nested-{member_index}.tar"
                    hasher = hashlib.sha256()
                    source = outer.extractfile(member)
                    if source is None:
                        raise PerfFailure(
                            f"cannot read nested image archive {nested_name}"
                        )
                    with nested_path.open("wb") as handle:
                        copied = _copy_stream_limited(
                            source,
                            handle,
                            max_bytes=_MAX_TMP_BYTES - tmp_total,
                            deadline=deadline,
                            label=f"nested image archive {nested_name}",
                            hasher=hasher,
                        )
                    tmp_total += copied
                    nested_sha = hasher.hexdigest()
                    try:
                        inner = tarfile.open(nested_path, "r:")
                    except (OSError, tarfile.TarError) as exc:
                        raise PerfFailure(
                            f"invalid nested image archive {nested_name}: {exc}"
                        ) from exc
                    with inner:
                        inner_members: list[tarfile.TarInfo] = []
                        for inner_member in inner:
                            inner_budget.account(inner_member)
                            _safe_member_name(inner_member.name)
                            _require_member_type(inner_member, action="inspection")
                            if inner_member.isfile():
                                inner_members.append(inner_member)
                        manifest_member = next(
                            (
                                item
                                for item in inner_members
                                if PurePosixPath(item.name).name == "manifest.json"
                                and item.isfile()
                            ),
                            None,
                        )
                        if manifest_member is None:
                            raise PerfFailure(
                                f"nested image archive {nested_name} has no manifest.json"
                            )
                        try:
                            manifest = json.loads(
                                _read_member_bytes(
                                    inner,
                                    manifest_member,
                                    limit=_MAX_MANIFEST_MEMBER,
                                    deadline=deadline,
                                ).decode("utf-8")
                            )
                        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                            raise PerfFailure(
                                f"invalid manifest.json in {nested_name}: {exc}"
                            ) from exc
                        if not isinstance(manifest, list):
                            raise PerfFailure(
                                f"manifest.json in {nested_name} must be an array"
                            )
                        for entry in manifest:
                            if not isinstance(entry, dict):
                                continue
                            repo_tags = [
                                str(tag)
                                for tag in (entry.get("RepoTags") or [])
                                if str(tag).strip()
                            ]
                            config_path = entry.get("Config")
                            if not isinstance(config_path, str) or not config_path:
                                raise PerfFailure(
                                    f"image entry in {nested_name} has no Config path"
                                )
                            config_member = _find_inner_member(
                                inner_members, config_path
                            )
                            if config_member is None or not config_member.isfile():
                                raise PerfFailure(
                                    f"config blob {config_path} missing from {nested_name}"
                                )
                            config_bytes = _read_member_bytes(
                                inner,
                                config_member,
                                limit=_MAX_CONFIG_MEMBER,
                                deadline=deadline,
                            )
                            config_sha = sha256_bytes(config_bytes)
                            expected_match = _HEX_SUFFIX_RE.search(config_path)
                            if expected_match and expected_match.group(1).lower() != config_sha:
                                raise PerfFailure(
                                    f"config digest mismatch in {nested_name}: "
                                    f"{config_path} does not match computed {config_sha}"
                                )
                            image_id = f"sha256:{config_sha}"
                            try:
                                config_doc = json.loads(config_bytes.decode("utf-8"))
                            except (UnicodeDecodeError, json.JSONDecodeError):
                                config_doc = {}
                            if not isinstance(config_doc, dict):
                                config_doc = {}
                            raw_config = config_doc.get("config")
                            labels: dict[str, str] = {}
                            if isinstance(raw_config, dict) and isinstance(
                                raw_config.get("Labels"), dict
                            ):
                                labels = {
                                    str(k): str(v)
                                    for k, v in raw_config["Labels"].items()
                                    if v is not None
                                }
                            version, version_basis = _version_from_image_config(
                                config_doc, repo_tags
                            )
                            results.append(
                                {
                                    "ref": (repo_tags[0] if repo_tags else nested_name),
                                    "archive_member": nested_name,
                                    "archive_sha256": nested_sha,
                                    "repo_tags": repo_tags,
                                    "image_id": image_id,
                                    "digest": image_id,
                                    "digest_kind": "image_id",
                                    "config_digest": image_id,
                                    "config_path": config_path,
                                    "architecture": config_doc.get("architecture") or None,
                                    "os": config_doc.get("os") or None,
                                    "created": config_doc.get("created") or None,
                                    "version": version,
                                    "version_basis": version_basis,
                                    "labels": labels,
                                    "layers": len(entry.get("Layers") or []),
                                }
                            )
    except (OSError, tarfile.TarError) as exc:
        raise PerfFailure(f"failed to inspect image archive {path.name}: {exc}") from exc
    if not results:
        raise PerfFailure(
            f"image archive {path.name} contains no nested image tar with manifest.json"
        )
    return results


def _extract_member(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    destination: Path,
    *,
    total_bytes: list[int],
    deadline: float,
) -> None:
    _require_member_type(member, action="extraction")
    parts = _safe_parts(member.name)
    target = destination.joinpath(*parts)
    if member.isdir():
        target.mkdir(parents=True, exist_ok=True)
        os.chmod(target, member.mode & 0o777 or 0o755)
        return
    if member.size > _MAX_EXTRACT_MEMBER_BYTES:
        raise PerfFailure(
            f"archive member {member.name} exceeds the single-member size limit"
        )
    destination_real = destination.resolve()
    parent_real = target.parent.resolve()
    if parent_real != destination_real and destination_real not in parent_real.parents:
        raise PerfFailure(
            f"archive member escapes destination: {member.name}"
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        target_info = os.lstat(target)
    except FileNotFoundError:
        target_info = None
    if target_info is not None and stat.S_ISLNK(target_info.st_mode):
        raise PerfFailure(
            f"refusing to overwrite symlink destination for {member.name}"
        )
    if target_info is not None and stat.S_ISDIR(target_info.st_mode):
        raise PerfFailure(
            f"archive file collides with an existing directory: {member.name}"
        )
    remaining = _MAX_EXTRACT_BYTES - total_bytes[0]
    if member.size > remaining:
        raise PerfFailure("archive extraction exceeds the configured size limit")
    source = archive.extractfile(member)
    if source is None:
        raise PerfFailure(f"cannot extract member {member.name}")
    with target.open("wb") as handle:
        copied = _copy_stream_limited(
            source,
            handle,
            max_bytes=remaining,
            deadline=deadline,
            label=f"archive member {member.name}",
        )
    total_bytes[0] += copied
    os.chmod(target, member.mode & 0o777 or 0o644)


def extract_program_archive(path: Path, destination: Path) -> dict[str, Any]:
    """Safely extract the program archive into an external runtime directory."""

    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    total_bytes = [0]
    files = 0
    deadline = _archive_deadline()
    budget = _ArchiveBudget(
        max_bytes=_MAX_EXTRACT_BYTES,
        max_members=_MAX_ARCHIVE_MEMBERS,
        deadline=deadline,
    )
    try:
        with tarfile.open(path, "r:gz") as archive:
            for member in archive:
                budget.account(member)
                _extract_member(
                    archive,
                    member,
                    destination,
                    total_bytes=total_bytes,
                    deadline=deadline,
                )
                if member.isfile():
                    files += 1
    except (OSError, tarfile.TarError) as exc:
        raise PerfFailure(f"failed to extract cloudwaf archive: {exc}") from exc
    return {"files": files, "bytes": total_bytes[0]}


def extract_image_archives(path: Path, destination: Path) -> list[dict[str, Any]]:
    """Extract nested image tars from the images package for docker load."""

    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    extracted: list[dict[str, Any]] = []
    deadline = _archive_deadline()
    budget = _ArchiveBudget(
        max_bytes=_MAX_EXTRACT_BYTES,
        max_members=_MAX_ARCHIVE_MEMBERS,
        deadline=deadline,
    )
    tmp_total = 0
    try:
        with tarfile.open(path, "r:gz") as outer:
            for index, member in enumerate(outer):
                budget.account(member)
                normalized = _safe_member_name(member.name)
                _require_member_type(member, action="extraction")
                if not member.isfile() or not member.name.endswith(".tar"):
                    continue
                if len(extracted) >= _MAX_NESTED_ARCHIVES:
                    raise PerfFailure(
                        "image archive exceeds the nested archive count limit"
                    )
                if tmp_total + member.size > _MAX_TMP_BYTES:
                    raise PerfFailure(
                        "image archive exceeds the temporary directory size limit"
                    )
                base = _SAFE_NAME_RE.sub("_", PurePosixPath(normalized).name)
                if not base.endswith(".tar"):
                    base += ".tar"
                target = destination / f"{index:02d}-{base}"
                hasher = hashlib.sha256()
                source = outer.extractfile(member)
                if source is None:
                    raise PerfFailure(f"cannot read image archive {normalized}")
                with target.open("wb") as handle:
                    size = _copy_stream_limited(
                        source,
                        handle,
                        max_bytes=_MAX_TMP_BYTES - tmp_total,
                        deadline=deadline,
                        label=f"image archive {normalized}",
                        hasher=hasher,
                    )
                tmp_total += size
                extracted.append(
                    {
                        "archive_member": normalized,
                        "path": str(target),
                        "sha256": hasher.hexdigest(),
                        "size_bytes": size,
                    }
                )
    except (OSError, tarfile.TarError) as exc:
        raise PerfFailure(f"failed to extract image archive: {exc}") from exc
    if not extracted:
        raise PerfFailure("image archive contains no nested *.tar image files")
    return extracted


def configure_benchmark_vhost(
    program_dir: Path,
    *,
    site_port: int,
    upstream_url: str,
) -> Path:
    """Write the benchmark vhost and disable package default 80/443 vhosts."""

    program_dir = Path(program_dir)
    vhost_dir = program_dir / "nginx" / "conf.d" / "vhost"
    vhost_dir.mkdir(parents=True, exist_ok=True)
    backup_dir = program_dir.parent / "vhost-defaults-backup"
    backup_dir.mkdir(parents=True, exist_ok=True)
    for existing in sorted(vhost_dir.glob("*.conf")):
        if existing.name == _BENCH_VHOST_NAME:
            continue
        destination = backup_dir / existing.name
        if destination.exists():
            destination.unlink()
        shutil.move(str(existing), str(destination))
    parsed = urlsplit(upstream_url.rstrip("/"))
    if parsed.scheme != "http" or not parsed.hostname:
        raise PerfFailure(
            "aaWAF benchmark upstream must be an http://host:port URL"
        )
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port or 80
    vhost = (
        "upstream waf_bench_upstream {\n"
        f"    server {host}:{port};\n"
        "    keepalive 128;\n"
        "}\n\n"
        "server {\n"
        f"    listen 127.0.0.1:{int(site_port)};\n"
        "    server_name _;\n"
        "    location / {\n"
        "        proxy_pass http://waf_bench_upstream;\n"
        "        proxy_http_version 1.1;\n"
        '        proxy_set_header Connection "";\n'
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_read_timeout 120s;\n"
        "        proxy_send_timeout 120s;\n"
        "    }\n"
        "}\n"
    )
    destination_vhost = vhost_dir / _BENCH_VHOST_NAME
    destination_vhost.write_text(vhost, encoding="utf-8")
    return destination_vhost


def set_worker_processes(program_dir: Path, workers: int) -> Path:
    """Pin aaWAF OpenResty worker_processes for the benchmark run."""

    if not isinstance(workers, int) or workers <= 0:
        raise PerfFailure("aaWAF worker_processes must be a positive integer")
    nginx_conf = Path(program_dir) / "nginx" / "conf" / "nginx.conf"
    if not nginx_conf.is_file():
        raise PerfFailure("aaWAF nginx.conf is missing")
    try:
        text = nginx_conf.read_text(encoding="utf-8")
    except OSError as exc:
        raise PerfFailure(f"failed to read aaWAF nginx.conf: {exc}") from exc
    pattern = re.compile(
        r"^[ \t]*#?[ \t]*worker_processes[ \t]+[^;\r\n]+;",
        re.MULTILINE,
    )
    if pattern.search(text) is None:
        raise PerfFailure(
            "aaWAF nginx.conf has no worker_processes directive to pin"
        )
    nginx_conf.write_text(
        pattern.sub(f"worker_processes {workers};", text, count=1),
        encoding="utf-8",
    )
    return nginx_conf


def set_client_body_buffer_size(
    program_dir: Path,
    buffer_size: str = "20m",
) -> Path:
    """Normalize aaWAF's body buffer for the benchmark body scenarios."""

    value = buffer_size.strip()
    if not value:
        raise PerfFailure("aaWAF client_body_buffer_size must not be empty")
    nginx_conf = Path(program_dir) / "nginx" / "conf" / "nginx.conf"
    if not nginx_conf.is_file():
        raise PerfFailure("aaWAF nginx.conf is missing")
    try:
        text = nginx_conf.read_text(encoding="utf-8")
    except OSError as exc:
        raise PerfFailure(f"failed to read aaWAF nginx.conf: {exc}") from exc
    pattern = re.compile(
        r"^([ \t]*)client_body_buffer_size[ \t]+[^;\r\n]+;",
        re.MULTILINE,
    )
    if pattern.search(text) is None:
        raise PerfFailure(
            "aaWAF nginx.conf has no client_body_buffer_size directive"
        )
    nginx_conf.write_text(
        pattern.sub(rf"\g<1>client_body_buffer_size {value};", text, count=1),
        encoding="utf-8",
    )
    return nginx_conf


def set_client_header_buffers(
    program_dir: Path,
    *,
    header_size: str = "8k",
    large_buffers: str = "4 64k",
) -> Path:
    """Normalize aaWAF's request header buffers for benchmarks."""

    header_value = header_size.strip()
    large_value = large_buffers.strip()
    if not header_value or not large_value:
        raise PerfFailure("aaWAF header buffer values must not be empty")
    nginx_conf = Path(program_dir) / "nginx" / "conf" / "nginx.conf"
    if not nginx_conf.is_file():
        raise PerfFailure("aaWAF nginx.conf is missing")
    try:
        text = nginx_conf.read_text(encoding="utf-8")
    except OSError as exc:
        raise PerfFailure(f"failed to read aaWAF nginx.conf: {exc}") from exc
    header_pattern = re.compile(
        r"^([ \t]*)client_header_buffer_size[ \t]+[^;\r\n]+;",
        re.MULTILINE,
    )
    large_pattern = re.compile(
        r"^([ \t]*)large_client_header_buffers[ \t]+[^;\r\n]+;",
        re.MULTILINE,
    )
    if header_pattern.search(text) is None or large_pattern.search(text) is None:
        raise PerfFailure(
            "aaWAF nginx.conf has no header buffer directives to normalize"
        )
    updated = header_pattern.sub(
        rf"\g<1>client_header_buffer_size {header_value};",
        text,
        count=1,
    )
    updated = large_pattern.sub(
        rf"\g<1>large_client_header_buffers {large_value};",
        updated,
        count=1,
    )
    nginx_conf.write_text(updated, encoding="utf-8")
    return nginx_conf


def configure_benchmark_runtime(program_dir: Path) -> dict[str, Any]:
    """Apply the single-IP corpus-replay profile to an extracted aaWAF tree.

    The BlazeHTTP corpus is replayed from one loopback client, so aaWAF's
    stateful single-IP protections would otherwise turn all samples after a
    hard-block detection into silent connection closes. Disable persistent
    source-IP bans and map aaWAF's silent-drop status 444 to its configured
    HTTP block status; detection rules themselves remain unchanged.
    """

    program_dir = Path(program_dir)
    config_path = (
        program_dir / "nginx" / "conf.d" / "waf" / "config" / "config.json"
    )
    waf_conf_path = program_dir / "nginx" / "conf.d" / "waf.conf"
    if not config_path.is_file():
        raise PerfFailure(f"aaWAF config file is missing: {config_path}")
    if not waf_conf_path.is_file():
        raise PerfFailure(f"aaWAF waf.conf is missing: {waf_conf_path}")
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PerfFailure(f"aaWAF config.json is invalid: {exc}") from exc
    if not isinstance(config, dict):
        raise PerfFailure("aaWAF config.json must be an object")

    config["black_status"] = _BENCH_BLOCK_STATUS

    cc = config.get("cc")
    if not isinstance(cc, dict):
        cc = {}
        config["cc"] = cc
    cc["open"] = False
    cc["status"] = _BENCH_BLOCK_STATUS

    attacks = config.get("number_attacks")
    if not isinstance(attacks, dict):
        attacks = {}
        config["number_attacks"] = attacks
    attacks["retry"] = _BENCH_ATTACK_RETRY

    upload = config.get("file_upload")
    if not isinstance(upload, dict):
        upload = {}
        config["file_upload"] = upload
    upload["status"] = _BENCH_BLOCK_STATUS

    try:
        config_path.write_text(
            json.dumps(config, indent="\t", ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        waf_conf = waf_conf_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PerfFailure(f"failed to update aaWAF runtime config: {exc}") from exc

    if _BENCH_WAF_CONF_WORKER_LINE in waf_conf:
        waf_conf = waf_conf.replace(
            _BENCH_WAF_CONF_WORKER_LINE,
            _BENCH_WAF_CONF_INIT_WORKER,
            1,
        )
    elif "waf-bench benchmark profile" not in waf_conf:
        raise PerfFailure(
            "aaWAF waf.conf has no init_worker_by_lua_file worker directive"
        )
    try:
        waf_conf_path.write_text(waf_conf, encoding="utf-8")
    except OSError as exc:
        raise PerfFailure(f"failed to update aaWAF waf.conf: {exc}") from exc

    return {
        "name": "single-ip-blazehttp-profile",
        "block_http_status": _BENCH_BLOCK_STATUS,
        "cc_open": False,
        "number_attacks_retry": _BENCH_ATTACK_RETRY,
        "file_upload_status": _BENCH_BLOCK_STATUS,
        "persistent_ip_ban": False,
        "silent_block_status_mapped": True,
    }


class AaWafAdapter(BaseAdapter):
    target_id = "baota-aawaf"
    site_target = "aawaf"

    def __init__(self) -> None:
        self._resolved_paths: dict[str, Path] = {}

    def _acquire_package(
        self,
        options: ResolveOptions,
        *,
        key: str,
        label: str,
        url: str,
        local_env: str,
        url_env: str,
        local_flag: str,
        url_flag: str,
        default_name: str,
    ) -> tuple[Path, dict[str, Any], str | None]:
        local_override = options.local_packages.get(key)
        local_origin = f"flag:{local_flag}"
        if local_override is None:
            env_local = env_value(options, local_env)
            if env_local:
                local_override = Path(env_local)
                local_origin = f"env:{local_env}"
        if local_override is not None:
            local_path = Path(local_override).expanduser().resolve()
            if not local_path.is_file():
                raise PerfFailure(
                    f"aaWAF {label} local package not found: {local_path}"
                )
            digest = sha256_file(local_path)
            public = {
                **source_record(
                    "local-package",
                    local_path.name,
                    override=local_origin,
                    latest=False,
                ),
                "sha256": digest,
                "size_bytes": local_path.stat().st_size,
            }
            return local_path, public, None

        env_url = env_value(options, url_env)
        if options.urls.get(key, "").strip():
            url = options.urls[key].strip()
            override: str | None = f"flag:{url_flag}"
        elif env_url:
            url = env_url
            override = f"env:{url_env}"
        else:
            override = None
        cache_dir = self.cache_dir(options) / "packages"
        cache_dir.mkdir(parents=True, exist_ok=True)
        filename = http_utils.safe_filename_from_url(url, default_name)
        cache_path = cache_dir / filename

        if options.offline or options.use_cache:
            if not cache_path.is_file():
                raise PerfSkip(
                    f"aaWAF {label} package is not cached for offline resolution: "
                    f"{cache_path}"
                )
            digest = sha256_file(cache_path)
            public = {
                **source_record(
                    "cached-package",
                    url,
                    url=url,
                    override=override,
                    latest=True,
                ),
                "sha256": digest,
                "size_bytes": cache_path.stat().st_size,
                "cache_file": filename,
            }
            return cache_path, public, url

        downloaded = http_utils.download_file(url, cache_path, timeout=900.0)
        public = {
            **source_record(
                "official-package",
                url,
                url=url,
                override=override,
                latest=True,
            ),
            "sha256": downloaded["sha256"],
            "size_bytes": downloaded["size_bytes"],
            "cache_file": filename,
            "etag": downloaded.get("etag"),
            "last_modified": downloaded.get("last_modified"),
        }
        return cache_path, public, url

    def resolve(self, options: ResolveOptions) -> dict[str, Any]:
        manifest = self.manifest()
        resolution = manifest.get("version_resolution", {})
        defaults = resolution.get("defaults") or {}
        cloudwaf_url = str(
            defaults.get(
                "cloudwaf_url",
                "https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz",
            )
        )
        images_url = str(
            defaults.get(
                "images_url",
                "https://download.bt.cn/cloudwaf/package/"
                "btwaf_mysql_openresty-latest.tar.gz",
            )
        )
        program_path, program_source, _ = self._acquire_package(
            options,
            key="cloudwaf",
            label="program",
            url=cloudwaf_url,
            local_env="WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE",
            url_env="WAF_BENCH_AAWAF_CLOUDWAF_URL",
            local_flag="--cloudwaf-package",
            url_flag="--cloudwaf-url",
            default_name="cloudwaf-latest.tar.gz",
        )
        images_path, images_source, _ = self._acquire_package(
            options,
            key="images",
            label="image",
            url=images_url,
            local_env="WAF_BENCH_AAWAF_IMAGES_PACKAGE",
            url_env="WAF_BENCH_AAWAF_IMAGES_URL",
            local_flag="--images-package",
            url_flag="--images-url",
            default_name="btwaf_mysql_openresty-latest.tar.gz",
        )
        self._resolved_paths = {"cloudwaf": program_path, "images": images_path}

        program_info = inspect_program_archive(program_path)
        images = inspect_image_archive(images_path)
        version_file = program_info["version_file"]
        engine_file = program_info.get("engine_version_file")
        version = version_file["value"].strip()
        if not is_exact_version(version):
            version = None
        engine_version = (
            engine_file["value"].strip() if isinstance(engine_file, dict) else None
        )
        if not is_exact_version(engine_version):
            engine_version = None

        missing: list[str] = []
        evidence: list[str] = []
        if version:
            evidence.append(
                f"file:{version_file['path']}={version}"
            )
        else:
            missing.append("version")
        if engine_version:
            evidence.append(
                f"file:{engine_file['path']}={engine_version}"
            )
        else:
            missing.append("rules.version")

        now = utc_now()
        program_sha = program_source["sha256"]
        images_sha = images_source["sha256"]
        for image in images:
            if image.get("image_id"):
                evidence.append(
                    f"image:{','.join(image.get('repo_tags') or []) or image['archive_member']}"
                    f"={image['image_id']}"
                )

        return {
            "name": self.target_id,
            "site_target": self.site_target,
            "product": manifest.get("product", "宝塔 aaWAF"),
            "version": version,
            "digest": f"sha256:{program_sha}",
            "digest_kind": "package_sha256",
            "source": program_source,
            "packages": {
                "cloudwaf": program_source,
                "images": images_source,
            },
            "version_file": version_file,
            "images": images,
            "resident": {
                "name": "btwaf-console",
                "version": version,
                "engine_version": engine_version,
                "nginx_version": None,
            },
            "rules": {
                "source": "bundled in cloudwaf program package",
                "version": engine_version,
                "sha256": None,
                "bundled": True,
                "version_file": engine_file,
            },
            "version_evidence": evidence,
            "missing_evidence": sorted(set(missing)),
            "resolved_at": now,
        }

    def _prepare(
        self,
        options: ResolveOptions,
        resolution: dict[str, Any],
        state_dir: Path,
        runtime_dir: Path,
    ) -> dict[str, Any]:
        state = super()._prepare(options, resolution, state_dir, runtime_dir)
        program_path = self._resolved_paths.get("cloudwaf")
        images_path = self._resolved_paths.get("images")
        if program_path is None or images_path is None:
            # Rebuild paths from the package sources only if necessary.
            raise PerfFailure(
                "aaWAF package paths unavailable; run prepare through the adapter"
            )
        program_dir = runtime_dir / "program"
        if program_dir.exists():
            shutil.rmtree(program_dir)
        program_extract = extract_program_archive(program_path, program_dir)
        images_dir = runtime_dir / "images"
        if images_dir.exists():
            shutil.rmtree(images_dir)
        extracted_images = extract_image_archives(images_path, images_dir)
        for name in ("nginx/logs", "nginx/conf.d", "nginx/conf", "wwwroot"):
            (program_dir / name).mkdir(parents=True, exist_ok=True)
        (program_dir / "nginx" / "logs").mkdir(parents=True, exist_ok=True)
        (program_dir / "mysql" / "log").mkdir(parents=True, exist_ok=True)
        (program_dir / "mysql" / "data").mkdir(parents=True, exist_ok=True)
        (program_dir / "mysql" / "conf").mkdir(parents=True, exist_ok=True)
        benchmark_profile = configure_benchmark_runtime(program_dir)
        workers_raw = options.extra.get("nginx_workers")
        workers = int(workers_raw) if workers_raw is not None else None
        if workers is not None:
            set_worker_processes(program_dir, workers)
            set_client_body_buffer_size(program_dir)
            set_client_header_buffers(program_dir)
        state["artifacts"] = {
            "program_dir": str(program_dir),
            "images_dir": str(images_dir),
            "images_tar": str(images_path),
            "cloudwaf_tar": str(program_path),
            "nested_images": extracted_images,
            "program_extract": program_extract,
            "benchmark_profile": benchmark_profile,
            "worker_processes": workers,
        }
        return state

    def _start(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        artifacts = state.get("artifacts") or {}
        nested_images = artifacts.get("nested_images") or []
        if not nested_images or not artifacts.get("program_dir"):
            raise PerfFailure("aaWAF packages are not prepared; run prepare first")
        for image_archive in nested_images:
            path = Path(image_archive["path"])
            result = docker_utils.run_docker(
                ["load", "-i", str(path)], timeout=600
            )
            if result.returncode != 0:
                detail = (result.stderr or result.stdout).strip()[-400:]
                raise PerfFailure(
                    f"docker load failed for {path.name}"
                    + (f": {detail}" if detail else "")
                )

        images = (state.get("resolution") or {}).get("images") or []
        openresty_tag = next(
            (
                tag
                for image in images
                for tag in (image.get("repo_tags") or [])
                if "openresty" in tag.lower()
            ),
            None,
        )
        mysql_tag = next(
            (
                tag
                for image in images
                for tag in (image.get("repo_tags") or [])
                if "mysql" in tag.lower()
            ),
            None,
        )
        if not openresty_tag or not mysql_tag:
            raise PerfFailure(
                "aaWAF image archive did not expose openresty and mysql repo tags"
            )
        program_dir = Path(artifacts["program_dir"])
        site_port_raw = options.extra.get("site_port")
        upstream_url = str(options.extra.get("upstream_url") or "").strip()
        if site_port_raw is not None and upstream_url:
            configure_benchmark_vhost(
                program_dir,
                site_port=int(site_port_raw),
                upstream_url=upstream_url,
            )
        mysql_port = int(
            options.extra.get("mysql_port")
            or env_value(options, "WAF_BENCH_AAWAF_MYSQL_PORT")
            or 33060
        )
        suffix = uuid.uuid4().hex[:8]
        mysql_name = f"waf-bench-aawaf-mysql-{suffix}"
        openresty_name = f"waf-bench-aawaf-openresty-{suffix}"
        password = secrets.token_urlsafe(24)
        mysql_result = docker_utils.run_docker(
            [
                "run",
                "-d",
                "--name",
                mysql_name,
                "--restart=no",
                "-p",
                f"127.0.0.1:{mysql_port}:3306",
                "-v",
                f"{program_dir / 'mysql' / 'log'}:/var/log/mysql",
                "-v",
                f"{program_dir / 'mysql' / 'data'}:/var/lib/mysql",
                "-v",
                f"{program_dir / 'mysql' / 'conf'}:/etc/mysql",
                "-e",
                f"MYSQL_ROOT_PASSWORD={password}",
                "--hostname",
                "cloudwaf_mysql",
                mysql_tag,
            ],
            timeout=120,
        )
        if mysql_result.returncode != 0:
            detail = (mysql_result.stderr or mysql_result.stdout).strip()[-400:]
            raise PerfFailure(
                "failed to start aaWAF MySQL container"
                + (f": {detail}" if detail else "")
            )
        try:
            openresty_result = docker_utils.run_docker(
                [
                    "run",
                    "-d",
                    "--name",
                    openresty_name,
                    "--network",
                    "host",
                    "--restart=no",
                    "--ulimit",
                    "nofile=1000001:1000001",
                    "--ulimit",
                    "core=0",
                    "-v",
                    f"{program_dir / 'nginx' / 'logs'}:/usr/local/openresty/nginx/logs",
                    "-v",
                    f"{program_dir / 'nginx' / 'logs'}:/www/wwwlogs",
                    "-v",
                    f"{program_dir / 'wwwroot'}:/www/wwwroot",
                    "-v",
                    f"{program_dir / 'nginx' / 'conf.d'}:/etc/nginx",
                    "-v",
                    f"{program_dir / 'nginx' / 'conf'}:/usr/local/openresty/nginx/conf",
                    "--hostname",
                    "cloudwaf_nginx",
                    openresty_tag,
                ],
                timeout=120,
            )
            if openresty_result.returncode != 0:
                detail = (
                    openresty_result.stderr or openresty_result.stdout
                ).strip()[-400:]
                raise PerfFailure(
                    "failed to start aaWAF OpenResty container"
                    + (f": {detail}" if detail else "")
                )
        except Exception:
            docker_utils.run_docker(["rm", "-f", mysql_name], timeout=60)
            raise
        containers = [mysql_name, openresty_name]
        running = {
            name: docker_utils.container_running(name) for name in containers
        }
        if not all(running.values()):
            for name in reversed(containers):
                docker_utils.run_docker(["rm", "-f", name], timeout=60)
            raise PerfFailure(
                "aaWAF container exited after start: "
                + ", ".join(name for name, ok in running.items() if not ok)
            )
        return {
            "containers": containers,
            "ports": {
                "http": int(site_port_raw) if site_port_raw is not None else 80,
                "https": 443,
                "management": 8379,
                "mysql": mysql_port,
                "mode": "host-network",
            },
            "artifacts": {
                **artifacts,
                "web_root": str(program_dir),
            },
        }

    def _stop(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        removed: list[str] = []
        for name in reversed(state.get("containers") or []):
            result = docker_utils.run_docker(["rm", "-f", name], timeout=60)
            if result.returncode == 0 or "No such container" in (
                result.stderr or ""
            ):
                removed.append(str(name))
            else:
                detail = (result.stderr or result.stdout).strip()[-300:]
                raise PerfFailure(
                    f"failed to remove aaWAF container {name}"
                    + (f": {detail}" if detail else "")
                )
        return {"containers_removed": removed}

    def _cleanup(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        stopped = self._stop(options, state)
        removed = super()._cleanup(options, state)
        return {**stopped, **removed}
