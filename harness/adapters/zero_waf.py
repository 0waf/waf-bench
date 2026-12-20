"""0waf target adapter: latest public image plus an external rules catalog."""

from __future__ import annotations

import json
import re
import shutil
import uuid
from pathlib import Path
from typing import Any

from .. import targets as legacy_targets
from ..net import allocate_ports
from . import docker as docker_utils
from .base import (
    BaseAdapter,
    ResolveOptions,
    env_value,
    image_evidence,
    is_exact_version,
    sha256_file,
    source_record,
    tag_version,
    utc_now,
    version_from_labels,
)
from ..errors import PerfFailure

_PROBE_SCRIPT = r"""
for path in /app/version /etc/waf/version /etc/0waf/version /usr/share/libwaf/contract.json; do
    if [ -f "$path" ]; then
        printf 'BEGIN %s\n' "$path"
        head -c 65536 "$path" 2>/dev/null || true
        printf '\nEND %s\n' "$path"
    fi
done
printf 'NGINX_BEGIN\n'
nginx -v 2>&1 || true
printf 'NGINX_END\n'
"""

_NGINX_VERSION_RE = re.compile(r"nginx/([0-9]+(?:\.[0-9]+)+)")


def _parse_probe(text: str) -> dict[str, str]:
    files: dict[str, str] = {}
    current: str | None = None
    lines: list[str] = []
    nginx_lines: list[str] = []
    in_nginx = False
    for line in text.splitlines():
        if line.startswith("BEGIN "):
            current = line[6:].strip()
            lines = []
            continue
        if line.startswith("END "):
            if current is not None:
                files[current] = "\n".join(lines).strip()
            current = None
            lines = []
            continue
        if line == "NGINX_BEGIN":
            in_nginx = True
            continue
        if line == "NGINX_END":
            in_nginx = False
            continue
        if in_nginx:
            nginx_lines.append(line)
        elif current is not None:
            lines.append(line)
    files["__nginx__"] = "\n".join(nginx_lines).strip()
    return files


def _first_exact_line(value: str) -> str | None:
    for line in value.splitlines():
        stripped = line.strip().strip("\"'")
        if is_exact_version(stripped):
            return stripped
    return None


def _json_object(value: str) -> dict[str, Any] | None:
    try:
        payload = json.loads(value)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _rules_metadata(
    options: ResolveOptions,
) -> tuple[dict[str, Any], str | None]:
    raw = ""
    origin = ""
    if options.rules_path is not None and str(options.rules_path).strip():
        raw = str(options.rules_path).strip()
        origin = "flag:--rules"
    else:
        raw = env_value(options, legacy_targets.RULES_ENV_VAR)
        origin = f"env:{legacy_targets.RULES_ENV_VAR}"
    if not raw:
        return (
            {
                "source": None,
                "version": None,
                "sha256": None,
                "count": None,
                "bundled": False,
                "reason": "external rules catalog not configured",
            },
            "external rules catalog is not configured",
        )
    path = Path(raw).expanduser().resolve()
    if not path.is_file():
        return (
            {
                "source": None,
                "version": None,
                "sha256": None,
                "count": None,
                "bundled": False,
                "reason": f"rules catalog not found: {path.name}",
            },
            f"external rules catalog not found: {path.name}",
        )
    digest = sha256_file(path)
    version: str | None = None
    count: int | None = None
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        document = None
    if isinstance(document, dict):
        rules = document.get("rules")
        if isinstance(rules, list):
            count = len(rules)
        elif isinstance(document.get("catalog"), list):
            count = len(document["catalog"])
        candidates: list[Any] = [
            document.get("ruleset_version"),
            document.get("version"),
        ]
        meta = document.get("meta")
        if isinstance(meta, dict):
            candidates.extend([meta.get("ruleset_version"), meta.get("version")])
        for candidate in candidates:
            if is_exact_version(candidate):
                version = str(candidate).strip()
                break
    content_addressed = False
    if version is None:
        version = f"sha256:{digest}"
        content_addressed = True
    source = (
        options.rules_source.strip()
        or env_value(options, "WAF_BENCH_RULES_SOURCE")
        or f"local:{path.name}"
    )
    return (
        {
            "source": source,
            "version": version,
            "sha256": digest,
            "count": count,
            "bundled": False,
            "content_addressed_version": content_addressed,
            "origin": origin,
            "size_bytes": path.stat().st_size,
        },
        None,
    )


class ZeroWafAdapter(BaseAdapter):
    target_id = "0waf"
    site_target = "0waf"

    def resolve(self, options: ResolveOptions) -> dict[str, Any]:
        manifest = self.manifest()
        env_ref = env_value(options, legacy_targets.IMAGE_ENV_VAR)
        default_ref = (
            manifest.get("version_resolution", {}).get("default_ref")
            or manifest.get("image", {}).get("default_ref")
            or "0waf/0waf:latest"
        )
        if options.image.strip():
            ref = options.image.strip()
            override = "flag:--image"
        elif env_ref:
            ref = env_ref
            override = f"env:{legacy_targets.IMAGE_ENV_VAR}"
        else:
            ref = str(default_ref)
            override = None
        floating = docker_utils.is_floating_ref(ref)
        refresh = floating and not options.offline and not options.use_cache
        image = docker_utils.ensure_image(
            ref,
            pull=options.pull,
            refresh=refresh,
            offline=options.offline,
        )
        now = utc_now()
        evidence: list[str] = []
        missing: list[str] = []
        version: str | None = version_from_labels(image.labels)
        if version:
            evidence.append(f"label:org.opencontainers.image.version={version}")

        nginx_version = ""
        for item in image.env:
            if item.startswith("NGINX_VERSION="):
                nginx_version = item.split("=", 1)[1].strip()
                break
        libwaf_version: str | None = None
        contract_version: str | None = None
        probe_paths: dict[str, str] = {}
        try:
            probe_paths = _parse_probe(
                docker_utils.probe_image(image.ref, _PROBE_SCRIPT)
            )
        except PerfFailure:
            probe_paths = {}

        for path in ("/app/version", "/etc/waf/version", "/etc/0waf/version"):
            value = _first_exact_line(probe_paths.get(path, ""))
            if value:
                if version is None:
                    version = value
                    evidence.append(f"file:{path}={value}")
                break

        contract_text = probe_paths.get("/usr/share/libwaf/contract.json", "")
        contract = _json_object(contract_text) if contract_text else None
        if contract:
            for key in ("0waf_version", "app_version"):
                candidate = contract.get(key)
                if version is None and is_exact_version(candidate):
                    version = str(candidate).strip()
                    evidence.append(f"contract:{key}={version}")
            libwaf_value = contract.get("libwaf_version") or contract.get("version")
            if is_exact_version(libwaf_value):
                libwaf_version = str(libwaf_value).strip()
            contract_version = libwaf_version
            if not nginx_version:
                candidate = contract.get("nginx_version")
                if not candidate and isinstance(contract.get("nginx"), dict):
                    candidate = contract["nginx"].get("version")
                if is_exact_version(candidate):
                    nginx_version = str(candidate).strip()

        nginx_match = _NGINX_VERSION_RE.search(probe_paths.get("__nginx__", ""))
        if nginx_match and not nginx_version:
            nginx_version = nginx_match.group(1)
        if nginx_version:
            evidence.append(f"nginx:{nginx_version}")
        else:
            missing.append("resident.nginx_version")

        if version is None:
            pinned = tag_version(ref)
            if pinned:
                version = pinned
                evidence.append(f"tag:{pinned}")
        if version is None:
            missing.append("version")

        rules, rules_missing = _rules_metadata(options)
        if rules_missing:
            missing.append(rules_missing)
        elif not rules.get("sha256"):
            missing.append("rules.sha256")

        image_payload = image_evidence(image, version=version)
        # image_evidence uses image.to_dict() which already contains the
        # immutable image ID and the repo digest (or image-ID fallback).
        digest = image_payload["digest"]
        digest_kind = image_payload["digest_kind"]

        return {
            "name": self.target_id,
            "site_target": self.site_target,
            "product": manifest.get("product", "0waf"),
            "version": version,
            "digest": digest,
            "digest_kind": digest_kind,
            "source": source_record(
                "docker-image",
                ref,
                override=override,
                latest=floating,
                resolved_at=now,
            ),
            "image": image_payload,
            "images": [image_payload],
            "resident": {
                "name": "nginx",
                "version": nginx_version or None,
                "nginx_version": nginx_version or None,
                "libwaf_version": libwaf_version,
                "contract_version": contract_version,
            },
            "rules": rules,
            "version_evidence": evidence,
            "missing_evidence": missing,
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
        state["artifacts"] = {
            "image": (resolution.get("image") or {}).get("ref"),
            "rules_path": str(options.rules_path) if options.rules_path else None,
        }
        return state

    def _start(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        from .. import bench_blazehttp, runtime as runtime_helpers

        pack_path = options.pack_path
        if pack_path is None and options.extra.get("pack_path"):
            pack_path = Path(str(options.extra["pack_path"]))
        if pack_path is None or not Path(pack_path).is_file():
            raise PerfFailure(
                "0waf start requires a ready Pack (--pack PATH); use "
                "scripts/bench-blazehttp.py or scripts/bench-performance.py to "
                "build a Pack from external rules for a live benchmark"
            )
        if options.target_port is not None and options.upstream_port is not None:
            target_port = int(options.target_port)
            upstream_port = int(options.upstream_port)
        else:
            try:
                target_port, upstream_port = allocate_ports(
                    2, forbidden=(8080, 8443, 18080)
                )
            except RuntimeError as exc:
                raise PerfFailure(str(exc)) from exc
        runtime_dir = Path(state.get("runtime_dir") or self.runtime_dir(options))
        workdir = runtime_dir / "nginx"
        workdir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(pack_path), workdir / "site_waf.pack")
        workers = int(options.extra.get("nginx_workers") or 1)
        http_conf, nginx_conf = bench_blazehttp.render_configs(
            nginx_port=target_port,
            upstream_port=upstream_port,
            nginx_workers=max(1, workers),
            worker_connections=1024,
        )
        (workdir / "http.conf").write_text(http_conf, encoding="utf-8")
        (workdir / "nginx.conf").write_text(nginx_conf, encoding="utf-8")
        prefix_dir = runtime_dir / "tmp"
        runtime_helpers.prepare_runtime_dir(prefix_dir)
        name = f"waf-bench-0waf-{uuid.uuid4().hex[:10]}"
        image_ref = (state.get("resolution") or {}).get("image", {}).get("ref")
        if not image_ref:
            raise PerfFailure("0waf resolution has no image reference")
        command = (
            "exec /usr/local/sbin/nginx -c /test/nginx.conf -p /tmp/waf-perf/"
        )
        result = docker_utils.run_docker(
            [
                "run",
                "-d",
                "--name",
                name,
                "--network",
                "host",
                "-v",
                f"{workdir}:/test:ro",
                "-v",
                f"{prefix_dir}:/tmp/waf-perf",
                "--entrypoint",
                "/bin/sh",
                image_ref,
                "-c",
                command,
            ],
            timeout=60,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[-400:]
            raise PerfFailure(
                "failed to start 0waf NGINX container"
                + (f": {detail}" if detail else "")
            )
        if not docker_utils.container_running(name):
            raise PerfFailure(f"0waf container {name} exited after start")
        return {
            "containers": [name],
            "ports": {"target": target_port, "upstream": upstream_port},
            "artifacts": {
                "workdir": str(workdir),
                "runtime_dir": str(prefix_dir),
                "pack": str(workdir / "site_waf.pack"),
            },
        }

    def _stop(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        removed: list[str] = []
        for name in state.get("containers") or []:
            result = docker_utils.run_docker(["rm", "-f", name], timeout=60)
            if result.returncode == 0 or "No such container" in (
                result.stderr or ""
            ):
                removed.append(str(name))
            else:
                detail = (result.stderr or result.stdout).strip()[-300:]
                raise PerfFailure(
                    f"failed to remove 0waf container {name}"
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
