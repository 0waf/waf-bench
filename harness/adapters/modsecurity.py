"""ModSecurity + OWASP CRS target adapter using the official rolling image."""

from __future__ import annotations

import json
import os
import re
import uuid
from pathlib import Path
from typing import Any

from ..errors import PerfFailure
from ..net import allocate_ports
from . import docker as docker_utils
from .base import (
    BaseAdapter,
    ResolveOptions,
    env_value,
    image_evidence,
    is_exact_version,
    source_record,
    utc_now,
    write_json_atomic,
)

_PROBE_SCRIPT = r"""
printf 'CRS_VERSION='; sed -n 's/^# OWASP CRS ver\.\([0-9][0-9.]*\).*/\1/p' /opt/owasp-crs/crs-setup.conf 2>/dev/null | head -n 1
printf 'MODSECURITY_VERSION='; find /usr/local/modsecurity/lib -maxdepth 1 -name 'libmodsecurity.so.*.*' 2>/dev/null | sed -n 's/.*libmodsecurity\.so\.\([0-9][0-9.]*\)$/\1/p' | head -n 1
printf 'NGINX_VERSION='; nginx -v 2>&1 | sed -n 's/.*nginx\/\([0-9][0-9.]*\).*/\1/p'
printf 'RULE_FILES='; find /opt/owasp-crs/rules -maxdepth 1 -type f -name '*.conf' 2>/dev/null | wc -l | tr -d ' '
printf 'RULE_COUNT='; grep -rhoE 'id:[0-9]+' /opt/owasp-crs/rules/*.conf 2>/dev/null | sort -u | wc -l | tr -d ' '
"""

_TAG_CRS_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)+)(?:-|$)")
_PROXY_CONNECTION_LINE = "proxy_set_header Connection $connection_upgrade;"
_PROXY_BACKEND_TEMPLATE = (
    "/etc/nginx/templates/includes/proxy_backend.conf.template"
)


def parse_probe_output(text: str) -> dict[str, Any]:
    raw: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        raw[key.strip()] = value.strip()
    parsed: dict[str, Any] = {}
    for key in ("CRS_VERSION", "MODSECURITY_VERSION", "NGINX_VERSION"):
        value = raw.get(key, "")
        parsed[key.lower()] = value if is_exact_version(value) else None
    for key in ("RULE_FILES", "RULE_COUNT"):
        value = raw.get(key, "")
        try:
            count = int(value)
        except ValueError:
            count = None
        parsed[key.lower()] = count if count is not None and count >= 0 else None
    return parsed


def patch_proxy_backend_template(text: str) -> str:
    """Force upstream keep-alive in the ModSecurity proxy backend template."""

    if _PROXY_CONNECTION_LINE not in text:
        raise PerfFailure(
            "ModSecurity proxy backend template has no expected "
            "Connection header directive"
        )
    return text.replace(
        _PROXY_CONNECTION_LINE,
        'proxy_set_header Connection "";',
        1,
    )


def _crs_version_from_pinned_tag(ref: str) -> str | None:
    _, tag, digest = docker_utils.image_tag(ref)
    if digest or not tag:
        return None
    match = _TAG_CRS_RE.match(tag)
    return match.group(1) if match else None


class ModSecurityAdapter(BaseAdapter):
    target_id = "nginx-modsecurity"
    site_target = "modsecurity"

    def resolve(self, options: ResolveOptions) -> dict[str, Any]:
        manifest = self.manifest()
        resolution = manifest.get("version_resolution", {})
        env_ref = env_value(options, "WAF_BENCH_MODSECURITY_IMAGE")
        default_ref = (
            resolution.get("default_ref")
            or manifest.get("image", {}).get("default_ref")
            or "owasp/modsecurity-crs:nginx"
        )
        if options.image.strip():
            ref = options.image.strip()
            override = "flag:--image"
        elif env_ref:
            ref = env_ref
            override = "env:WAF_BENCH_MODSECURITY_IMAGE"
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
        missing: list[str] = []
        evidence: list[str] = []
        probe: dict[str, Any] = {}
        try:
            probe = parse_probe_output(
                docker_utils.probe_image(ref, _PROBE_SCRIPT)
            )
        except PerfFailure:
            probe = {}

        crs_version = probe.get("crs_version")
        if crs_version:
            evidence.append(
                f"probe:/opt/owasp-crs/crs-setup.conf=crs:{crs_version}"
            )
        else:
            candidate = _crs_version_from_pinned_tag(ref)
            if candidate:
                crs_version = candidate
                evidence.append(f"tag:crs:{candidate}")
        if not crs_version:
            missing.append("rules.version")
            missing.append("version")

        modsecurity_version = probe.get("modsecurity_version")
        if modsecurity_version:
            evidence.append(
                "probe:/usr/local/modsecurity/lib/libmodsecurity.so"
                f"=modsecurity:{modsecurity_version}"
            )
        else:
            missing.append("resident.version")

        nginx_version = probe.get("nginx_version")
        if nginx_version:
            evidence.append(f"probe:nginx={nginx_version}")
        else:
            missing.append("resident.nginx_version")

        rule_count = probe.get("rule_count")
        rule_files = probe.get("rule_files")
        if rule_count is None or rule_count <= 0:
            missing.append("rules.count")
            rule_count = None
        else:
            evidence.append(
                f"probe:/opt/owasp-crs/rules=rule_ids:{rule_count}"
            )
        if rule_files is not None:
            evidence.append(
                f"probe:/opt/owasp-crs/rules=active_files:{rule_files}"
            )

        image_payload = image_evidence(image, version=crs_version)
        digest = image_payload["digest"]
        digest_kind = image_payload["digest_kind"]
        return {
            "name": self.target_id,
            "site_target": self.site_target,
            "product": manifest.get("product", "ModSecurity + OWASP CRS"),
            "version": crs_version,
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
                "name": "ModSecurity",
                "version": modsecurity_version,
                "modsecurity_version": modsecurity_version,
                "nginx_version": nginx_version,
                "crs_version": crs_version,
            },
            "rules": {
                "source": "OWASP CRS bundled in the official image",
                "version": crs_version,
                "sha256": None,
                "count": rule_count,
                "rule_files": rule_files,
                "bundled": True,
                "path": "/opt/owasp-crs/rules",
            },
            "version_evidence": evidence,
            "missing_evidence": sorted(set(missing)),
            "resolved_at": now,
        }

    def _launch_settings(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        target_port = options.target_port
        upstream_port = options.upstream_port
        ssl_port = options.ssl_port
        if target_port is None or upstream_port is None or ssl_port is None:
            try:
                allocated = allocate_ports(
                    3, forbidden=(8080, 8443, 18080)
                )
            except RuntimeError as exc:
                raise PerfFailure(str(exc)) from exc
            if target_port is None:
                target_port = allocated[0]
            if upstream_port is None:
                upstream_port = allocated[1]
            if ssl_port is None:
                ssl_port = allocated[2]
        return {
            "target_port": int(target_port),
            "upstream_port": int(upstream_port),
            "ssl_port": int(ssl_port),
            "backend": f"http://127.0.0.1:{int(upstream_port)}",
            "server_name": env_value(options, "WAF_BENCH_MODSECURITY_SERVER_NAME")
            or "_",
            "paranoia": env_value(options, "WAF_BENCH_MODSECURITY_PARANOIA") or "1",
            "anomaly_inbound": env_value(options, "WAF_BENCH_MODSECURITY_ANOMALY_INBOUND")
            or "5",
            "anomaly_outbound": env_value(options, "WAF_BENCH_MODSECURITY_ANOMALY_OUTBOUND")
            or "4",
        }

    def _prepare(
        self,
        options: ResolveOptions,
        resolution: dict[str, Any],
        state_dir: Path,
        runtime_dir: Path,
    ) -> dict[str, Any]:
        state = super()._prepare(options, resolution, state_dir, runtime_dir)
        settings = self._launch_settings(options, state)
        env = {
            "PORT": str(settings["target_port"]),
            "SSL_PORT": str(settings["ssl_port"]),
            "BACKEND": settings["backend"],
            "SERVER_NAME": settings["server_name"],
            "MODSEC_RULE_ENGINE": "on",
            "BLOCKING_PARANOIA": settings["paranoia"],
            "ANOMALY_INBOUND": settings["anomaly_inbound"],
            "ANOMALY_OUTBOUND": settings["anomaly_outbound"],
        }
        image_ref = (resolution.get("image") or {}).get("ref")
        if not image_ref:
            raise PerfFailure("ModSecurity resolution has no image reference")
        try:
            proxy_template_text = docker_utils.probe_image(
                str(image_ref),
                f"cat {_PROXY_BACKEND_TEMPLATE}",
            )
        except PerfFailure as exc:
            raise PerfFailure(
                "failed to read ModSecurity proxy backend template for "
                "keepalive normalization"
            ) from exc
        proxy_template_path = runtime_dir / "proxy_backend.conf.template"
        proxy_template_path.write_text(
            patch_proxy_backend_template(proxy_template_text),
            encoding="utf-8",
        )
        os.chmod(proxy_template_path, 0o644)
        env["BACKEND"] = "http://waf_bench_backend"
        workers_raw = options.extra.get("nginx_workers")
        if workers_raw is not None:
            workers = int(workers_raw)
            if workers <= 0:
                raise PerfFailure(
                    "ModSecurity worker_processes must be a positive integer"
                )
            env["NGINX_WORKER_PROCESSES"] = str(workers)
        for env_name, container_env in (
            ("WAF_BENCH_MODSECURITY_REQ_BODY_LIMIT", "MODSEC_REQ_BODY_LIMIT"),
            (
                "WAF_BENCH_MODSECURITY_REQ_BODY_NOFILES_LIMIT",
                "MODSEC_REQ_BODY_NOFILES_LIMIT",
            ),
        ):
            value = env_value(options, env_name)
            if value:
                env[container_env] = value
        launch = {
            "image": (resolution.get("image") or {}).get("ref"),
            "ports": {
                "target": settings["target_port"],
                "ssl": settings["ssl_port"],
                "upstream": settings["upstream_port"],
            },
            "env": env,
            "keepalive_upstream": proxy_template_path is not None,
        }
        launch_path = runtime_dir / "launch.json"
        write_json_atomic(launch_path, launch, mode=0o600)
        body_buffer_conf = runtime_dir / "client-body-buffer.conf"
        body_buffer_conf.write_text(
            "client_body_buffer_size 20m;\n"
            "client_header_buffer_size 8k;\n"
            "large_client_header_buffers 4 64k;\n"
            "upstream waf_bench_backend {\n"
            f"    server 127.0.0.1:{int(settings['upstream_port'])};\n"
            "    keepalive 128;\n"
            "}\n",
            encoding="utf-8",
        )
        os.chmod(body_buffer_conf, 0o644)
        state["artifacts"] = {
            "launch_path": str(launch_path),
            "body_buffer_conf": str(body_buffer_conf),
        }
        if proxy_template_path is not None:
            state["artifacts"]["proxy_backend_template"] = str(
                proxy_template_path
            )
        return state

    def _start(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        image_ref = (state.get("resolution") or {}).get("image", {}).get("ref")
        if not image_ref:
            raise PerfFailure("ModSecurity resolution has no image reference")
        artifacts = state.get("artifacts") or {}
        launch_path = artifacts.get("launch_path")
        launch: dict[str, Any] = {}
        if launch_path and Path(launch_path).is_file():
            try:
                launch = json.loads(Path(launch_path).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                launch = {}
        env_settings = launch.get("env") if isinstance(launch.get("env"), dict) else None
        if not env_settings:
            settings = self._launch_settings(options, state)
            env_settings = {
                "PORT": str(settings["target_port"]),
                "SSL_PORT": str(settings["ssl_port"]),
                "BACKEND": settings["backend"],
                "SERVER_NAME": settings["server_name"],
                "MODSEC_RULE_ENGINE": "on",
                "BLOCKING_PARANOIA": settings["paranoia"],
                "ANOMALY_INBOUND": settings["anomaly_inbound"],
                "ANOMALY_OUTBOUND": settings["anomaly_outbound"],
            }
        name = f"waf-bench-modsecurity-{uuid.uuid4().hex[:10]}"
        args: list[Any] = [
            "run",
            "-d",
            "--name",
            name,
            "--network",
            "host",
            "--restart=no",
        ]
        body_buffer_conf = artifacts.get("body_buffer_conf")
        if body_buffer_conf and Path(body_buffer_conf).is_file():
            args.extend(
                [
                    "-v",
                    f"{body_buffer_conf}:/etc/nginx/conf.d/99-waf-bench-body-buffer.conf:ro",
                ]
            )
        proxy_template = artifacts.get("proxy_backend_template")
        if proxy_template and Path(proxy_template).is_file():
            args.extend(
                [
                    "-v",
                    f"{proxy_template}:{_PROXY_BACKEND_TEMPLATE}:ro",
                ]
            )
        for key, value in env_settings.items():
            args.extend(["-e", f"{key}={value}"])
        args.append(image_ref)
        result = docker_utils.run_docker(args, timeout=120)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[-500:]
            raise PerfFailure(
                "failed to start ModSecurity container"
                + (f": {detail}" if detail else "")
            )
        if not docker_utils.container_running(name):
            docker_utils.run_docker(["rm", "-f", name], timeout=60)
            raise PerfFailure(f"ModSecurity container {name} exited after start")
        launch_ports = (
            launch.get("ports")
            if isinstance(launch.get("ports"), dict)
            else {}
        )
        upstream_port = launch_ports.get("upstream")
        if not isinstance(upstream_port, int):
            upstream_port = self._launch_settings(options, state)[
                "upstream_port"
            ]
        return {
            "containers": [name],
            "ports": {
                "target": int(env_settings["PORT"]),
                "ssl": int(env_settings["SSL_PORT"]),
                "upstream": int(upstream_port),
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
                    f"failed to remove ModSecurity container {name}"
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
