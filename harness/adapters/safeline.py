"""SafeLine CE target adapter using the official public compose and images."""

from __future__ import annotations

import base64
import http.cookiejar
import json
import os
import re
import secrets
import socket
import ssl
import string
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Mapping

from ..aes128 import encrypt_cbc_pkcs7
from ..errors import PerfFailure, PerfSkip
from . import docker as docker_utils
from . import http as http_utils
from .base import (
    BaseAdapter,
    ResolveOptions,
    env_value,
    image_evidence,
    is_exact_version,
    sha256_bytes,
    source_record,
    tag_version,
    utc_now,
    version_from_labels,
    write_json_atomic,
)

_VAR_RE = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)"
)
_IMAGE_LINE_RE = re.compile(r"^\s*image:\s*(.+?)\s*$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_RESET_PASSWORD_RE = re.compile(r"Initial password\s*[：:]\s*(\S+)")
_PROBE_SCRIPT = r"""
for path in /app/version /app/build-metadata.json; do
    if [ -f "$path" ]; then
        printf 'BEGIN %s\n' "$path"
        head -c 65536 "$path" 2>/dev/null || true
        printf '\nEND %s\n' "$path"
    fi
done
"""


def parse_reset_password(output: str) -> str | None:
    """Extract the generated password from ``safeline-mgt resetadmin`` output."""

    cleaned = _ANSI_RE.sub("", output)
    match = _RESET_PASSWORD_RE.search(cleaned)
    if match is None:
        return None
    value = match.group(1).strip()
    return value or None


def encrypt_login_password(password: str, aes_key: str) -> str:
    """Build the SafeLine console login password envelope.

    The console sends base64(utf8(hex8) + AES-128-CBC(trim(password))) where
    hex8 is a random 8-byte IV rendered as 16 ASCII characters and used as the
    raw UTF-8 IV. This mirrors the browser client and avoids adding a runtime
    crypto dependency.
    """

    key_bytes = aes_key.encode("utf-8")
    if len(key_bytes) != 16:
        raise PerfFailure(
            f"SafeLine console AES key must be 16 bytes, got {len(key_bytes)}"
        )
    iv_text = secrets.token_hex(8)
    cipher = encrypt_cbc_pkcs7(
        key_bytes,
        iv_text.encode("ascii"),
        password.strip().encode("utf-8"),
    )
    return base64.b64encode(iv_text.encode("ascii") + cipher).decode("ascii")


class _ConsoleClient:
    """Small HTTPS client for the local SafeLine management console."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.cookies = http.cookiejar.CookieJar()
        context = ssl._create_unverified_context()  # noqa: SLF001
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.cookies),
        )

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: dict[str, Any] | None = None,
        token: str | None = None,
        timeout: float = 20.0,
    ) -> Any:
        headers = {"Accept": "application/json"}
        data: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with self.opener.open(request, timeout=timeout) as response:
                body = response.read(2 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            detail = exc.read(512).decode("utf-8", errors="replace")
            raise PerfFailure(
                f"SafeLine console {method} {path} returned HTTP {exc.code}: "
                + detail.strip()[-300:]
            ) from exc
        except (urllib.error.URLError, OSError) as exc:
            raise PerfFailure(
                f"SafeLine console {method} {path} failed: {exc}"
            ) from exc
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PerfFailure(
                f"SafeLine console {method} {path} returned invalid JSON"
            ) from exc
        if not isinstance(parsed, dict):
            return parsed
        if parsed.get("err") not in (None, "", False):
            message = str(parsed.get("msg") or parsed.get("err"))[:300]
            raise PerfFailure(
                f"SafeLine console {method} {path} error: {message}"
            )
        if "data" in parsed:
            return parsed["data"]
        return parsed


def _parse_probe(text: str) -> dict[str, str]:
    files: dict[str, str] = {}
    current: str | None = None
    lines: list[str] = []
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
        if current is not None:
            lines.append(line)
    return files


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    # Strip a trailing YAML comment only when it follows whitespace.
    value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def extract_compose_images(text: str) -> list[str]:
    """Extract raw ``image:`` expressions from a compose YAML document."""

    images: list[str] = []
    for line in text.splitlines():
        match = _IMAGE_LINE_RE.match(line)
        if match is None:
            continue
        raw = _strip_quotes(match.group(1))
        if raw:
            images.append(raw)
    return images


def set_worker_processes_config(path: Path, workers: int) -> None:
    """Pin worker_processes in a SafeLine tengine nginx.conf copy."""

    if not isinstance(workers, int) or workers <= 0:
        raise PerfFailure("SafeLine worker_processes must be a positive integer")
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise PerfFailure(f"failed to read SafeLine nginx.conf: {exc}") from exc
    pattern = re.compile(
        r"^[ \t]*#?[ \t]*worker_processes[ \t]+[^;\r\n]+;",
        re.MULTILINE,
    )
    if pattern.search(text) is None:
        updated = f"worker_processes {workers};\n{text}"
    else:
        updated = pattern.sub(f"worker_processes {workers};", text, count=1)
    Path(path).write_text(updated, encoding="utf-8")


def set_client_body_buffer_size_config(
    path: Path,
    buffer_size: str = "20m",
) -> None:
    """Normalize the staged SafeLine nginx body buffer for benchmarks."""

    value = buffer_size.strip()
    if not value:
        raise PerfFailure("SafeLine client_body_buffer_size must not be empty")
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise PerfFailure(f"failed to read SafeLine nginx.conf: {exc}") from exc
    pattern = re.compile(
        r"^([ \t]*)client_body_buffer_size[ \t]+[^;\r\n]+;",
        re.MULTILINE,
    )
    if pattern.search(text) is None:
        raise PerfFailure(
            "SafeLine nginx.conf has no client_body_buffer_size directive"
        )
    Path(path).write_text(
        pattern.sub(
            rf"\g<1>client_body_buffer_size {value};",
            text,
            count=1,
        ),
        encoding="utf-8",
    )


def set_client_header_buffers_config(
    path: Path,
    *,
    header_size: str = "8k",
    large_buffers: str = "4 64k",
) -> None:
    """Normalize SafeLine's staged nginx header buffers for benchmarks."""

    header_value = header_size.strip()
    large_value = large_buffers.strip()
    if not header_value or not large_value:
        raise PerfFailure("SafeLine header buffer values must not be empty")
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise PerfFailure(f"failed to read SafeLine nginx.conf: {exc}") from exc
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
            "SafeLine nginx.conf has no header buffer directives to normalize"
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
    Path(path).write_text(updated, encoding="utf-8")


def stage_tengine_nginx_config(
    image_ref: str,
    target_dir: Path,
    workers: int,
) -> Path:
    """Copy the tengine template from its image and pin worker_processes."""

    if not image_ref.strip():
        raise PerfFailure("SafeLine tengine image reference is missing")
    if not isinstance(workers, int) or workers <= 0:
        raise PerfFailure("SafeLine worker_processes must be a positive integer")
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    create = docker_utils.run_docker(["create", image_ref], timeout=60)
    if create.returncode != 0:
        detail = (create.stderr or create.stdout).strip()[-400:]
        raise PerfFailure(
            "failed to create SafeLine tengine container for config staging"
            + (f": {detail}" if detail else "")
        )
    lines = [line.strip() for line in create.stdout.splitlines() if line.strip()]
    container_id = lines[-1] if lines else ""
    if not container_id:
        raise PerfFailure(
            "docker create returned no container id for SafeLine tengine"
        )
    try:
        copied = docker_utils.run_docker(
            [
                "cp",
                f"{container_id}:/root/nginx/.",
                str(target_dir),
            ],
            timeout=120,
        )
        if copied.returncode != 0:
            detail = (copied.stderr or copied.stdout).strip()[-400:]
            raise PerfFailure(
                "failed to copy SafeLine tengine nginx template"
                + (f": {detail}" if detail else "")
            )
    finally:
        docker_utils.run_docker(["rm", "-f", container_id], timeout=60)
    config_path = target_dir / "nginx.conf"
    if not config_path.is_file():
        raise PerfFailure(
            "SafeLine tengine template does not contain nginx.conf"
        )
    set_worker_processes_config(config_path, workers)
    set_client_body_buffer_size_config(config_path)
    set_client_header_buffers_config(config_path)
    return config_path


def expand_compose_variables(
    expression: str,
    variables: Mapping[str, str],
    *,
    required_messages: Mapping[str, str] | None = None,
) -> str:
    """Expand compose-style ``${VAR}``/``${VAR:-default}``/``${VAR:?msg}``."""

    def replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(4) or ""
        operator = match.group(2) or ""
        default = match.group(3) or ""
        value = variables.get(name)
        is_set = name in variables and value is not None
        is_nonempty = is_set and value != ""
        if operator == ":-":
            return value if is_nonempty else default
        if operator == "-":
            return value if is_set else default
        if operator == ":?":
            if is_nonempty:
                return str(value)
            message = default or (required_messages or {}).get(name) or "required"
            raise PerfFailure(f"compose variable {name} is required: {message}")
        if operator == "?":
            if is_set:
                return str(value)
            message = default or (required_messages or {}).get(name) or "required"
            raise PerfFailure(f"compose variable {name} is required: {message}")
        if not is_set:
            raise PerfFailure(f"compose variable {name} is not defined")
        return str(value)

    return _VAR_RE.sub(replace, expression)


def _role_for_image(ref: str) -> str:
    repo, _, _ = docker_utils.image_tag(ref)
    base = repo.rsplit("/", 1)[-1].lower()
    if base.startswith("safeline-"):
        return base[len("safeline-") :]
    if base.endswith("-postgres") or base == "postgres":
        return "postgres"
    return base or "component"


def _release_version_from_tag(ref: str) -> str | None:
    value = tag_version(ref)
    if value is None:
        return None
    return value if is_exact_version(value) else None


def _env_value(env: tuple[str, ...], name: str) -> str | None:
    prefix = f"{name}="
    for item in env:
        if item.startswith(prefix):
            value = item[len(prefix) :].strip()
            return value or None
    return None


def _random_secret(length: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


class SafeLineAdapter(BaseAdapter):
    target_id = "safeline"
    site_target = "safeline"

    def __init__(self) -> None:
        self._last_compose_bytes: bytes | None = None

    def _load_compose(
        self,
        options: ResolveOptions,
        manifest: dict[str, Any],
    ) -> tuple[bytes, dict[str, Any], str | None]:
        resolution = manifest.get("version_resolution", {})
        local_raw = (
            str(options.compose_path)
            if options.compose_path is not None
            else env_value(options, "WAF_BENCH_SAFELINE_COMPOSE")
        )
        resolved_at = utc_now()
        if local_raw:
            path = Path(local_raw).expanduser().resolve()
            if not path.is_file():
                raise PerfFailure(f"SafeLine compose file not found: {path}")
            data = path.read_bytes()
            override = (
                "flag:--compose-path"
                if options.compose_path is not None
                else "env:WAF_BENCH_SAFELINE_COMPOSE"
            )
            source = {
                **source_record(
                    "local-compose",
                    path.name,
                    override=override,
                    latest=False,
                    resolved_at=resolved_at,
                ),
                "sha256": sha256_bytes(data),
                "size_bytes": len(data),
            }
            return data, source, None

        env_url = env_value(options, "WAF_BENCH_SAFELINE_COMPOSE_URL")
        if options.compose_url.strip():
            url = options.compose_url.strip()
            override = "flag:--compose-url"
        elif env_url:
            url = env_url
            override = "env:WAF_BENCH_SAFELINE_COMPOSE_URL"
        else:
            url = str(
                resolution.get("compose_url")
                or "https://waf-ce.chaitin.cn/release/latest/compose.yaml"
            )
            override = None

        cache_dir = self.cache_dir(options)
        cache_file = cache_dir / "compose.yaml"
        if options.offline or options.use_cache:
            if not cache_file.is_file():
                raise PerfSkip(
                    "SafeLine compose cache is unavailable for offline resolution: "
                    f"{cache_file}"
                )
            data = cache_file.read_bytes()
            source = {
                **source_record(
                    "cached-compose",
                    url,
                    url=url,
                    override=override,
                    latest=True,
                    resolved_at=resolved_at,
                ),
                "sha256": sha256_bytes(data),
                "size_bytes": len(data),
            }
            return data, source, url

        fetched = http_utils.fetch_bytes(url, timeout=60.0, max_bytes=4 * 1024 * 1024)
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        temp = cache_file.with_name(f".compose.{os.getpid()}.tmp")
        temp.write_bytes(fetched.data)
        os.replace(temp, cache_file)
        source = {
            **source_record(
                "official-compose",
                url,
                url=url,
                override=override,
                latest=True,
                resolved_at=resolved_at,
            ),
            "sha256": sha256_bytes(fetched.data),
            "size_bytes": len(fetched.data),
            "etag": fetched.etag,
            "last_modified": fetched.last_modified,
        }
        return fetched.data, source, url

    def _variables(
        self,
        options: ResolveOptions,
        manifest: dict[str, Any],
    ) -> tuple[dict[str, str], list[str]]:
        resolution = manifest.get("version_resolution", {})
        defaults = dict(resolution.get("defaults") or {})
        overrides: list[str] = []

        def pick(
            option_value: str,
            env_name: str,
            default_key: str,
            option_label: str,
        ) -> str:
            if option_value.strip():
                overrides.append(option_label)
                return option_value.strip()
            env_raw = env_value(options, env_name)
            if env_raw:
                overrides.append(f"env:{env_name}")
                return env_raw
            return str(defaults.get(default_key, ""))

        variables = {
            "IMAGE_PREFIX": pick(
                options.image_prefix,
                "WAF_BENCH_SAFELINE_IMAGE_PREFIX",
                "image_prefix",
                "flag:--image-prefix",
            ),
            "IMAGE_TAG": pick(
                options.image_tag,
                "WAF_BENCH_SAFELINE_IMAGE_TAG",
                "image_tag",
                "flag:--image-tag",
            ),
            "ARCH_SUFFIX": pick(
                "",
                "WAF_BENCH_SAFELINE_ARCH_SUFFIX",
                "arch_suffix",
                "",
            ),
            "REGION": pick(
                "",
                "WAF_BENCH_SAFELINE_REGION",
                "region",
                "",
            ),
            "RELEASE": pick(
                "",
                "WAF_BENCH_SAFELINE_RELEASE",
                "release",
                "",
            ),
            "POSTGRES_IMAGE": pick(
                "",
                "WAF_BENCH_SAFELINE_POSTGRES_IMAGE",
                "postgres_image",
                "",
            ),
        }
        # Include any environment variables referenced by custom compose
        # overrides without silently inventing values.
        for key, value in options.env.items():
            if key not in variables and isinstance(value, str):
                variables[key] = value
        return variables, [item for item in overrides if item]

    def _probe_mgt(
        self,
        image_ref: str,
    ) -> tuple[str | None, dict[str, Any], list[str]]:
        evidence: list[str] = []
        metadata: dict[str, Any] = {}
        try:
            probe = _parse_probe(docker_utils.probe_image(image_ref, _PROBE_SCRIPT))
        except PerfFailure:
            return None, metadata, evidence
        version: str | None = None
        raw_version = probe.get("/app/version", "").strip()
        for line in raw_version.splitlines():
            candidate = line.strip().strip("\"'")
            if is_exact_version(candidate):
                version = candidate
                evidence.append(f"file:/app/version={candidate}")
                break
        meta_text = probe.get("/app/build-metadata.json", "")
        if meta_text:
            try:
                meta = json.loads(meta_text)
            except json.JSONDecodeError:
                meta = None
            if isinstance(meta, dict):
                metadata = {
                    "version": meta.get("version"),
                    "commit": meta.get("commit"),
                    "built_at": meta.get("built_at"),
                    "region": meta.get("region"),
                }
                if version is None and is_exact_version(meta.get("version")):
                    version = str(meta["version"]).strip()
                    evidence.append(
                        f"file:/app/build-metadata.json:version={version}"
                    )
        return version, metadata, evidence

    def resolve(self, options: ResolveOptions) -> dict[str, Any]:
        manifest = self.manifest()
        compose_bytes, compose_source, compose_url = self._load_compose(
            options, manifest
        )
        self._last_compose_bytes = compose_bytes
        try:
            compose_text = compose_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PerfFailure("SafeLine compose file is not valid UTF-8") from exc
        raw_images = extract_compose_images(compose_text)
        if not raw_images:
            raise PerfFailure("no image entries found in SafeLine compose file")
        variables, overrides = self._variables(options, manifest)
        expanded: list[str] = []
        for raw in raw_images:
            ref = expand_compose_variables(raw, variables).strip()
            if ref and ref not in expanded:
                expanded.append(ref)
        if options.image.strip():
            # A direct --image override replaces the primary SafeLine
            # management image while the remaining components stay resolved.
            primary_index = next(
                (
                    index
                    for index, ref in enumerate(expanded)
                    if _role_for_image(ref) == "mgt"
                ),
                0,
            )
            expanded[primary_index] = options.image.strip()
            overrides.append("flag:--image")
        if overrides:
            compose_source["override"] = overrides[0] if len(overrides) == 1 else overrides
        if compose_url:
            compose_source["url"] = compose_url

        now = utc_now()
        missing: list[str] = []
        evidence: list[str] = []
        records: list[dict[str, Any]] = []
        image_objects: dict[str, docker_utils.DockerImage] = {}
        primary_role = "mgt"
        if not any(_role_for_image(ref) == primary_role for ref in expanded):
            primary_role = _role_for_image(expanded[0])

        waf_version: str | None = None
        mgt_metadata: dict[str, Any] = {}
        primary_image: docker_utils.DockerImage | None = None
        primary_nginx_version: str | None = None
        # Resolve the primary management image first so other release
        # components can share the exact release version when they use
        # the floating latest tag.
        ordered = sorted(
            expanded,
            key=lambda ref: 0 if _role_for_image(ref) == primary_role else 1,
        )
        for ref in ordered:
            role = _role_for_image(ref)
            floating = docker_utils.is_floating_ref(ref)
            refresh = floating and not options.offline and not options.use_cache
            image = docker_utils.ensure_image(
                ref,
                pull=options.pull,
                refresh=refresh,
                offline=options.offline,
            )
            image_objects[role] = image
            component_version: str | None = None
            version_evidence = ""
            if role == "mgt":
                primary_image = image
                primary_nginx_version = (
                    _env_value(image.env, "NGINX_VERSION")
                    or image.labels.get("NGINX_VERSION")
                )
                probed, mgt_metadata, probe_evidence = self._probe_mgt(ref)
                if probed:
                    component_version = probed
                    waf_version = probed
                    evidence.extend(probe_evidence)
                    version_evidence = probe_evidence[0] if probe_evidence else "probe"
                else:
                    label_version = version_from_labels(image.labels)
                    if label_version:
                        component_version = label_version
                        waf_version = label_version
                        version_evidence = f"label={label_version}"
                        evidence.append(
                            f"label:org.opencontainers.image.version={label_version}"
                        )

            if component_version is None:
                explicit = _release_version_from_tag(ref)
                if explicit:
                    component_version = explicit
                    version_evidence = f"tag={explicit}"
                    if role == "mgt":
                        waf_version = explicit
                        evidence.append(f"tag:{explicit}")

            record = image_evidence(image, role=role)
            record["version_basis"] = None
            if component_version is not None:
                record["version"] = component_version
                record["version_basis"] = version_evidence or "resolved"
            elif role != "postgres" and waf_version is not None:
                record["version"] = waf_version
                record["version_basis"] = (
                    f"component of SafeLine release {waf_version}"
                )
            else:
                record["version"] = None
                missing.append(f"images.{role}.version")
            records.append(record)

        # If the management component was ordered after another component
        # (unusual compose), fill release-shared versions once known.
        for record in records:
            if record.get("version") is None and record.get("role") != "postgres" and waf_version:
                record["version"] = waf_version
                record["version_basis"] = f"component of SafeLine release {waf_version}"
                missing = [
                    item
                    for item in missing
                    if item != f"images.{record.get('role')}.version"
                ]
                evidence.append(
                    f"release-component:{record.get('role')}={waf_version}"
                )

        primary = next(
            (item for item in records if item.get("role") == primary_role),
            records[0],
        )
        if waf_version is None:
            missing.append("version")
        if primary.get("digest") is None:
            missing.append("digest")

        detector = next(
            (item for item in records if item.get("role") == "detector"), None
        )
        rule_version = (
            (detector or {}).get("version") or waf_version or None
        )
        if rule_version is None:
            missing.append("rules.version")
        if primary_image is None:
            primary_image = image_objects.get(str(primary.get("role")))
            if primary_image is not None:
                primary_nginx_version = _env_value(
                    primary_image.env, "NGINX_VERSION"
                ) or primary_image.labels.get("NGINX_VERSION")
        return {
            "name": self.target_id,
            "site_target": self.site_target,
            "product": manifest.get("product", "SafeLine CE"),
            "version": waf_version,
            "digest": primary.get("digest"),
            "digest_kind": primary.get("digest_kind"),
            "source": compose_source,
            "image": primary,
            "images": records,
            "resident": {
                "name": "safeline-mgt",
                "version": waf_version,
                "nginx_version": primary_nginx_version,
                "commit": mgt_metadata.get("commit"),
                "built_at": mgt_metadata.get("built_at"),
            },
            "rules": {
                "source": "bundled in safeline-detector component image",
                "version": rule_version,
                "sha256": None,
                "bundled": True,
                "image_role": "detector",
                "image_ref": (detector or {}).get("ref"),
                "image_digest": (detector or {}).get("digest"),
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
        compose_bytes = self._last_compose_bytes
        if compose_bytes is None:
            local = (
                str(options.compose_path)
                if options.compose_path is not None
                else env_value(options, "WAF_BENCH_SAFELINE_COMPOSE")
            )
            if local:
                compose_bytes = Path(local).expanduser().resolve().read_bytes()
            else:
                cache_file = self.cache_dir(options) / "compose.yaml"
                if cache_file.is_file():
                    compose_bytes = cache_file.read_bytes()
        if compose_bytes is None:
            raise PerfFailure("SafeLine compose bytes are unavailable for prepare")
        safeline_dir = runtime_dir / "safeline"
        resources = safeline_dir / "resources"
        for name in (
            "run",
            "sock",
            "mgt",
            "detector",
            "nginx",
            "chaos",
            "cache",
            "luigi",
        ):
            (resources / name).mkdir(parents=True, exist_ok=True)
        (resources / "postgres" / "data").mkdir(parents=True, exist_ok=True)
        for name in ("nginx", "detector"):
            (safeline_dir / "logs" / name).mkdir(parents=True, exist_ok=True)
        for name in ("run", "mgt", "postgres"):
            try:
                os.chmod(resources / name, 0o700)
            except OSError:
                pass
        workers_raw = options.extra.get("nginx_workers")
        if workers_raw is not None:
            workers = int(workers_raw)
            tengine_ref = next(
                (
                    str(item.get("ref") or "")
                    for item in resolution.get("images") or []
                    if item.get("role") == "tengine"
                ),
                "",
            )
            if not tengine_ref:
                raise PerfFailure(
                    "SafeLine resolution is missing the tengine image reference"
                )
            stage_tengine_nginx_config(
                tengine_ref,
                resources / "nginx",
                workers,
            )
        compose_path = runtime_dir / "compose.yaml"
        compose_path.write_bytes(compose_bytes)
        os.chmod(compose_path, 0o600)

        primary = resolution.get("image") or {}
        primary_ref = str(primary.get("ref") or "")
        repo, tag, _ = docker_utils.image_tag(primary_ref)
        derived_prefix = repo.rsplit("/", 1)[0] if "/" in repo else "chaitin"
        prefix = (
            options.image_prefix.strip()
            or env_value(options, "WAF_BENCH_SAFELINE_IMAGE_PREFIX")
            or derived_prefix
        )
        tag_value = (
            options.image_tag.strip()
            or env_value(options, "WAF_BENCH_SAFELINE_IMAGE_TAG")
            or tag
            or "latest"
        )
        postgres_ref = next(
            (
                item.get("ref")
                for item in resolution.get("images") or []
                if item.get("role") == "postgres"
            ),
            "",
        )
        env_values = {
            "SAFELINE_DIR": str(safeline_dir),
            "IMAGE_TAG": tag_value,
            "MGT_PORT": str(
                options.extra.get("mgt_port")
                or env_value(options, "WAF_BENCH_SAFELINE_MGT_PORT")
                or 9443
            ),
            "POSTGRES_PASSWORD": _random_secret(32),
            "SUBNET_PREFIX": env_value(options, "WAF_BENCH_SAFELINE_SUBNET_PREFIX")
            or "172.22.222",
            "ARCH_SUFFIX": env_value(options, "WAF_BENCH_SAFELINE_ARCH_SUFFIX"),
            "IMAGE_PREFIX": prefix,
            "POSTGRES_IMAGE": env_value(options, "WAF_BENCH_SAFELINE_POSTGRES_IMAGE")
            or postgres_ref,
            "RELEASE": env_value(options, "WAF_BENCH_SAFELINE_RELEASE"),
            "REGION": env_value(options, "WAF_BENCH_SAFELINE_REGION"),
            "DETECTOR_MGMT_TOKEN": _random_secret(32, string.ascii_letters + string.digits),
            "MGT_INTERNAL_TOKEN": _random_secret(32, string.ascii_letters + string.digits),
            "MGT_LICENSE_INTEGRITY_KEY": secrets.token_hex(16),
            "DETECTOR_AES_KEY": _random_secret(16),
        }
        env_path = runtime_dir / ".env"
        lines = [f"{key}={value}" for key, value in env_values.items()]
        env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(env_path, 0o600)
        write_json_atomic(
            runtime_dir / "launch.json",
            {
                "compose": str(compose_path),
                "env_file": str(env_path),
                "safeline_dir": str(safeline_dir),
                "mgt_port": int(env_values["MGT_PORT"]),
            },
            mode=0o600,
        )
        state["artifacts"] = {
            "compose_path": str(compose_path),
            "env_path": str(env_path),
            "safeline_dir": str(safeline_dir),
            "mgt_port": int(env_values["MGT_PORT"]),
        }
        return state

    def _compose_paths(
        self, options: ResolveOptions, state: dict[str, Any]
    ) -> tuple[Path, Path] | None:
        artifacts = state.get("artifacts") or {}
        compose_path = artifacts.get("compose_path")
        env_path = artifacts.get("env_path")
        if compose_path and env_path:
            return Path(compose_path), Path(env_path)
        runtime_dir = Path(state.get("runtime_dir") or self.runtime_dir(options))
        compose_path = runtime_dir / "compose.yaml"
        env_path = runtime_dir / ".env"
        if compose_path.is_file() and env_path.is_file():
            return compose_path, env_path
        return None

    def _start(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        paths = self._compose_paths(options, state)
        if paths is None:
            raise PerfFailure(
                "SafeLine compose/env files are missing; run prepare first"
            )
        compose_path, env_path = paths
        result = docker_utils.run_docker(
            [
                "compose",
                "-f",
                str(compose_path),
                "--env-file",
                str(env_path),
                "up",
                "-d",
            ],
            timeout=900,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[-600:]
            raise PerfFailure(
                "SafeLine docker compose up failed"
                + (f": {detail}" if detail else "")
            )
        mgt_port = int(
            (state.get("artifacts") or {}).get("mgt_port") or 9443
        )
        site_port_raw = options.extra.get("site_port")
        upstream_url = str(options.extra.get("upstream_url") or "").strip()
        if site_port_raw is not None and upstream_url:
            site_port = int(site_port_raw)
            self._bootstrap_site(mgt_port, site_port, upstream_url)
            return {
                "ports": {
                    "management": mgt_port,
                    "target": site_port,
                },
                "containers": [],
            }
        return {
            "ports": {
                "management": mgt_port
            },
            "containers": [],
        }

    def _bootstrap_site(
        self,
        mgt_port: int,
        site_port: int,
        upstream_url: str,
    ) -> None:
        """Reset the disposable admin password and create a benchmark site."""

        client = _ConsoleClient(f"https://127.0.0.1:{mgt_port}")
        deadline = time.time() + 120.0
        last_error = ""
        while time.time() < deadline:
            try:
                health = client.request("/api/open/health", timeout=5.0)
                if isinstance(health, dict) and health.get("status") == "ok":
                    break
            except PerfFailure as exc:
                last_error = str(exc)
            time.sleep(1.0)
        else:
            raise PerfFailure(
                "SafeLine management console did not become healthy: "
                + (last_error or "timeout")
            )

        reset = docker_utils.run_docker(
            ["exec", "safeline-mgt", "resetadmin"],
            timeout=60,
        )
        if reset.returncode != 0:
            detail = (reset.stderr or reset.stdout).strip()[-400:]
            raise PerfFailure(
                "SafeLine resetadmin failed"
                + (f": {detail}" if detail else "")
            )
        password = parse_reset_password(reset.stdout + "\n" + reset.stderr)
        if not password:
            raise PerfFailure(
                "unable to parse the password printed by SafeLine resetadmin"
            )

        aes_key = client.request("/api/open/system/key")
        if not isinstance(aes_key, str):
            raise PerfFailure("SafeLine console returned an invalid AES key")
        csrf = client.request("/api/open/auth/csrf")
        if not isinstance(csrf, dict) or not isinstance(csrf.get("csrf_token"), str):
            raise PerfFailure("SafeLine console returned an invalid CSRF token")
        login = client.request(
            "/api/open/auth/login",
            method="POST",
            payload={
                "username": "admin",
                "password": encrypt_login_password(password, aes_key),
                "csrf_token": csrf["csrf_token"],
            },
        )
        if not isinstance(login, dict) or not isinstance(login.get("jwt"), str):
            raise PerfFailure("SafeLine console login returned no token")
        token = login["jwt"]

        client.request(
            "/api/open/site",
            method="POST",
            payload={
                "comment": "waf-bench disposable benchmark target",
                "description": "waf-bench disposable target",
                "server_names": ["*"],
                "ports": [str(site_port)],
                "upstreams": [upstream_url],
                "email": "",
                "cert_id": 0,
                "type": 0,
                "load_balance": {"balance_type": 1},
                "health_check": False,
                "health_check_interval": 10,
                "health_check_path": "/",
            },
            token=token,
        )
        port_deadline = time.time() + 60.0
        while time.time() < port_deadline:
            try:
                with socket.create_connection(("127.0.0.1", site_port), timeout=1.0):
                    return
            except OSError:
                time.sleep(0.5)
        raise PerfFailure(
            f"SafeLine benchmark site did not start listening on port {site_port}"
        )

    def _stop(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        paths = self._compose_paths(options, state)
        if paths is None:
            return {"compose_down": False}
        compose_path, env_path = paths
        result = docker_utils.run_docker(
            [
                "compose",
                "-f",
                str(compose_path),
                "--env-file",
                str(env_path),
                "down",
                "--remove-orphans",
            ],
            timeout=300,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[-400:]
            if "no such" not in detail.lower() and "not found" not in detail.lower():
                raise PerfFailure(
                    "SafeLine docker compose down failed"
                    + (f": {detail}" if detail else "")
                )
        return {"compose_down": result.returncode == 0}

    def _runtime_status(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        paths = self._compose_paths(options, state)
        if paths is None:
            return {"containers": {}, "compose": "not prepared"}
        compose_path, env_path = paths
        try:
            result = docker_utils.run_docker(
                [
                    "compose",
                    "-f",
                    str(compose_path),
                    "--env-file",
                    str(env_path),
                    "ps",
                    "-q",
                ],
                timeout=30,
            )
        except PerfFailure as exc:
            return {"containers": {}, "error": str(exc)}
        ids = [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip()
        ]
        return {
            "containers": {f"compose-container-{index}": cid for index, cid in enumerate(ids)},
            "running": bool(ids) and result.returncode == 0,
        }

    def _cleanup(
        self,
        options: ResolveOptions,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        stopped = self._stop(options, state)
        removed = super()._cleanup(options, state)
        return {**stopped, **removed}
