"""SafeLine CE target adapter using the official public compose and images."""

from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import stat
import string
import time
import urllib.parse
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
    read_regular_file_bytes,
    sha256_bytes,
    source_record,
    tag_version,
    utc_now,
    version_from_labels,
    write_bytes_atomic,
    write_json_atomic,
)

_VAR_RE = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)"
)
_VAR_TOKEN_RE = re.compile(
    r"\$\$|\$\{([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)"
)
_IMAGE_LINE_RE = re.compile(r"^\s*image:\s*(.+?)\s*$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_RESET_PASSWORD_RE = re.compile(r"Initial password\s*[：:]\s*(\S+)")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ENV_SAFE_UNQUOTED_RE = re.compile(r"^[A-Za-z0-9_./:@%+,-]+$")
SAFELINE_IMAGE_VARIABLES = frozenset(
    {
        "IMAGE_PREFIX",
        "IMAGE_TAG",
        "ARCH_SUFFIX",
        "REGION",
        "RELEASE",
        "POSTGRES_IMAGE",
    }
)
SAFELINE_COMPOSE_VARIABLES = SAFELINE_IMAGE_VARIABLES | frozenset(
    {
        "SAFELINE_DIR",
        "MGT_PORT",
        "MGT_PROXY",
        "POSTGRES_PASSWORD",
        "SUBNET_PREFIX",
        "DETECTOR_MGMT_TOKEN",
        "MGT_INTERNAL_TOKEN",
        "MGT_LICENSE_INTEGRITY_KEY",
        "DETECTOR_AES_KEY",
        "RIVER_WIRE_V2",
        "RIVER_SELFCHECK",
        "RIVER_CN_CAPABILITY_GATE",
        "RIVER_HEARTBEAT_EVIDENCE",
        "DETECTOR_MGMT_AUTH",
        "DETECTOR_UPDATE_VERIFY",
        "DETECTOR_UPDATE_PUBLIC_KEY",
        "ENTITLEMENT_CONSUMER_VERIFY",
    }
)
_SAFELINE_SECRET_VARIABLES = frozenset(
    {
        "POSTGRES_PASSWORD",
        "DETECTOR_MGMT_TOKEN",
        "MGT_INTERNAL_TOKEN",
        "MGT_LICENSE_INTEGRITY_KEY",
        "DETECTOR_AES_KEY",
    }
)
_OFFICIAL_COMPOSE_HOST = "waf-ce.chaitin.cn"
_OFFICIAL_COMPOSE_SUFFIXES = ("chaitin.cn",)
_ALLOWED_CAP_ADD = frozenset({"NET_BIND_SERVICE"})
_ALLOWED_READONLY_HOST_MOUNTS = frozenset(
    {"/etc/localtime", "/etc/timezone", "/etc/resolv.conf", "/dev/null"}
)
_POLICY_REDACTED = "<redacted>"
_SECRET_SCRUB = "***"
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


def _normalize_cert_sha256(value: str) -> str:
    text = value.strip().lower()
    if text.startswith("sha256:"):
        text = text[7:]
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise PerfFailure(
            "SafeLine console certificate SHA-256 pin must be 64 hex characters"
        )
    return text


def _validate_console_base_url(base_url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(base_url)
    except ValueError as exc:
        raise PerfFailure("SafeLine console URL is invalid") from exc
    if parsed.scheme.lower() != "https":
        raise PerfFailure("SafeLine console URL must use https://")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise PerfFailure("SafeLine console URL must not contain userinfo")
    host = (parsed.hostname or "").lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise PerfFailure(
            "SafeLine console URL must connect directly to a loopback IP address"
        ) from exc
    if not address.is_loopback:
        raise PerfFailure(
            "SafeLine console URL must connect directly to a loopback IP address"
        )
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise PerfFailure("SafeLine console URL must not contain a path or query")
    try:
        port = parsed.port
    except ValueError as exc:
        raise PerfFailure("SafeLine console URL has an invalid port") from exc
    if port is None:
        raise PerfFailure("SafeLine console URL is missing a port")
    if address.version == 6:
        return f"https://[{address}]:{port}"
    return f"https://{address}:{port}"


def _console_ssl_configuration(
    *,
    ca_file: str | None,
    cert_sha256: str | None,
    allow_insecure: bool,
) -> tuple[ssl.SSLContext, str | None]:
    try:
        if cert_sha256:
            pin = _normalize_cert_sha256(cert_sha256)
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context, pin
        if ca_file:
            path = Path(ca_file).expanduser()
            if not path.is_file():
                raise PerfFailure("SafeLine console TLS CA file was not found")
            return ssl.create_default_context(cafile=str(path)), None
        if allow_insecure:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context, None
        return ssl.create_default_context(), None
    except PerfFailure:
        raise
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise PerfFailure(
            f"failed to configure SafeLine console TLS verification: {exc}"
        ) from exc


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that requires an exact leaf-certificate SHA-256."""

    def __init__(
        self,
        *args: Any,
        expected_sha256: str | None = None,
        **kwargs: Any,
    ) -> None:
        self._expected_sha256 = expected_sha256
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        super().connect()
        if not self._expected_sha256:
            return
        der = self.sock.getpeercert(binary_form=True) if self.sock else None
        actual = hashlib.sha256(der or b"").hexdigest()
        if not secrets.compare_digest(actual, self._expected_sha256):
            self.close()
            raise ssl.SSLError(
                "SafeLine console certificate fingerprint mismatch"
            )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, expected_sha256: str) -> None:
        super().__init__(context=context)
        self._expected_sha256 = expected_sha256

    def https_open(self, req: Any) -> Any:
        return self.do_open(
            _PinnedHTTPSConnection,
            req,
            context=self._context,
            expected_sha256=self._expected_sha256,
        )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Any,
        fp: Any,
        code: int,
        msg: Any,
        headers: Any,
        newurl: str,
    ) -> Any:
        raise PerfFailure("SafeLine console redirects are not allowed")


class _ConsoleClient:
    """Small HTTPS client for the local SafeLine management console."""

    def __init__(
        self,
        base_url: str,
        *,
        ca_file: str | None = None,
        cert_sha256: str | None = None,
        allow_insecure: bool = False,
    ) -> None:
        self.base_url = _validate_console_base_url(base_url)
        self.cookies = http.cookiejar.CookieJar()
        context, pin = _console_ssl_configuration(
            ca_file=ca_file,
            cert_sha256=cert_sha256,
            allow_insecure=allow_insecure,
        )
        self._context = context
        self._pin = pin
        handlers: list[Any] = [
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
            urllib.request.HTTPCookieProcessor(self.cookies),
        ]
        if pin is not None:
            handlers.append(_PinnedHTTPSHandler(context, pin))
        else:
            handlers.append(urllib.request.HTTPSHandler(context=context))
        self.opener = urllib.request.build_opener(*handlers)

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


def _console_client_from_options(
    options: ResolveOptions,
    mgt_port: int,
) -> _ConsoleClient:
    ca_file = env_value(options, "WAF_BENCH_SAFELINE_TLS_CA")
    cert_pin = env_value(options, "WAF_BENCH_SAFELINE_TLS_CERT_SHA256")
    allow_insecure = env_value(
        options, "WAF_BENCH_SAFELINE_TLS_INSECURE"
    ).lower() in {"1", "true", "yes", "on"}
    return _ConsoleClient(
        f"https://127.0.0.1:{mgt_port}",
        ca_file=ca_file or None,
        cert_sha256=cert_pin or None,
        allow_insecure=allow_insecure,
    )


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
    allowed_variables: frozenset[str] = SAFELINE_COMPOSE_VARIABLES,
) -> str:
    """Expand compose-style variables from an explicit whitelist only."""

    _scan_compose_expression(expression, allowed_variables)

    def replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(4) or ""
        if name not in allowed_variables:
            raise PerfFailure(f"compose variable {name} is not allowed")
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


def _strip_dollar_escapes(text: str) -> str:
    return text.replace("$$", "")


def _parse_variable_inner(inner: str) -> tuple[str, str] | None:
    if "$" in inner:
        raise PerfFailure("nested compose variable expressions are not allowed")
    match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(.*)$", inner, re.DOTALL)
    if match is None:
        return None
    name, rest = match.group(1), match.group(2)
    if rest == "":
        return name, ""
    if rest.startswith(":-"):
        return name, ":-"
    if rest.startswith("-"):
        return name, "-"
    if rest.startswith(":?"):
        return name, ":?"
    if rest.startswith("?"):
        return name, "?"
    return name, rest


def _scan_compose_expression(
    expression: str,
    allowed_variables: frozenset[str] = SAFELINE_COMPOSE_VARIABLES,
) -> None:
    """Reject unknown, nested, or malformed Compose variable references."""

    if not isinstance(expression, str) or "$" not in expression:
        return
    position = 0
    for match in _VAR_TOKEN_RE.finditer(expression):
        segment = expression[position : match.start()]
        if "${" in _strip_dollar_escapes(segment):
            raise PerfFailure("malformed compose variable expression")
        position = match.end()
        token = match.group(0)
        if token == "$$":
            continue
        if token.startswith("${"):
            parsed = _parse_variable_inner(match.group(1) or "")
            if parsed is None:
                raise PerfFailure("unsupported compose variable expression")
            name, operator = parsed
            if name not in allowed_variables:
                raise PerfFailure(f"compose variable {name} is not allowed")
            if operator not in {"", ":-", "-", ":?", "?"}:
                raise PerfFailure(
                    f"unsupported operator for compose variable {name}"
                )
        else:
            name = match.group(2) or ""
            if name not in allowed_variables:
                raise PerfFailure(f"compose variable {name} is not allowed")
    tail = expression[position:]
    if "${" in _strip_dollar_escapes(tail):
        raise PerfFailure("malformed compose variable expression")


def _validate_compose_tree_variables(
    value: Any,
    allowed_variables: frozenset[str] = SAFELINE_COMPOSE_VARIABLES,
) -> None:
    if isinstance(value, str):
        _scan_compose_expression(value, allowed_variables)
    elif isinstance(value, list):
        for item in value:
            _validate_compose_tree_variables(item, allowed_variables)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                _scan_compose_expression(key, allowed_variables)
            _validate_compose_tree_variables(item, allowed_variables)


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


class _ComposeYamlError(ValueError):
    pass


class _YamlLine:
    __slots__ = ("indent", "content", "lineno")

    def __init__(self, indent: int, content: str, lineno: int) -> None:
        self.indent = indent
        self.content = content
        self.lineno = lineno


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    index = 0
    while index < len(line):
        ch = line[index]
        if in_single:
            if ch == "'":
                if index + 1 < len(line) and line[index + 1] == "'":
                    index += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\":
                index += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (index == 0 or line[index - 1].isspace()):
                return line[:index]
        index += 1
    return line


def _scalar_from_plain(raw: str) -> Any:
    text = raw.strip()
    if not text or text.lower() in {"null", "~"}:
        return None
    if text.lower() == "true":
        return True
    if text.lower() == "false":
        return False
    return text


def _validate_env_value(key: str, value: Any) -> str:
    if not isinstance(key, str) or not _ENV_KEY_RE.fullmatch(key):
        raise PerfFailure(f"SafeLine env key is invalid: {key!r}")
    text = "" if value is None else str(value)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise PerfFailure(
            f"SafeLine env value for {key} contains CR/LF or control characters"
        )
    return text


def _encode_env_value(text: str) -> str:
    if text == "":
        return ""
    if _ENV_SAFE_UNQUOTED_RE.fullmatch(text):
        return text
    if "'" not in text:
        return "'" + text + "'"
    escaped = (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "$$")
    )
    return '"' + escaped + '"'


def render_env_file(values: Mapping[str, Any]) -> str:
    """Render a Compose env file after rejecting CR/LF and control chars."""

    lines: list[str] = []
    for key, value in values.items():
        clean = _validate_env_value(key, value)
        lines.append(f"{key}={_encode_env_value(clean)}")
    return "\n".join(lines) + "\n"


def _parse_env_file(text: str) -> dict[str, str]:
    if any(ord(ch) < 0x20 and ch != "\n" for ch in text):
        raise PerfFailure(
            "SafeLine env file contains CR/LF or control characters"
        )
    values: dict[str, str] = {}
    for lineno, raw_line in enumerate(text.split("\n"), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, sep, rest = line.partition("=")
        key = key.strip()
        if not sep or not _ENV_KEY_RE.fullmatch(key):
            raise PerfFailure(
                f"SafeLine env file has an invalid entry at line {lineno}"
            )
        if key in values:
            raise PerfFailure(f"SafeLine env file duplicates key {key}")
        rest = rest.lstrip(" \t")
        if rest.startswith("'"):
            end = rest.find("'", 1)
            if end < 0:
                raise PerfFailure(
                    f"SafeLine env file has an unterminated quote at line {lineno}"
                )
            value = rest[1:end]
            tail = rest[end + 1 :].strip()
            if tail and not tail.startswith("#"):
                raise PerfFailure(
                    f"SafeLine env file has trailing data at line {lineno}"
                )
        elif rest.startswith('"'):
            chars: list[str] = []
            index = 1
            closed = False
            while index < len(rest):
                ch = rest[index]
                if ch == "\\":
                    if index + 1 >= len(rest):
                        raise PerfFailure(
                            f"SafeLine env file has an invalid escape at line {lineno}"
                        )
                    nxt = rest[index + 1]
                    if nxt in {'"', "\\"}:
                        chars.append(nxt)
                        index += 2
                        continue
                    raise PerfFailure(
                        f"SafeLine env file has an invalid escape at line {lineno}"
                    )
                if ch == "$" and index + 1 < len(rest) and rest[index + 1] == "$":
                    chars.append("$")
                    index += 2
                    continue
                if ch == '"':
                    closed = True
                    index += 1
                    break
                chars.append(ch)
                index += 1
            if not closed:
                raise PerfFailure(
                    f"SafeLine env file has an unterminated quote at line {lineno}"
                )
            value = "".join(chars)
            tail = rest[index:].strip()
            if tail and not tail.startswith("#"):
                raise PerfFailure(
                    f"SafeLine env file has trailing data at line {lineno}"
                )
        else:
            value = re.split(r"\s+#", rest, maxsplit=1)[0].strip()
        values[key] = _validate_env_value(key, value)
    return values


def read_env_file_nofollow(path: Path) -> dict[str, str]:
    raw = read_regular_file_bytes(path, label="SafeLine env file")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PerfFailure("SafeLine env file is not valid UTF-8") from exc
    return _parse_env_file(text)


def _read_json_regular(path: Path, *, label: str) -> Any | None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PerfFailure(f"failed to inspect {label}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise PerfFailure(
            f"refusing to read symlink or non-regular file for {label}"
        )
    raw = read_regular_file_bytes(path, label=label)
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _scrub_secret_values(text: str, secrets: list[str]) -> str:
    cleaned = str(text)
    for secret in secrets:
        if secret and len(secret) >= 6:
            cleaned = cleaned.replace(secret, _SECRET_SCRUB)
    return cleaned


def _read_quoted_prefix(text: str, start: int, lineno: int) -> tuple[str, int]:
    quote = text[start]
    index = start + 1
    if quote == "'":
        chars: list[str] = []
        while index < len(text):
            ch = text[index]
            if ch == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    chars.append("'")
                    index += 2
                    continue
                return "".join(chars), index + 1
            chars.append(ch)
            index += 1
        raise _ComposeYamlError(f"line {lineno}: unterminated single-quoted scalar")
    escaped = False
    while index < len(text):
        ch = text[index]
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            raw = text[start : index + 1]
            try:
                decoded = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise _ComposeYamlError(
                    f"line {lineno}: invalid double-quoted scalar"
                ) from exc
            if not isinstance(decoded, str):
                raise _ComposeYamlError(
                    f"line {lineno}: invalid double-quoted scalar"
                )
            return decoded, index + 1
        index += 1
    raise _ComposeYamlError(f"line {lineno}: unterminated double-quoted scalar")


class _FlowParser:
    def __init__(self, text: str, lineno: int) -> None:
        self.text = text
        self.pos = 0
        self.lineno = lineno

    def parse(self) -> Any:
        value = self._value()
        self._ws()
        if self.pos != len(self.text):
            raise _ComposeYamlError(
                f"line {self.lineno}: trailing flow collection content"
            )
        return value

    def _ws(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos] in " \t":
            self.pos += 1

    def _peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def _value(self) -> Any:
        self._ws()
        ch = self._peek()
        if not ch:
            return None
        if ch == "[":
            return self._list()
        if ch == "{":
            return self._dict()
        if ch in {"'", '"'}:
            value, self.pos = _read_quoted_prefix(
                self.text, self.pos, self.lineno
            )
            return value
        if ch in {"&", "*", "!"}:
            raise _ComposeYamlError(
                f"line {self.lineno}: YAML anchors/aliases/tags are not supported"
            )
        return self._plain(is_key=False)

    def _plain(self, *, is_key: bool) -> Any:
        start = self.pos
        while self.pos < len(self.text):
            ch = self.text[self.pos]
            if ch in ",]}":
                break
            if is_key and ch == ":":
                nxt = (
                    self.text[self.pos + 1]
                    if self.pos + 1 < len(self.text)
                    else ""
                )
                if not nxt or nxt.isspace() or nxt in ",}]":
                    break
            self.pos += 1
        raw = self.text[start : self.pos].strip()
        if raw[:1] in {"&", "*", "!"}:
            raise _ComposeYamlError(
                f"line {self.lineno}: YAML anchors/aliases/tags are not supported"
            )
        if raw == "<<":
            raise _ComposeYamlError(
                f"line {self.lineno}: YAML merge keys are not supported"
            )
        return _scalar_from_plain(raw)

    def _list(self) -> list[Any]:
        self.pos += 1
        items: list[Any] = []
        self._ws()
        if self._peek() == "]":
            self.pos += 1
            return items
        while True:
            items.append(self._value())
            self._ws()
            ch = self._peek()
            if ch == ",":
                self.pos += 1
                self._ws()
                if self._peek() == "]":
                    self.pos += 1
                    return items
                continue
            if ch == "]":
                self.pos += 1
                return items
            raise _ComposeYamlError(
                f"line {self.lineno}: invalid flow sequence"
            )

    def _dict(self) -> dict[str, Any]:
        self.pos += 1
        result: dict[str, Any] = {}
        self._ws()
        if self._peek() == "}":
            self.pos += 1
            return result
        while True:
            self._ws()
            if self._peek() in {"'", '"'}:
                key, self.pos = _read_quoted_prefix(
                    self.text, self.pos, self.lineno
                )
            else:
                key = self._plain(is_key=True)
            if key is None or isinstance(key, (dict, list)):
                raise _ComposeYamlError(
                    f"line {self.lineno}: invalid flow mapping key"
                )
            key_text = str(key)
            self._ws()
            if self._peek() != ":":
                raise _ComposeYamlError(
                    f"line {self.lineno}: expected ':' in flow mapping"
                )
            self.pos += 1
            item = self._value()
            if key_text in result:
                raise _ComposeYamlError(
                    f"line {self.lineno}: duplicate key in flow mapping"
                )
            result[key_text] = item
            self._ws()
            ch = self._peek()
            if ch == ",":
                self.pos += 1
                self._ws()
                if self._peek() == "}":
                    self.pos += 1
                    return result
                continue
            if ch == "}":
                self.pos += 1
                return result
            raise _ComposeYamlError(
                f"line {self.lineno}: invalid flow mapping"
            )


def _parse_yaml_key(raw_key: str, lineno: int) -> str:
    key = raw_key.strip()
    if not key:
        raise _ComposeYamlError(f"line {lineno}: empty mapping key")
    if key[0] in {"'", '"'}:
        value, end = _read_quoted_prefix(key, 0, lineno)
        if end != len(key):
            raise _ComposeYamlError(
                f"line {lineno}: trailing data after mapping key"
            )
        return value
    if key[0] in {"&", "*", "!", "?"}:
        raise _ComposeYamlError(
            f"line {lineno}: unsupported YAML mapping key"
        )
    if key == "<<":
        raise _ComposeYamlError(
            f"line {lineno}: YAML merge keys are not supported"
        )
    return key


def _try_split_key_value(
    content: str,
    lineno: int,
) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    depth = 0
    index = 0
    while index < len(content):
        ch = content[index]
        if in_single:
            if ch == "'":
                if index + 1 < len(content) and content[index + 1] == "'":
                    index += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\":
                index += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == ":" and depth == 0:
                if index + 1 == len(content) or content[index + 1].isspace():
                    raw_key = content[:index].strip()
                    if not raw_key:
                        raise _ComposeYamlError(
                            f"line {lineno}: empty mapping key"
                        )
                    return (
                        _parse_yaml_key(raw_key, lineno),
                        content[index + 1 :].strip(),
                    )
        index += 1
    return None


def _split_key_value(content: str, lineno: int) -> tuple[str, str]:
    split = _try_split_key_value(content, lineno)
    if split is None:
        raise _ComposeYamlError(f"line {lineno}: expected key: value")
    return split


def _parse_inline_value(text: str, lineno: int) -> Any:
    text = text.strip()
    if not text:
        return None
    if text[0] in "[{":
        return _FlowParser(text, lineno).parse()
    if text[0] in {"'", '"'}:
        value, end = _read_quoted_prefix(text, 0, lineno)
        if end != len(text):
            raise _ComposeYamlError(
                f"line {lineno}: trailing data after quoted scalar"
            )
        return value
    if text[0] in {"&", "*", "!"}:
        raise _ComposeYamlError(
            f"line {lineno}: YAML anchors/aliases/tags are not supported"
        )
    return _scalar_from_plain(text)


class _MiniYaml:
    """Small YAML subset parser for Compose files that fails closed."""

    def __init__(self, text: str) -> None:
        self.raw_lines = text.splitlines()
        self.pos = 0
        self.lookahead: _YamlLine | None = None
        self.has_lookahead = False

    def _read_line(self) -> _YamlLine | None:
        while self.pos < len(self.raw_lines):
            raw = self.raw_lines[self.pos]
            self.pos += 1
            lineno = self.pos
            if "\x00" in raw or "\x7f" in raw:
                raise _ComposeYamlError(
                    f"line {lineno}: control character in YAML"
                )
            leading = raw[: len(raw) - len(raw.lstrip(" \t"))]
            if "\t" in leading:
                raise _ComposeYamlError(
                    f"line {lineno}: tab indentation is not supported"
                )
            indent = len(leading)
            content = raw[indent:]
            stripped = _strip_yaml_comment(content).rstrip()
            if not stripped.strip():
                continue
            if indent == 0 and stripped in {"---", "..."}:
                if stripped == "...":
                    self.pos = len(self.raw_lines)
                    return None
                continue
            if indent == 0 and stripped.startswith("%"):
                raise _ComposeYamlError(
                    f"line {lineno}: YAML directives are not supported"
                )
            return _YamlLine(indent=indent, content=stripped.strip(), lineno=lineno)
        return None

    def _peek(self) -> _YamlLine | None:
        if not self.has_lookahead:
            self.lookahead = self._read_line()
            self.has_lookahead = True
        return self.lookahead

    def _consume(self) -> _YamlLine | None:
        line = self._peek()
        self.has_lookahead = False
        self.lookahead = None
        return line

    def parse(self) -> Any:
        line = self._peek()
        if line is None:
            return None
        if line.indent != 0:
            raise _ComposeYamlError(
                f"line {line.lineno}: document must start at column 0"
            )
        if line.content == "-" or line.content.startswith("- "):
            value = self._parse_sequence(0)
        else:
            value = self._parse_mapping(0)
        leftover = self._peek()
        if leftover is not None:
            raise _ComposeYamlError(
                f"line {leftover.lineno}: unexpected trailing content"
            )
        return value

    def _parse_block(self, indent: int) -> Any:
        line = self._peek()
        if line is None or line.indent < indent:
            return None
        if line.indent > indent:
            raise _ComposeYamlError(
                f"line {line.lineno}: unexpected indentation"
            )
        if line.content == "-" or line.content.startswith("- "):
            return self._parse_sequence(indent)
        return self._parse_mapping(indent)

    def _assign_entry(
        self,
        mapping: dict[str, Any],
        key: str,
        rest: str,
        indent: int,
        lineno: int,
    ) -> None:
        if key in mapping:
            raise _ComposeYamlError(
                f"line {lineno}: duplicate mapping key"
            )
        if rest == "":
            nxt = self._peek()
            if nxt is not None and nxt.indent > indent:
                mapping[key] = self._parse_block(nxt.indent)
            elif (
                nxt is not None
                and nxt.indent == indent
                and (nxt.content == "-" or nxt.content.startswith("- "))
            ):
                mapping[key] = self._parse_sequence(indent)
            else:
                mapping[key] = None
            return
        if rest[0] in "|>":
            mapping[key] = self._read_block_scalar(indent, rest, lineno)
            return
        mapping[key] = _parse_inline_value(rest, lineno)

    def _parse_mapping(self, indent: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        while True:
            line = self._peek()
            if line is None or line.indent < indent:
                break
            if line.indent > indent:
                raise _ComposeYamlError(
                    f"line {line.lineno}: unexpected indentation"
                )
            if line.content == "-" or line.content.startswith("- "):
                break
            self._consume()
            key, rest = _split_key_value(line.content, line.lineno)
            self._assign_entry(result, key, rest, indent, line.lineno)
        return result

    def _parse_sequence(self, indent: int) -> list[Any]:
        result: list[Any] = []
        while True:
            line = self._peek()
            if line is None or line.indent < indent:
                break
            if line.indent > indent:
                raise _ComposeYamlError(
                    f"line {line.lineno}: unexpected indentation"
                )
            if not (line.content == "-" or line.content.startswith("- ")):
                break
            self._consume()
            item_text = line.content[1:].strip() if line.content != "-" else ""
            if not item_text:
                nxt = self._peek()
                if nxt is not None and nxt.indent > indent:
                    result.append(self._parse_block(nxt.indent))
                else:
                    result.append(None)
                continue
            if item_text[0] in "|>":
                result.append(
                    self._read_block_scalar(indent, item_text, line.lineno)
                )
                continue
            split = _try_split_key_value(item_text, line.lineno)
            if split is not None:
                key, rest = split
                item_indent = indent + 2
                mapping: dict[str, Any] = {}
                self._assign_entry(mapping, key, rest, item_indent, line.lineno)
                while True:
                    nxt = self._peek()
                    if nxt is None or nxt.indent < item_indent:
                        break
                    if nxt.indent > item_indent:
                        raise _ComposeYamlError(
                            f"line {nxt.lineno}: unexpected indentation"
                        )
                    if nxt.content == "-" or nxt.content.startswith("- "):
                        break
                    self._consume()
                    sub_key, sub_rest = _split_key_value(
                        nxt.content, nxt.lineno
                    )
                    self._assign_entry(
                        mapping, sub_key, sub_rest, item_indent, nxt.lineno
                    )
                result.append(mapping)
                continue
            if item_text == "-" or item_text.startswith("- "):
                raise _ComposeYamlError(
                    f"line {line.lineno}: nested inline sequences are not supported"
                )
            result.append(_parse_inline_value(item_text, line.lineno))
            nxt = self._peek()
            if nxt is not None and nxt.indent > indent:
                raise _ComposeYamlError(
                    f"line {nxt.lineno}: unexpected indentation"
                )
        return result

    def _read_block_scalar(
        self,
        parent_indent: int,
        header: str,
        lineno: int,
    ) -> str:
        if self.has_lookahead:
            raise _ComposeYamlError(
                f"line {lineno}: invalid block scalar position"
            )
        style = header[0]
        chomping = "clip"
        explicit_indent: int | None = None
        for ch in header[1:].strip():
            if ch == "-":
                chomping = "strip"
            elif ch == "+":
                chomping = "keep"
            elif ch.isdigit() and ch != "0" and explicit_indent is None:
                explicit_indent = int(ch)
            else:
                raise _ComposeYamlError(
                    f"line {lineno}: unsupported block scalar header"
                )
        lines: list[str] = []
        block_indent: int | None = (
            parent_indent + explicit_indent
            if explicit_indent is not None
            else None
        )
        while self.pos < len(self.raw_lines):
            raw = self.raw_lines[self.pos]
            if not raw.strip():
                lines.append("")
                self.pos += 1
                continue
            leading = raw[: len(raw) - len(raw.lstrip(" \t"))]
            if "\t" in leading:
                raise _ComposeYamlError(
                    f"line {self.pos + 1}: tab indentation is not supported"
                )
            indent = len(leading)
            if indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = indent
            if indent < block_indent:
                raise _ComposeYamlError(
                    f"line {self.pos + 1}: invalid block scalar indentation"
                )
            lines.append(raw[block_indent:])
            self.pos += 1
        trailing_blanks = 0
        while lines and lines[-1] == "":
            lines.pop()
            trailing_blanks += 1
        if style == ">":
            chunks: list[str] = []
            previous_blank = True
            for item in lines:
                if item == "":
                    chunks.append("\n")
                    previous_blank = True
                else:
                    if not previous_blank:
                        chunks.append(" ")
                    chunks.append(item)
                    previous_blank = False
            text = "".join(chunks)
        else:
            text = "\n".join(lines)
        if lines:
            if chomping != "strip":
                text += "\n"
            if chomping == "keep":
                text += "\n" * trailing_blanks
        return text


def parse_compose_document(text: str) -> dict[str, Any]:
    """Parse the supported Compose YAML subset; fail closed on unsafe syntax."""

    try:
        document = _MiniYaml(text).parse()
    except _ComposeYamlError as exc:
        raise PerfFailure(f"SafeLine compose is not valid YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise PerfFailure("SafeLine compose must be a YAML mapping")
    return document


def _is_falsey(value: Any) -> bool:
    if value is None or value is False:
        return True
    if isinstance(value, str):
        return value.strip().lower() in {"", "false", "no", "off", "0"}
    if isinstance(value, (int, float)):
        return value == 0
    return False


def _expand_policy_value(
    value: Any,
    variables: Mapping[str, str],
    *,
    allowed_variables: frozenset[str] = SAFELINE_COMPOSE_VARIABLES,
) -> Any:
    if isinstance(value, str):
        return expand_compose_variables(
            value,
            variables,
            allowed_variables=allowed_variables,
        )
    return value


def _as_string_list(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        items: list[str] = []
        for item in value:
            if item is None:
                continue
            if isinstance(item, (dict, list)):
                raise PerfFailure(f"SafeLine compose {label} has an invalid entry")
            items.append(str(item))
        return items
    if isinstance(value, dict):
        return [str(key) for key in value]
    return [str(value)]


def _path_within(child: str, parent: str) -> bool:
    try:
        return os.path.commonpath([child, parent]) == parent
    except ValueError:
        return False


def _ensure_real_directory(path: Path, *, label: str, mode: int | None = None) -> None:
    path = Path(path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise PerfFailure(f"failed to create {label}: {exc}") from exc
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise PerfFailure(f"failed to inspect {label}: {exc}") from exc
    except OSError as exc:
        raise PerfFailure(f"failed to inspect {label}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise PerfFailure(
            f"{label} must be a real directory and not a symlink"
        )
    if mode is not None:
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def _validate_safeline_dir(safeline_dir: Path, runtime_dir: Path) -> Path:
    runtime_real = os.path.realpath(str(runtime_dir))
    path = Path(safeline_dir)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        info = None
    except OSError as exc:
        raise PerfFailure(f"failed to inspect SAFELINE_DIR: {exc}") from exc
    if info is not None and (
        stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
    ):
        raise PerfFailure(
            "SAFELINE_DIR must be a real directory and not a symlink"
        )
    if ".." in path.parts:
        raise PerfFailure("SAFELINE_DIR contains a disallowed path component")
    real = os.path.realpath(str(path))
    if real == runtime_real or not _path_within(real, runtime_real):
        raise PerfFailure(
            "SAFELINE_DIR must stay inside the SafeLine runtime directory"
        )
    return path


def _validate_host_mount_source(
    source: str,
    *,
    compose_dir: Path,
    safeline_dir: Path,
    readonly: bool,
) -> None:
    raw = source.strip()
    if not raw or _POLICY_REDACTED in raw:
        raise PerfFailure(
            "SafeLine compose bind mount source is invalid or contains a secret"
        )
    normalized = os.path.normpath(raw)
    if normalized in _ALLOWED_READONLY_HOST_MOUNTS:
        if readonly:
            return
        raise PerfFailure(
            "SafeLine compose may only mount allowlisted host files read-only"
        )
    root_real = os.path.realpath(str(safeline_dir))
    if raw.startswith("/"):
        candidate = raw
    else:
        candidate = os.path.join(str(compose_dir), raw)
    real_path = os.path.realpath(candidate)
    if real_path == "/" or not _path_within(real_path, root_real):
        raise PerfFailure(
            "SafeLine compose host bind mount escapes SAFELINE_DIR and was rejected"
        )


def _validate_service_volumes(
    raw_volumes: Any,
    variables: Mapping[str, str],
    *,
    compose_dir: Path,
    safeline_dir: Path,
) -> None:
    if raw_volumes is None:
        return
    if not isinstance(raw_volumes, list):
        raise PerfFailure("SafeLine compose service volumes must be a list")
    for entry in raw_volumes:
        if isinstance(entry, str):
            value = _expand_policy_value(entry, variables)
            if not isinstance(value, str):
                raise PerfFailure("SafeLine compose volume entry is invalid")
            parts = value.split(":")
            if len(parts) > 3:
                raise PerfFailure("SafeLine compose volume entry is invalid")
            if len(parts) == 1:
                if not parts[0].strip().startswith("/"):
                    raise PerfFailure(
                        "SafeLine compose volume target must be an absolute path"
                    )
                continue
            source = parts[0].strip()
            target = parts[1].strip()
            options = parts[2].strip().lower() if len(parts) == 3 else ""
            if not source or not target.startswith("/"):
                raise PerfFailure("SafeLine compose volume entry is invalid")
            readonly = "ro" in {
                item.strip() for item in options.split(",") if item.strip()
            }
            if (
                source.startswith("/")
                or source.startswith(".")
                or source.startswith("~")
                or "/" in source
            ):
                _validate_host_mount_source(
                    source,
                    compose_dir=compose_dir,
                    safeline_dir=safeline_dir,
                    readonly=readonly,
                )
            elif not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", source):
                raise PerfFailure(
                    "SafeLine compose named volume reference is invalid"
                )
            continue
        if isinstance(entry, dict):
            raw_source = entry.get("source")
            source_value = (
                _expand_policy_value(raw_source, variables)
                if raw_source is not None
                else None
            )
            source = (
                str(source_value).strip()
                if isinstance(source_value, str)
                else ""
            )
            target = str(entry.get("target") or "").strip()
            kind = str(entry.get("type") or "volume").strip().lower()
            if target and not target.startswith("/"):
                raise PerfFailure(
                    "SafeLine compose volume target must be an absolute path"
                )
            if kind == "bind":
                if not source:
                    raise PerfFailure(
                        "SafeLine compose bind mount is missing a source"
                    )
                _validate_host_mount_source(
                    source,
                    compose_dir=compose_dir,
                    safeline_dir=safeline_dir,
                    readonly=not _is_falsey(entry.get("read_only")),
                )
            elif kind == "volume":
                if source and (
                    source.startswith("/")
                    or source.startswith(".")
                    or source.startswith("~")
                    or "/" in source
                ):
                    raise PerfFailure(
                        "SafeLine compose volume source must be a named volume"
                    )
            elif kind == "tmpfs":
                continue
            else:
                raise PerfFailure(
                    "SafeLine compose uses an unsupported volume type"
                )
            continue
        raise PerfFailure("SafeLine compose volume entry is invalid")


def _validate_top_level_volumes(raw_volumes: Any) -> None:
    if raw_volumes is None:
        return
    if not isinstance(raw_volumes, dict):
        raise PerfFailure("SafeLine compose volumes section must be a mapping")
    for name, config in raw_volumes.items():
        if config is None:
            continue
        if not isinstance(config, dict):
            raise PerfFailure(
                f"SafeLine compose volume {name!r} definition is invalid"
            )
        driver = str(config.get("driver") or "local").strip().lower()
        if driver != "local":
            raise PerfFailure(
                f"SafeLine compose volume {name!r} uses a disallowed driver"
            )
        driver_opts = config.get("driver_opts")
        if driver_opts:
            raise PerfFailure(
                f"SafeLine compose volume {name!r} uses disallowed driver_opts"
            )
        if config.get("external"):
            raise PerfFailure(
                f"SafeLine compose volume {name!r} may not reference an external volume"
            )


def validate_compose_policy(
    compose_text: str,
    variables: Mapping[str, str],
    *,
    safeline_dir: Path,
    compose_dir: Path,
) -> dict[str, Any]:
    """Validate SafeLine Compose variables, images, and container policy."""

    document = parse_compose_document(compose_text)
    _validate_compose_tree_variables(document)
    allowed_top_level = {
        "version",
        "name",
        "services",
        "networks",
        "volumes",
        "x-*",
    }
    for key in document:
        if key == "include":
            raise PerfFailure("SafeLine compose include files are not allowed")
        if key in {"configs", "secrets"} and document.get(key):
            raise PerfFailure(
                f"SafeLine compose {key} host files are not allowed"
            )
        if key.startswith("x-"):
            continue
        if key not in allowed_top_level:
            raise PerfFailure(
                f"SafeLine compose top-level key is not allowed: {key}"
            )
    _validate_top_level_volumes(document.get("volumes"))
    services = document.get("services")
    if not isinstance(services, dict) or not services:
        raise PerfFailure("SafeLine compose must define at least one service")

    images: list[str] = []
    for service_name, service in services.items():
        if not isinstance(service, dict):
            raise PerfFailure(
                f"SafeLine compose service {service_name!r} must be a mapping"
            )
        context = f"SafeLine compose service {service_name!r}"
        if "privileged" in service:
            privileged = _expand_policy_value(service.get("privileged"), variables)
            if not _is_falsey(privileged):
                raise PerfFailure(f"{context} may not run privileged")
        if service.get("build"):
            raise PerfFailure(f"{context} may not build images")
        if service.get("extends"):
            raise PerfFailure(f"{context} may not use extends")
        if service.get("runtime"):
            raise PerfFailure(f"{context} may not select a custom runtime")
        for key in (
            "devices",
            "device_cgroup_rules",
            "device_requests",
            "volumes_from",
            "env_file",
            "configs",
            "secrets",
            "pid",
            "ipc",
            "uts",
            "userns_mode",
            "cgroup",
            "cgroup_parent",
        ):
            if key in service:
                value = service.get(key)
                if key in {"devices", "device_cgroup_rules", "device_requests"}:
                    if value is not None and value != [] and value != "":
                        raise PerfFailure(f"{context} may not use {key}")
                elif value is not None and value != [] and value != "":
                    raise PerfFailure(f"{context} may not use {key}")

        cap_add = _as_string_list(service.get("cap_add"), "cap_add")
        for item in cap_add:
            expanded = _expand_policy_value(item, variables)
            capability = str(expanded).strip().upper()
            if capability.startswith("CAP_"):
                capability = capability[4:]
            if capability not in _ALLOWED_CAP_ADD:
                raise PerfFailure(
                    f"{context} requests a disallowed capability: {capability or 'ALL'}"
                )

        for item in _as_string_list(service.get("security_opt"), "security_opt"):
            expanded = _expand_policy_value(item, variables)
            option = str(expanded).strip().lower()
            if any(
                bad in option
                for bad in (
                    "unconfined",
                    "disable",
                    "no-new-privileges:false",
                    "no-new-privileges=false",
                )
            ):
                raise PerfFailure(
                    f"{context} uses a disallowed security_opt"
                )
            if option.startswith(("seccomp=", "seccomp:")) and not option.endswith(
                ":default"
            ):
                raise PerfFailure(
                    f"{context} uses a custom seccomp profile"
                )
            if option.startswith(("apparmor=", "apparmor:")) and not option.endswith(
                ":docker-default"
            ):
                raise PerfFailure(
                    f"{context} uses a custom AppArmor profile"
                )

        network_mode = _expand_policy_value(
            service.get("network_mode"), variables
        )
        if network_mode is not None:
            mode = str(network_mode).strip().lower()
            if mode and (
                mode.startswith("container:")
                or mode
                not in {"host", "bridge", "default", "none"}
                and not mode.startswith("service:")
            ):
                raise PerfFailure(
                    f"{context} uses a disallowed network_mode"
                )

        sysctls = service.get("sysctls")
        if sysctls:
            if str(network_mode or "").strip().lower() == "host":
                raise PerfFailure(
                    f"{context} may not set sysctls with host networking"
                )
            if isinstance(sysctls, dict):
                keys = [str(key) for key in sysctls]
            else:
                keys = [
                    str(item).split("=", 1)[0]
                    for item in _as_string_list(sysctls, "sysctls")
                ]
            for key in keys:
                if key.strip().lower().startswith(
                    ("kernel.", "vm.", "fs.")
                ):
                    raise PerfFailure(
                        f"{context} sets a disallowed sysctl"
                    )

        _validate_service_volumes(
            service.get("volumes"),
            variables,
            compose_dir=compose_dir,
            safeline_dir=safeline_dir,
        )

        raw_image = service.get("image")
        if not isinstance(raw_image, str) or not raw_image.strip():
            raise PerfFailure(f"{context} has no image reference")
        image = expand_compose_variables(
            raw_image,
            variables,
            allowed_variables=SAFELINE_IMAGE_VARIABLES,
        ).strip()
        images.append(
            docker_utils.validate_image_reference(
                image,
                label=f"{context} image",
            )
        )
    return {"services": list(services.keys()), "images": images}


class SafeLineAdapter(BaseAdapter):
    target_id = "safeline"
    site_target = "safeline"

    def __init__(self) -> None:
        self._last_compose_bytes: bytes | None = None

    def _expected_compose_sha256(
        self,
        options: ResolveOptions,
        manifest: dict[str, Any],
    ) -> str | None:
        resolution = manifest.get("version_resolution", {})
        candidates = [
            options.compose_sha256,
            env_value(options, "WAF_BENCH_SAFELINE_COMPOSE_SHA256"),
            str(resolution.get("compose_sha256") or ""),
        ]
        pins: set[str] = set()
        for raw in candidates:
            text = str(raw or "").strip()
            if not text:
                continue
            if text.lower().startswith("sha256:"):
                text = text[7:]
            if not re.fullmatch(r"[0-9a-fA-F]{64}", text):
                raise PerfFailure(
                    "SafeLine compose SHA-256 pin must be 64 hex characters"
                )
            pins.add(text.lower())
        if len(pins) > 1:
            raise PerfFailure(
                "conflicting SafeLine compose SHA-256 pins were provided"
            )
        return next(iter(pins)) if pins else None

    def _compose_trusted(self, options: ResolveOptions) -> bool:
        if bool(getattr(options, "trust_compose", False)):
            return True
        return env_value(
            options, "WAF_BENCH_SAFELINE_TRUST_COMPOSE"
        ).lower() in {"1", "true", "yes", "on"}

    def _complete_policy_variables(
        self,
        values: Mapping[str, Any],
        *,
        safeline_dir: Path,
        options: ResolveOptions | None = None,
    ) -> dict[str, str]:
        result = {name: "" for name in SAFELINE_COMPOSE_VARIABLES}
        for name, value in values.items():
            if name not in result:
                continue
            if name in _SAFELINE_SECRET_VARIABLES:
                result[name] = _POLICY_REDACTED
            else:
                result[name] = str(value or "")
        result["SAFELINE_DIR"] = str(safeline_dir)
        if options is not None:
            if not result["MGT_PORT"]:
                result["MGT_PORT"] = str(
                    options.extra.get("mgt_port")
                    or env_value(options, "WAF_BENCH_SAFELINE_MGT_PORT")
                    or 9443
                )
            if not result["SUBNET_PREFIX"]:
                result["SUBNET_PREFIX"] = (
                    env_value(options, "WAF_BENCH_SAFELINE_SUBNET_PREFIX")
                    or "172.22.222"
                )
        if not result["MGT_PORT"]:
            result["MGT_PORT"] = "9443"
        if not result["SUBNET_PREFIX"]:
            result["SUBNET_PREFIX"] = "172.22.222"
        for name in _SAFELINE_SECRET_VARIABLES:
            result[name] = _POLICY_REDACTED
        return result

    def _policy_variables(
        self,
        options: ResolveOptions,
        manifest: dict[str, Any],
        *,
        safeline_dir: Path,
    ) -> dict[str, str]:
        variables, _ = self._variables(options, manifest)
        return self._complete_policy_variables(
            variables,
            safeline_dir=safeline_dir,
            options=options,
        )

    def _scoped_secret_values(
        self,
        values: Mapping[str, Any],
    ) -> list[str]:
        return [
            str(values[name])
            for name in _SAFELINE_SECRET_VARIABLES
            if name in values and len(str(values[name])) >= 6
        ]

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
        expected_sha256 = self._expected_compose_sha256(options, manifest)
        trusted = self._compose_trusted(options)
        if expected_sha256 is None and not trusted:
            raise PerfFailure(
                "SafeLine compose is not pinned; provide --compose-sha256 or "
                "WAF_BENCH_SAFELINE_COMPOSE_SHA256 to verify integrity, or "
                "explicitly trust the unpinned source with --trust-compose or "
                "WAF_BENCH_SAFELINE_TRUST_COMPOSE=1"
            )
        integrity = {
            "mode": "pinned-sha256" if expected_sha256 else "explicit-trust",
            "verified": bool(expected_sha256),
            "expected_sha256": expected_sha256,
        }

        def verify(data: bytes) -> str:
            digest = sha256_bytes(data)
            if expected_sha256 is not None and digest.lower() != expected_sha256:
                raise PerfFailure(
                    "SafeLine compose SHA-256 mismatch: "
                    f"expected {expected_sha256}, got {digest}"
                )
            return digest

        if local_raw:
            path = Path(local_raw).expanduser().resolve()
            if not path.is_file():
                raise PerfFailure(f"SafeLine compose file not found: {path}")
            data = path.read_bytes()
            digest = verify(data)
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
                "sha256": digest,
                "size_bytes": len(data),
                "integrity": integrity,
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
        parsed_url = http_utils.validate_https_url(url)
        host = (parsed_url.hostname or "").strip().lower().rstrip(".")
        official_source = override is None
        if official_source and host != _OFFICIAL_COMPOSE_HOST and not host.endswith(
            tuple("." + suffix for suffix in _OFFICIAL_COMPOSE_SUFFIXES)
        ):
            raise PerfFailure(
                "official SafeLine compose URL must use an official host"
            )
        display_url = http_utils.redact_url(url)
        redirect_hosts = frozenset({host})
        redirect_suffixes = (
            _OFFICIAL_COMPOSE_SUFFIXES if official_source else ()
        )

        cache_dir = self.cache_dir(options)
        cache_file = cache_dir / "compose.yaml"
        if options.offline or options.use_cache:
            try:
                cache_info = os.lstat(cache_file)
            except FileNotFoundError:
                raise PerfSkip(
                    "SafeLine compose cache is unavailable for offline resolution: "
                    f"{cache_file}"
                ) from None
            except OSError as exc:
                raise PerfFailure(
                    f"failed to inspect cached SafeLine compose: {exc}"
                ) from exc
            if stat.S_ISLNK(cache_info.st_mode) or not stat.S_ISREG(
                cache_info.st_mode
            ):
                raise PerfFailure(
                    "refusing to read symlink or non-regular cached SafeLine compose"
                )
            data = read_regular_file_bytes(
                cache_file, label="cached SafeLine compose"
            )
            digest = verify(data)
            meta = _read_json_regular(
                cache_file.with_name("compose.meta.json"),
                label="cached SafeLine compose metadata",
            )
            if isinstance(meta, dict):
                recorded = str(meta.get("sha256") or "").lower()
                if recorded and recorded != digest.lower():
                    raise PerfFailure(
                        "cached SafeLine compose does not match its recorded SHA-256"
                    )
            source = {
                **source_record(
                    "cached-compose",
                    display_url,
                    url=display_url,
                    override=override,
                    latest=True,
                    resolved_at=resolved_at,
                ),
                "sha256": digest,
                "size_bytes": len(data),
                "integrity": integrity,
            }
            return data, source, display_url

        fetched = http_utils.fetch_bytes(
            url,
            timeout=60.0,
            max_bytes=4 * 1024 * 1024,
            allowed_hosts=redirect_hosts,
            allowed_suffixes=redirect_suffixes,
        )
        digest = verify(fetched.data)
        write_bytes_atomic(cache_file, fetched.data, mode=0o600)
        write_json_atomic(
            cache_file.with_name("compose.meta.json"),
            {
                "url": display_url,
                "sha256": digest,
                "size_bytes": len(fetched.data),
                "fetched_at": resolved_at,
            },
            mode=0o600,
        )
        source = {
            **source_record(
                "official-compose",
                display_url,
                url=display_url,
                override=override,
                latest=True,
                resolved_at=resolved_at,
            ),
            "sha256": digest,
            "size_bytes": len(fetched.data),
            "etag": fetched.etag,
            "last_modified": fetched.last_modified,
            "integrity": integrity,
        }
        return fetched.data, source, display_url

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
        variables, overrides = self._variables(options, manifest)
        for name, value in variables.items():
            _validate_env_value(name, value)
        runtime_dir = self.runtime_dir(options)
        safeline_dir = runtime_dir / "safeline"
        _validate_safeline_dir(safeline_dir, runtime_dir)
        policy_variables = self._complete_policy_variables(
            variables,
            safeline_dir=safeline_dir,
            options=options,
        )
        inspection = validate_compose_policy(
            compose_text,
            policy_variables,
            safeline_dir=safeline_dir,
            compose_dir=runtime_dir,
        )
        expanded: list[str] = []
        for raw in inspection["images"]:
            ref = str(raw).strip()
            if ref and ref not in expanded:
                expanded.append(ref)
        if not expanded:
            raise PerfFailure("no image entries found in SafeLine compose file")
        if options.image.strip():
            # A direct --image override replaces the primary SafeLine
            # management image while the remaining components stay resolved.
            override_ref = docker_utils.validate_image_reference(
                options.image,
                label="--image override",
            )
            primary_index = next(
                (
                    index
                    for index, ref in enumerate(expanded)
                    if _role_for_image(ref) == "mgt"
                ),
                0,
            )
            expanded[primary_index] = override_ref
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
                try:
                    cache_info = os.lstat(cache_file)
                except FileNotFoundError:
                    cache_info = None
                except OSError as exc:
                    raise PerfFailure(
                        f"failed to inspect cached SafeLine compose: {exc}"
                    ) from exc
                if cache_info is not None:
                    if stat.S_ISLNK(cache_info.st_mode) or not stat.S_ISREG(
                        cache_info.st_mode
                    ):
                        raise PerfFailure(
                            "refusing to read symlink or non-regular cached "
                            "SafeLine compose"
                        )
                    compose_bytes = read_regular_file_bytes(
                        cache_file, label="cached SafeLine compose"
                    )
        if compose_bytes is None:
            raise PerfFailure("SafeLine compose bytes are unavailable for prepare")
        try:
            compose_text = compose_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PerfFailure("SafeLine compose file is not valid UTF-8") from exc
        manifest = self.manifest()
        resolution_source = (
            resolution.get("source")
            if isinstance(resolution.get("source"), dict)
            else {}
        )
        expected_sha256 = self._expected_compose_sha256(options, manifest)
        compose_digest = sha256_bytes(compose_bytes)
        if expected_sha256 is not None and compose_digest.lower() != expected_sha256:
            raise PerfFailure(
                "SafeLine compose SHA-256 mismatch: "
                f"expected {expected_sha256}, got {compose_digest}"
            )
        recorded_sha = str(resolution_source.get("sha256") or "").lower()
        if recorded_sha and compose_digest.lower() != recorded_sha:
            raise PerfFailure("SafeLine compose changed after resolution")
        recorded_integrity = resolution_source.get("integrity")
        if (
            not recorded_sha
            and not isinstance(recorded_integrity, dict)
            and expected_sha256 is None
            and not self._compose_trusted(options)
        ):
            raise PerfFailure(
                "SafeLine compose integrity is unavailable; re-run resolve "
                "with a SHA-256 pin or explicit trust"
            )
        safeline_dir = runtime_dir / "safeline"
        _validate_safeline_dir(safeline_dir, runtime_dir)
        _ensure_real_directory(
            safeline_dir, label="SAFELINE_DIR"
        )
        _validate_safeline_dir(safeline_dir, runtime_dir)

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
            "MGT_PORT": "",
            "MGT_PROXY": "",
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
            "RIVER_WIRE_V2": "off",
            "RIVER_SELFCHECK": "audit",
            "RIVER_CN_CAPABILITY_GATE": "off",
            "RIVER_HEARTBEAT_EVIDENCE": "off",
            "DETECTOR_MGMT_AUTH": "on",
            "DETECTOR_UPDATE_VERIFY": "on",
            "DETECTOR_UPDATE_PUBLIC_KEY": "",
            "ENTITLEMENT_CONSUMER_VERIFY": "off",
        }
        mgt_port_raw = (
            options.extra.get("mgt_port")
            or env_value(options, "WAF_BENCH_SAFELINE_MGT_PORT")
            or 9443
        )
        try:
            mgt_port = int(str(mgt_port_raw).strip())
        except (TypeError, ValueError) as exc:
            raise PerfFailure(
                "SafeLine MGT_PORT must be an integer TCP port"
            ) from exc
        if not 1 <= mgt_port <= 65535:
            raise PerfFailure("SafeLine MGT_PORT must be between 1 and 65535")
        env_values["MGT_PORT"] = str(mgt_port)
        env_text = render_env_file(env_values)
        policy_variables = self._complete_policy_variables(
            env_values,
            safeline_dir=safeline_dir,
        )
        validate_compose_policy(
            compose_text,
            policy_variables,
            safeline_dir=safeline_dir,
            compose_dir=runtime_dir,
        )

        resources = safeline_dir / "resources"
        _ensure_real_directory(
            resources, label="SafeLine resources directory"
        )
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
            _ensure_real_directory(
                resources / name,
                label=f"SafeLine {name} directory",
            )
        _ensure_real_directory(
            resources / "postgres", label="SafeLine postgres directory"
        )
        _ensure_real_directory(
            resources / "postgres" / "data",
            label="SafeLine postgres data directory",
        )
        logs_dir = safeline_dir / "logs"
        _ensure_real_directory(logs_dir, label="SafeLine logs directory")
        for name in ("nginx", "detector"):
            _ensure_real_directory(
                logs_dir / name,
                label=f"SafeLine {name} log directory",
            )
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
        write_bytes_atomic(compose_path, compose_bytes, mode=0o600)

        env_path = runtime_dir / ".env"
        write_bytes_atomic(env_path, env_text.encode("utf-8"), mode=0o600)
        write_json_atomic(
            runtime_dir / "launch.json",
            {
                "compose": str(compose_path),
                "env_file": str(env_path),
                "safeline_dir": str(safeline_dir),
                "mgt_port": mgt_port,
                "compose_sha256": compose_digest,
            },
            mode=0o600,
        )
        state["artifacts"] = {
            "compose_path": str(compose_path),
            "env_path": str(env_path),
            "safeline_dir": str(safeline_dir),
            "mgt_port": mgt_port,
            "compose_sha256": compose_digest,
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
        if not compose_path.is_file() or not env_path.is_file():
            raise PerfFailure(
                "SafeLine compose/env files are missing; run prepare first"
            )
        try:
            compose_bytes = read_regular_file_bytes(
                compose_path, label="SafeLine compose"
            )
            env_bytes = read_regular_file_bytes(
                env_path, label="SafeLine env file"
            )
            compose_text = compose_bytes.decode("utf-8")
            env_text = env_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PerfFailure(
                f"failed to read prepared SafeLine compose/env files: {exc}"
            ) from exc
        artifacts = state.get("artifacts") or {}
        resolution = (
            state.get("resolution")
            if isinstance(state.get("resolution"), dict)
            else {}
        )
        resolution_source = (
            resolution.get("source")
            if isinstance(resolution.get("source"), dict)
            else {}
        )
        expected_sha = str(
            artifacts.get("compose_sha256")
            or resolution_source.get("sha256")
            or ""
        ).lower()
        compose_digest = sha256_bytes(compose_bytes)
        if not expected_sha:
            raise PerfFailure(
                "SafeLine compose integrity is unavailable; run prepare again"
            )
        if compose_digest.lower() != expected_sha:
            raise PerfFailure(
                "prepared SafeLine compose changed on disk; run prepare again"
            )
        expected_pin = self._expected_compose_sha256(options, self.manifest())
        if expected_pin is not None and compose_digest.lower() != expected_pin:
            raise PerfFailure(
                "SafeLine compose SHA-256 mismatch: "
                f"expected {expected_pin}, got {compose_digest}"
            )
        integrity = resolution_source.get("integrity")
        if expected_pin is None and not (
            isinstance(integrity, dict)
            and integrity.get("mode") in {"pinned-sha256", "explicit-trust"}
        ):
            raise PerfFailure(
                "SafeLine compose trust is not recorded; run prepare with "
                "--compose-sha256 or --trust-compose"
            )
        env_map = _parse_env_file(env_text)
        unknown_env_keys = sorted(
            set(env_map) - set(SAFELINE_COMPOSE_VARIABLES)
        )
        if unknown_env_keys:
            raise PerfFailure(
                "SafeLine env file contains unexpected keys: "
                + ", ".join(unknown_env_keys)
            )
        env_safeline_dir = env_map.get("SAFELINE_DIR", "")
        if not env_safeline_dir:
            raise PerfFailure("SafeLine env file is missing SAFELINE_DIR")
        safeline_dir = Path(
            str(
                artifacts.get("safeline_dir")
                or env_safeline_dir
                or (compose_path.parent / "safeline")
            )
        )
        expected_runtime = Path(os.path.realpath(self.runtime_dir(options)))
        runtime_dir = Path(
            str(state.get("runtime_dir") or compose_path.parent)
        )
        if Path(os.path.realpath(runtime_dir)) != expected_runtime:
            raise PerfFailure(
                "SafeLine runtime directory does not match prepared state"
            )
        if (
            Path(os.path.realpath(compose_path.parent)) != expected_runtime
            or Path(os.path.realpath(env_path.parent)) != expected_runtime
        ):
            raise PerfFailure(
                "SafeLine compose/env files are outside the runtime directory"
            )
        _validate_safeline_dir(safeline_dir, runtime_dir)
        if (
            Path(env_safeline_dir) != safeline_dir
            or os.path.realpath(env_safeline_dir)
            != os.path.realpath(str(safeline_dir))
        ):
            raise PerfFailure(
                "SafeLine env SAFELINE_DIR does not match prepared state"
            )
        policy_variables = self._complete_policy_variables(
            env_map,
            safeline_dir=safeline_dir,
        )
        validate_compose_policy(
            compose_text,
            policy_variables,
            safeline_dir=safeline_dir,
            compose_dir=compose_path.parent,
        )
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
            detail = _scrub_secret_values(
                detail,
                self._scoped_secret_values(env_map),
            )
            raise PerfFailure(
                "SafeLine docker compose up failed"
                + (f": {detail}" if detail else "")
            )
        try:
            mgt_port = int(
                (state.get("artifacts") or {}).get("mgt_port") or 9443
            )
        except (TypeError, ValueError) as exc:
            raise PerfFailure(
                "prepared SafeLine MGT_PORT is invalid; run prepare again"
            ) from exc
        if not 1 <= mgt_port <= 65535:
            raise PerfFailure(
                "prepared SafeLine MGT_PORT is outside 1-65535; run prepare again"
            )
        site_port_raw = options.extra.get("site_port")
        upstream_url = str(options.extra.get("upstream_url") or "").strip()
        if site_port_raw is not None and upstream_url:
            site_port = int(site_port_raw)
            self._bootstrap_site(options, mgt_port, site_port, upstream_url)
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
        options: ResolveOptions,
        mgt_port: int,
        site_port: int,
        upstream_url: str,
    ) -> None:
        """Reset the disposable admin password and create a benchmark site."""

        client = _console_client_from_options(options, mgt_port)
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
