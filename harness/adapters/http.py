"""Small stdlib HTTP helpers for official public target artifacts."""

from __future__ import annotations

import hashlib
import os
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Collection

from ..errors import PerfFailure

DEFAULT_USER_AGENT = "waf-bench/0.1 (+https://github.com/0waf/waf-bench)"
MAX_REDIRECTS = 3
REDACTED = "[redacted]"


@dataclass(frozen=True)
class FetchResult:
    data: bytes
    url: str
    etag: str | None
    last_modified: str | None


def redact_url(url: Any) -> str:
    """Remove credentials and query/fragment data from a URL for display."""

    text = str(url).strip()
    if not text:
        return text
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return REDACTED
    hierarchical = (
        parts.scheme.lower() in {"http", "https", "ftp"}
        and bool(parts.netloc or parts.hostname)
    )
    if not hierarchical:
        cleaned = text
        if "@" in cleaned:
            cleaned = "***@" + cleaned.rpartition("@")[2]
        for marker in ("?", "#"):
            if marker in cleaned:
                cleaned = cleaned.split(marker, 1)[0] + f"{marker}{REDACTED}"
        return cleaned if len(cleaned) <= 256 else cleaned[:256] + "..."
    netloc = parts.netloc
    if "@" in netloc:
        _, _, hostport = netloc.rpartition("@")
        netloc = f"***@{hostport}"
    rebuilt = f"{parts.scheme}:"
    if parts.netloc or text.startswith(f"{parts.scheme}://"):
        rebuilt += f"//{netloc}"
    rebuilt += parts.path
    if parts.query:
        rebuilt += f"?{REDACTED}"
    if parts.fragment:
        rebuilt += f"#{REDACTED}"
    return rebuilt


def redact_error_detail(detail: str, *urls: str) -> str:
    """Scrub raw URLs (including query values) from an error detail string."""

    text = str(detail)
    for url in urls:
        raw = str(url).strip()
        if not raw:
            continue
        text = text.replace(raw, redact_url(raw))
        try:
            query = urllib.parse.urlsplit(raw).query
        except ValueError:
            query = ""
        if query:
            text = text.replace(query, REDACTED)
    return text


def validate_https_url(url: str) -> urllib.parse.SplitResult:
    """Require a clean HTTPS URL without embedded credentials or control chars."""

    if not isinstance(url, str) or not url.strip():
        raise PerfFailure("download URL is empty")
    raw = url.strip()
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise PerfFailure("download URL contains whitespace or control characters")
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError as exc:
        raise PerfFailure("download URL is invalid") from exc
    scheme = parts.scheme.lower()
    if scheme != "https":
        raise PerfFailure(
            f"refusing non-HTTPS download URL (scheme={scheme or 'none'})"
        )
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise PerfFailure(
            "refusing download URL with embedded credentials: "
            + redact_url(raw)
        )
    if not (parts.hostname or "").strip():
        raise PerfFailure("download URL is missing a hostname")
    return parts


def _host_allowed(
    host: str,
    allowed_hosts: Collection[str] | None,
    allowed_suffixes: Collection[str],
) -> bool:
    normalized = host.lower().rstrip(".")
    if allowed_hosts is None and not allowed_suffixes:
        return True
    if allowed_hosts is not None:
        exact = {item.lower().rstrip(".") for item in allowed_hosts if item}
        if normalized in exact:
            return True
    for suffix in allowed_suffixes:
        clean = suffix.lower().strip().lstrip(".")
        if clean and (normalized == clean or normalized.endswith("." + clean)):
            return True
    return False


def validate_redirect_target(
    current_url: str,
    target_url: str,
    *,
    allowed_hosts: Collection[str] | None = None,
    allowed_suffixes: Collection[str] = (),
) -> str:
    """Resolve and validate a redirect hop against HTTPS and host policy."""

    resolved = urllib.parse.urljoin(current_url.strip(), target_url.strip())
    parts = validate_https_url(resolved)
    host = (parts.hostname or "").lower().rstrip(".")
    if not _host_allowed(host, allowed_hosts, allowed_suffixes):
        raise PerfFailure(f"refusing redirect to disallowed host: {host}")
    return resolved


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(
        self,
        initial_url: str,
        *,
        allowed_hosts: Collection[str] | None = None,
        allowed_suffixes: Collection[str] = (),
        max_redirects: int = MAX_REDIRECTS,
    ) -> None:
        super().__init__()
        self._current_url = initial_url
        self._allowed_hosts = allowed_hosts
        self._allowed_suffixes = tuple(allowed_suffixes)
        self._max_redirects = max_redirects
        self._redirects = 0

    def redirect_request(
        self,
        req: Any,
        fp: Any,
        code: int,
        msg: Any,
        headers: Any,
        newurl: str,
    ) -> Any:
        if self._redirects >= self._max_redirects:
            raise PerfFailure(
                f"download exceeded the {self._max_redirects}-redirect limit"
            )
        target = validate_redirect_target(
            self._current_url,
            newurl,
            allowed_hosts=self._allowed_hosts,
            allowed_suffixes=self._allowed_suffixes,
        )
        self._redirects += 1
        self._current_url = target
        return super().redirect_request(req, fp, code, msg, headers, target)


def _request(
    url: str,
    timeout: float,
    *,
    allowed_hosts: Collection[str] | None = None,
    allowed_suffixes: Collection[str] = (),
    max_redirects: int = MAX_REDIRECTS,
) -> Any:
    parts = validate_https_url(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if not _host_allowed(host, allowed_hosts, allowed_suffixes):
        raise PerfFailure(f"refusing download from disallowed host: {host}")
    raw_url = url.strip()
    request = urllib.request.Request(
        raw_url,
        headers={"User-Agent": DEFAULT_USER_AGENT},
    )
    handler = _SafeRedirectHandler(
        raw_url,
        allowed_hosts=allowed_hosts,
        allowed_suffixes=allowed_suffixes,
        max_redirects=max_redirects,
    )
    opener = urllib.request.build_opener(handler)
    try:
        return opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        raise PerfFailure(f"HTTP {exc.code} fetching {redact_url(raw_url)}") from exc
    except (urllib.error.URLError, OSError) as exc:
        detail = redact_error_detail(str(exc), raw_url)
        raise PerfFailure(f"failed to fetch {redact_url(raw_url)}: {detail}") from exc


def fetch_bytes(
    url: str,
    *,
    timeout: float = 30.0,
    max_bytes: int = 4 * 1024 * 1024,
    allowed_hosts: Collection[str] | None = None,
    allowed_suffixes: Collection[str] = (),
    max_redirects: int = MAX_REDIRECTS,
) -> FetchResult:
    """Fetch a small public document with a bounded response size."""

    response = _request(
        url,
        timeout,
        allowed_hosts=allowed_hosts,
        allowed_suffixes=allowed_suffixes,
        max_redirects=max_redirects,
    )
    try:
        data = response.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise PerfFailure(
                f"response from {redact_url(url)} exceeds the {max_bytes}-byte limit"
            )
        headers = response.headers
        return FetchResult(
            data=data,
            url=url,
            etag=headers.get("ETag") if headers is not None else None,
            last_modified=(
                headers.get("Last-Modified") if headers is not None else None
            ),
        )
    finally:
        response.close()


def safe_filename_from_url(url: str, default: str) -> str:
    """Derive a cache filename without path traversal components."""

    name = Path(urllib.parse.urlsplit(url).path).name
    if not name or name in {".", ".."} or "/" in name or "\\" in name:
        return default
    return name


def download_file(
    url: str,
    destination: Path,
    *,
    timeout: float = 600.0,
    max_seconds: float = 1800.0,
    max_bytes: int = 2 * 1024 * 1024 * 1024,
    allowed_hosts: Collection[str] | None = None,
    allowed_suffixes: Collection[str] = (),
    max_redirects: int = MAX_REDIRECTS,
) -> dict[str, Any]:
    """Download a public artifact to ``destination`` and return hash metadata."""

    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    response = _request(
        url,
        timeout,
        allowed_hosts=allowed_hosts,
        allowed_suffixes=allowed_suffixes,
        max_redirects=max_redirects,
    )
    digest = hashlib.sha256()
    size = 0
    deadline = time.monotonic() + max_seconds
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".part",
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            while True:
                if time.monotonic() > deadline:
                    raise PerfFailure(
                        f"download from {redact_url(url)} exceeded the "
                        f"{max_seconds}-second limit"
                    )
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise PerfFailure(
                        f"download from {redact_url(url)} exceeds the {max_bytes}-byte limit"
                    )
                digest.update(chunk)
                handle.write(chunk)
        os.replace(temp_path, destination)
        temp_path = None
        headers = response.headers
        return {
            "url": url,
            "path": destination,
            "sha256": digest.hexdigest(),
            "size_bytes": size,
            "etag": headers.get("ETag") if headers is not None else None,
            "last_modified": (
                headers.get("Last-Modified") if headers is not None else None
            ),
        }
    except PerfFailure:
        raise
    except OSError as exc:
        detail = redact_error_detail(str(exc), url)
        raise PerfFailure(f"failed to download {redact_url(url)}: {detail}") from exc
    finally:
        response.close()
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
