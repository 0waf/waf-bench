"""Small stdlib HTTP helpers for official public target artifacts."""

from __future__ import annotations

import hashlib
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import PerfFailure

DEFAULT_USER_AGENT = "waf-bench/0.1 (+https://github.com/0waf/waf-bench)"


@dataclass(frozen=True)
class FetchResult:
    data: bytes
    url: str
    etag: str | None
    last_modified: str | None


def _request(url: str, timeout: float) -> Any:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": DEFAULT_USER_AGENT},
    )
    try:
        return urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        raise PerfFailure(f"HTTP {exc.code} fetching {url}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise PerfFailure(f"failed to fetch {url}: {exc}") from exc


def fetch_bytes(
    url: str,
    *,
    timeout: float = 30.0,
    max_bytes: int = 4 * 1024 * 1024,
) -> FetchResult:
    """Fetch a small public document with a bounded response size."""

    response = _request(url, timeout)
    try:
        data = response.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise PerfFailure(
                f"response from {url} exceeds the {max_bytes}-byte limit"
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
    max_bytes: int = 2 * 1024 * 1024 * 1024,
) -> dict[str, Any]:
    """Download a public artifact to ``destination`` and return hash metadata."""

    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    response = _request(url, timeout)
    digest = hashlib.sha256()
    size = 0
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
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise PerfFailure(
                        f"download from {url} exceeds the {max_bytes}-byte limit"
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
        raise PerfFailure(f"failed to download {url}: {exc}") from exc
    finally:
        response.close()
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
