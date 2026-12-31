"""Upstream freshness checks for the non-0waf comparison targets."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

from . import REPO_ROOT
from .native_nginx import DEFAULT_IMAGE as DEFAULT_NGINX_IMAGE
from .native_nginx import IMAGE_ENV as NGINX_IMAGE_ENV
from .secvec_target import SECVEC_REPO, SECVEC_VERSION

USER_AGENT = "waf-bench-upstream-check/1"
DEFAULT_SAFELINE_COMPOSE_URL = "https://waf-ce.chaitin.cn/release/latest/compose.yaml"
DEFAULT_SAFELINE_COMPOSE_PATH = REPO_ROOT / ".data" / "cache" / "safeline" / "compose.yaml"
DEFAULT_AAWAF_CACHE_DIR = REPO_ROOT / ".data" / "cache" / "baota-aawaf"
DEFAULT_AAWAF_CLOUDWAF_URL = "https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz"
DEFAULT_AAWAF_IMAGES_URL = (
    "https://download.bt.cn/cloudwaf/package/btwaf_mysql_openresty-latest.tar.gz"
)
DEFAULT_MODSECURITY_IMAGE = "owasp/modsecurity-crs:nginx"
DOCKER_HUB_API = "https://hub.docker.com/v2/repositories"
_SEMVER_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")
_EXACT_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _http_get(url: str, *, timeout: float = 15.0) -> bytes:
    request = Request(url, headers={"User-Agent": USER_AGENT})
    with urlopen(request, timeout=timeout) as response:
        return response.read()


def _http_head(url: str, *, timeout: float = 15.0) -> dict[str, str]:
    request = Request(url, headers={"User-Agent": USER_AGENT}, method="HEAD")
    with urlopen(request, timeout=timeout) as response:
        return {key.lower(): value for key, value in response.headers.items()}


def _git_ls_remote_tags(repo_url: str, pattern: str) -> list[str]:
    url = repo_url.rstrip("/")
    if not url.endswith(".git"):
        url = f"{url}.git"
    result = subprocess.run(
        ["git", "ls-remote", "--tags", "--refs", url, pattern],
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or f"git ls-remote failed for {url}"
        )
    tags: list[str] = []
    for line in result.stdout.splitlines():
        if "\t" not in line:
            continue
        ref = line.split("\t", 1)[1]
        prefix = "refs/tags/"
        if ref.startswith(prefix):
            tags.append(ref[len(prefix):])
    return tags


def _semver(value: Any) -> tuple[int, int, int] | None:
    match = _SEMVER_RE.fullmatch(str(value).strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _exact_semver(value: Any) -> tuple[int, int, int] | None:
    match = _EXACT_SEMVER_RE.fullmatch(str(value).strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _parse_http_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _latest_complete_report(
    reports_dir: Path | None = None,
) -> tuple[str, dict[str, Any]] | None:
    root = reports_dir or (REPO_ROOT / "reports")
    if not root.is_dir():
        return None
    candidates: list[tuple[str, str, dict[str, Any]]] = []
    for entry in root.iterdir():
        summary = entry / "summary.json"
        if not entry.is_dir() or not summary.is_file():
            continue
        try:
            data = json.loads(summary.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if data.get("complete") and data.get("status") == "complete":
            candidates.append(
                (str(data.get("date") or ""), entry.name, data)
            )
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1]))
    _, name, data = candidates[-1]
    return name, data


def _reference_target(
    reference_summary: Mapping[str, Any] | None,
    target_id: str,
) -> dict[str, Any]:
    if not isinstance(reference_summary, Mapping):
        return {}
    targets = reference_summary.get("targets")
    if not isinstance(targets, list):
        return {}
    for target in targets:
        if isinstance(target, Mapping) and target.get("id") == target_id:
            return dict(target)
    return {}


def _split_image_ref(image: str) -> tuple[str, str, str]:
    ref = image.strip()
    digest = ""
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        repo, tag = ref.rsplit(":", 1)
    else:
        repo, tag = ref, "latest"
    return repo, tag, digest


def _docker_hub_repo(repo: str) -> str:
    if "/" not in repo:
        return f"library/{repo}"
    if repo.startswith("docker.io/"):
        repo = repo[len("docker.io/"):]
    return repo


def _docker_hub_json(path: str) -> dict[str, Any]:
    data = json.loads(_http_get(f"{DOCKER_HUB_API}/{path}").decode("utf-8"))
    if not isinstance(data, dict):
        raise RuntimeError(f"unexpected Docker Hub response for {path}")
    return data


def _docker_hub_tag_names(
    repo: str,
    *,
    name: str,
    max_pages: int = 3,
) -> list[str]:
    repo = _docker_hub_repo(repo)
    encoded = quote(name, safe="")
    url = (
        f"{DOCKER_HUB_API}/{repo}/tags?page_size=100&name={encoded}"
    )
    names: list[str] = []
    for _ in range(max_pages):
        doc = json.loads(_http_get(url).decode("utf-8"))
        results = doc.get("results") if isinstance(doc, dict) else None
        if not isinstance(results, list):
            break
        names.extend(
            str(item.get("name") or "")
            for item in results
            if isinstance(item, dict)
        )
        next_url = doc.get("next")
        if not isinstance(next_url, str) or not next_url:
            break
        url = next_url
    return [name for name in names if name]


def check_secvec() -> dict[str, Any]:
    tags = _git_ls_remote_tags(SECVEC_REPO, "v*")
    parsed = [
        (_semver(tag), tag)
        for tag in tags
        if _semver(tag) is not None
    ]
    latest = max(parsed, key=lambda item: item[0])[1] if parsed else ""
    current_version = _semver(SECVEC_VERSION)
    latest_version = _semver(latest)
    if latest_version is None:
        status = "unknown"
    elif current_version is not None and latest_version <= current_version:
        status = "up_to_date"
    else:
        status = "update_available"
    return {
        "status": status,
        "current": SECVEC_VERSION,
        "latest": latest,
        "source": f"{SECVEC_REPO} tags",
    }


def check_safeline(env: Mapping[str, str]) -> dict[str, Any]:
    url = (
        env.get("WAF_BENCH_SAFELINE_COMPOSE_URL", "").strip()
        or DEFAULT_SAFELINE_COMPOSE_URL
    )
    expected = env.get("WAF_BENCH_SAFELINE_COMPOSE_SHA256", "").strip().lower()
    compose_path = Path(
        env.get("WAF_BENCH_SAFELINE_COMPOSE", "").strip()
        or str(DEFAULT_SAFELINE_COMPOSE_PATH)
    ).expanduser()
    if not expected and compose_path.is_file():
        expected = hashlib.sha256(compose_path.read_bytes()).hexdigest()
    remote_bytes = _http_get(url)
    remote_sha = _sha256_bytes(remote_bytes)
    if not expected:
        status = "unknown"
    elif remote_sha == expected:
        status = "up_to_date"
    else:
        status = "update_available"
    return {
        "status": status,
        "current_sha256": expected,
        "latest_sha256": remote_sha,
        "source_url": url,
    }


def _compare_aawaf_package(
    local_path: Path,
    headers: Mapping[str, str],
) -> dict[str, Any]:
    remote_length_raw = headers.get("content-length")
    remote_length: int | None = None
    if remote_length_raw:
        try:
            remote_length = int(remote_length_raw)
        except ValueError:
            remote_length = None
    remote_modified = _parse_http_datetime(headers.get("last-modified"))
    detail: dict[str, Any] = {
        "local_path": str(local_path),
        "local_size": (
            local_path.stat().st_size if local_path.is_file() else None
        ),
        "remote_size": remote_length,
        "remote_last_modified": (
            remote_modified.isoformat().replace("+00:00", "Z")
            if remote_modified is not None
            else None
        ),
    }
    if not local_path.is_file():
        detail["status"] = "unknown"
        detail["reason"] = "local_cache_missing"
        return detail
    local_stat = local_path.stat()
    size_changed = (
        remote_length is not None and remote_length != local_stat.st_size
    )
    time_changed = (
        remote_modified is not None
        and remote_modified.timestamp() > local_stat.st_mtime + 60
    )
    if size_changed or time_changed:
        detail["status"] = "update_available"
        detail["reason"] = (
            "size_changed" if size_changed else "last_modified_newer"
        )
    elif remote_length is None and remote_modified is None:
        detail["status"] = "unknown"
        detail["reason"] = "remote_metadata_missing"
    else:
        detail["status"] = "up_to_date"
    return detail


def check_aawaf(env: Mapping[str, str]) -> dict[str, Any]:
    cache_dir = Path(
        env.get("WAF_BENCH_AAWAF_CACHE_DIR", "").strip()
        or str(DEFAULT_AAWAF_CACHE_DIR)
    ).expanduser()
    packages_dir = cache_dir / "packages"
    sources = {
        "cloudwaf": (
            env.get("WAF_BENCH_AAWAF_CLOUDWAF_URL", "").strip()
            or DEFAULT_AAWAF_CLOUDWAF_URL
        ),
        "images": (
            env.get("WAF_BENCH_AAWAF_IMAGES_URL", "").strip()
            or DEFAULT_AAWAF_IMAGES_URL
        ),
    }
    package_results: dict[str, Any] = {}
    for name, url in sources.items():
        headers = _http_head(url)
        filename = Path(urlparse(url).path).name or f"{name}.tar.gz"
        path_text = env.get(
            f"WAF_BENCH_AAWAF_{name.upper()}_PACKAGE", ""
        ).strip()
        local_path = (
            Path(path_text).expanduser()
            if path_text
            else packages_dir / filename
        )
        result = _compare_aawaf_package(local_path, headers)
        result["source_url"] = url
        package_results[name] = result
    statuses = [item["status"] for item in package_results.values()]
    if "update_available" in statuses:
        status = "update_available"
    elif any(value != "up_to_date" for value in statuses):
        status = "unknown"
    else:
        status = "up_to_date"
    return {"status": status, "packages": package_results}


def check_modsecurity(
    env: Mapping[str, str],
    reference_summary: Mapping[str, Any] | None,
) -> dict[str, Any]:
    image = (
        env.get("WAF_BENCH_MODSECURITY_IMAGE", "").strip()
        or DEFAULT_MODSECURITY_IMAGE
    )
    repo, tag, pinned_digest = _split_image_ref(image)
    repo_path = _docker_hub_repo(repo)
    doc = _docker_hub_json(
        f"{repo_path}/tags/{quote(tag, safe='')}"
    )
    remote_digest = str(doc.get("digest") or "").lower()
    reference = _reference_target(reference_summary, "modsecurity")
    expected = (
        pinned_digest.lower()
        or str(reference.get("digest") or "").lower()
    )
    if not expected or not remote_digest:
        status = "unknown"
    elif remote_digest == expected:
        status = "up_to_date"
    else:
        status = "update_available"
    return {
        "status": status,
        "image": image,
        "current_digest": expected,
        "latest_digest": remote_digest,
        "source": f"Docker Hub {repo_path}:{tag}",
    }


def _latest_stable_nginx_tag(
    tags: list[str],
    *,
    current_minor: int,
) -> str:
    parity = current_minor % 2
    candidates: list[tuple[tuple[int, int, int], str]] = []
    for tag in tags:
        version = _exact_semver(tag)
        if version is None:
            continue
        if version[1] % 2 != parity:
            continue
        candidates.append((version, tag))
    if not candidates:
        return ""
    return max(candidates, key=lambda item: item[0])[1]


def check_nginx(
    env: Mapping[str, str],
    reference_summary: Mapping[str, Any] | None,
) -> dict[str, Any]:
    image = (
        env.get(NGINX_IMAGE_ENV, "").strip()
        or DEFAULT_NGINX_IMAGE
    )
    repo, tag, pinned_digest = _split_image_ref(image)
    repo_path = _docker_hub_repo(repo)
    reference = _reference_target(reference_summary, "nginx")
    current_version = str(reference.get("version") or "").strip()
    current_version_tuple = _exact_semver(current_version)
    tag_version = _exact_semver(tag)
    if current_version_tuple is None:
        current_version = tag
        current_version_tuple = tag_version
    if current_version_tuple is None:
        return {
            "status": "unknown",
            "image": image,
            "reason": "current_version_unresolved",
        }
    minor = current_version_tuple[1]
    tag_names = [
        *_docker_hub_tag_names(
            repo_path,
            name=f"1.{minor}.",
            max_pages=2,
        ),
        *_docker_hub_tag_names(repo_path, name="1.", max_pages=3),
    ]
    latest_stable = _latest_stable_nginx_tag(
        tag_names, current_minor=minor
    )
    latest_tuple = _exact_semver(latest_stable)
    tag_doc = _docker_hub_json(
        f"{repo_path}/tags/{quote(current_version, safe='')}"
    )
    remote_digest = str(tag_doc.get("digest") or "").lower()
    expected_digest = (
        pinned_digest.lower()
        or str(reference.get("digest") or "").lower()
    )
    update_reason = ""
    if latest_tuple is not None and latest_tuple > current_version_tuple:
        status = "update_available"
        update_reason = "newer_stable_version"
    elif (
        expected_digest
        and remote_digest
        and expected_digest != remote_digest
    ):
        status = "update_available"
        update_reason = "tag_digest_changed"
    elif latest_tuple is None or not remote_digest:
        status = "unknown"
    else:
        status = "up_to_date"
    result: dict[str, Any] = {
        "status": status,
        "image": image,
        "current_version": current_version,
        "latest_stable": latest_stable,
        "current_digest": expected_digest,
        "latest_digest": remote_digest,
        "source": f"Docker Hub {repo_path}",
    }
    if update_reason:
        result["reason"] = update_reason
    return result


def run_upstream_checks(
    env: Mapping[str, str] | None = None,
    *,
    reference_summary: Mapping[str, Any] | None = None,
    reference_report_id: str = "",
    reports_dir: Path | None = None,
) -> dict[str, Any]:
    effective_env = dict(os.environ)
    if env:
        effective_env.update({str(k): str(v) for k, v in env.items()})
    if reference_summary is None:
        latest = _latest_complete_report(reports_dir)
        if latest is not None:
            reference_report_id, reference_summary = latest
    checks: dict[str, Any] = {}
    for target_id, fn in (
        ("secvec", check_secvec),
        ("safeline", lambda: check_safeline(effective_env)),
        ("aawaf", lambda: check_aawaf(effective_env)),
        (
            "modsecurity",
            lambda: check_modsecurity(effective_env, reference_summary),
        ),
        (
            "nginx",
            lambda: check_nginx(effective_env, reference_summary),
        ),
    ):
        try:
            checks[target_id] = fn()
        except Exception as exc:
            checks[target_id] = {
                "status": "error",
                "error": str(exc)[:300],
            }
    updates = [
        target_id
        for target_id, result in checks.items()
        if result.get("status") == "update_available"
    ]
    incomplete = [
        target_id
        for target_id, result in checks.items()
        if result.get("status") in {"unknown", "error"}
    ]
    if updates:
        status = "updates_available"
    elif incomplete:
        status = "incomplete"
    else:
        status = "up_to_date"
    return {
        "schema_version": 1,
        "checked_at": _utc_now(),
        "status": status,
        "updates_available": updates,
        "incomplete": incomplete,
        "reference_report": reference_report_id,
        "targets": checks,
    }
