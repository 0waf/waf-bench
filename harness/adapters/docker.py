"""Docker helpers shared by the benchmark target adapters."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any

from ..errors import PerfFailure
from ..proc import run_command

ROLLING_IMAGE_TAGS = frozenset(
    {
        "latest",
        "edge",
        "stable",
        "nginx",
        "nginx-alpine",
        "apache",
        "apache-alpine",
    }
)


@dataclass(frozen=True)
class DockerImage:
    ref: str
    image_id: str
    digest: str | None = None
    repo_digests: tuple[str, ...] = ()
    repo_tags: tuple[str, ...] = ()
    labels: dict[str, str] = field(default_factory=dict)
    env: tuple[str, ...] = ()
    architecture: str = ""
    os: str = ""
    created: str = ""
    size_bytes: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref": self.ref,
            "image_id": self.image_id,
            "repo_digest": self.digest,
            "digest": self.digest or self.image_id,
            "digest_kind": "repo_digest" if self.digest else "image_id",
            "repo_digests": list(self.repo_digests),
            "repo_tags": list(self.repo_tags),
            "architecture": self.architecture or None,
            "os": self.os or None,
            "created": self.created or None,
            "size_bytes": self.size_bytes,
        }


def _tail(text: str, limit: int = 600) -> str:
    return text.strip()[-limit:]


def run_docker(
    args: list[Any],
    *,
    timeout: float = 120.0,
) -> Any:
    """Run a docker CLI command and return its CompletedProcess."""

    try:
        return run_command(["docker", *args], timeout=timeout)
    except OSError as exc:
        raise PerfFailure(f"failed to run docker: {exc}") from exc


def docker_server_version() -> str | None:
    try:
        result = run_docker(
            ["version", "--format", "{{.Server.Version}}"],
            timeout=15,
        )
    except PerfFailure:
        return None
    if result.returncode != 0:
        return None
    value = result.stdout.strip()
    return value or None


def inspect_image(ref: str) -> DockerImage:
    """Inspect a local image and record its immutable ID and repo digest."""

    result = run_docker(["image", "inspect", ref], timeout=30)
    if result.returncode != 0:
        detail = _tail(result.stderr or result.stdout)
        raise PerfFailure(
            f"docker image inspect failed for {ref}"
            + (f": {detail}" if detail else "")
        )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise PerfFailure(
            f"docker image inspect returned invalid JSON for {ref}"
        ) from exc
    if (
        not isinstance(payload, list)
        or not payload
        or not isinstance(payload[0], dict)
    ):
        raise PerfFailure(
            f"docker image inspect returned no image data for {ref}"
        )
    data = payload[0]
    image_id = data.get("Id")
    if not isinstance(image_id, str) or not image_id:
        raise PerfFailure(
            f"docker image inspect returned no image ID for {ref}"
        )
    raw_digests = data.get("RepoDigests") or []
    repo_digests = tuple(str(item) for item in raw_digests if item)
    digest: str | None = None
    for item in repo_digests:
        _, sep, value = item.partition("@")
        if sep and value:
            digest = value
            break
    if not digest and "@" in ref:
        digest = ref.split("@", 1)[1] or None
    raw_tags = data.get("RepoTags") or []
    repo_tags = tuple(str(item) for item in raw_tags if item)
    config = data.get("Config") if isinstance(data.get("Config"), dict) else {}
    raw_labels = config.get("Labels") if isinstance(config.get("Labels"), dict) else {}
    labels = {
        str(key): str(value)
        for key, value in raw_labels.items()
        if value is not None
    }
    raw_env = config.get("Env") if isinstance(config.get("Env"), list) else []
    env = tuple(str(item) for item in raw_env if item)
    size = data.get("Size")
    return DockerImage(
        ref=ref,
        image_id=image_id,
        digest=digest,
        repo_digests=repo_digests,
        repo_tags=repo_tags,
        labels=labels,
        env=env,
        architecture=str(data.get("Architecture") or ""),
        os=str(data.get("Os") or ""),
        created=str(data.get("Created") or ""),
        size_bytes=int(size) if isinstance(size, int) else None,
    )


def pull_image(ref: str, *, timeout: float = 1800.0) -> None:
    """Pull an image from its registry."""

    result = run_docker(["pull", ref], timeout=timeout)
    if result.returncode != 0:
        detail = _tail(result.stderr or result.stdout)
        raise PerfFailure(
            f"docker pull failed for {ref}"
            + (f": {detail}" if detail else "")
            + "; use an explicit pinned local image/override for offline runs"
        )


def ensure_image(
    ref: str,
    *,
    pull: bool = True,
    refresh: bool = False,
    offline: bool = False,
) -> DockerImage:
    """Resolve an image locally, pulling when requested.

    ``refresh`` forces a registry pull for floating tags so each online run
    resolves the current latest image. Offline runs always inspect local
    images only.
    """

    if offline:
        return inspect_image(ref)
    if refresh and pull:
        pull_image(ref)
        return inspect_image(ref)
    try:
        return inspect_image(ref)
    except PerfFailure as inspect_error:
        if not pull:
            raise
        try:
            pull_image(ref)
        except PerfFailure as pull_error:
            raise PerfFailure(f"{pull_error} (after: {inspect_error})") from pull_error
        return inspect_image(ref)


def probe_image(image: str, script: str, *, timeout: float = 90.0) -> str:
    """Run a read-only probe script in a disposable no-network container."""

    result = run_docker(
        [
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "/bin/sh",
            image,
            "-c",
            script,
        ],
        timeout=timeout,
    )
    if result.returncode != 0:
        detail = _tail(result.stderr or result.stdout)
        raise PerfFailure(
            f"container probe failed for {image}"
            + (f": {detail}" if detail else "")
        )
    return result.stdout


def container_running(name: str) -> bool:
    result = run_docker(["inspect", "--format", "{{.State.Running}}", name], timeout=15)
    return result.returncode == 0 and result.stdout.strip().lower() == "true"


def container_id(name: str) -> str | None:
    result = run_docker(["inspect", "--format", "{{.Id}}", name], timeout=15)
    if result.returncode != 0:
        return None
    value = result.stdout.strip()
    return value or None


def image_tag(ref: str) -> tuple[str, str, str]:
    """Return (repository, tag, digest) for an image reference."""

    name_part, at, digest = ref.partition("@")
    last_slash = name_part.rfind("/")
    last_colon = name_part.rfind(":")
    if last_colon > last_slash:
        repo = name_part[:last_colon]
        tag = name_part[last_colon + 1 :]
    else:
        repo = name_part
        tag = ""
    return repo, tag, digest if at else ""


def is_floating_ref(
    ref: str,
    *,
    rolling_tags: frozenset[str] = ROLLING_IMAGE_TAGS,
) -> bool:
    """Return True when a reference is a rolling tag rather than a pin."""

    _, tag, digest = image_tag(ref)
    if digest:
        return False
    if not tag:
        return True
    return tag in rolling_tags
