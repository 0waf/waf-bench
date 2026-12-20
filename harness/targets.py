"""Target configuration helpers for the 0waf benchmark target.

The harness consumes the latest publicly available 0waf image (or an explicit
pinned override) and an external rules catalog. It never builds 0waf from
local source or compiles C tools.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from . import log
from .errors import PerfFailure, PerfSkip
from .proc import run_command

DEFAULT_0WAF_IMAGE = "0waf/0waf:latest"
IMAGE_ENV_VAR = "WAF_BENCH_0WAF_IMAGE"
OFFLINE_ENV_VAR = "WAF_BENCH_OFFLINE"
RULES_ENV_VAR = "WAF_BENCH_RULES"
PACK_CHECK_BIN_ENV_VAR = "WAF_PACK_CHECK_BIN"
LIBWAF_TOOLS_DIR_ENV_VAR = "LIBWAF_TOOLS_DIR"
DEFAULT_LIBWAF_TOOLS_IMAGE = "0waf/libwaf-tools:v0.1.0"
LIBWAF_TOOLS_IMAGE_ENV_VAR = "WAF_BENCH_LIBWAF_TOOLS_IMAGE"
WAFD_IN_IMAGE = "/usr/local/bin/wafd"
PACK_CHECK_IN_IMAGE = "/usr/local/bin/waf-pack-check"


@dataclass(frozen=True)
class ApplianceImage:
    image: str
    image_id: str
    owned: bool = False
    digest: str = ""
    repo_digests: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "image": self.image,
            "image_id": self.image_id,
            "digest": self.digest or None,
            "repo_digests": list(self.repo_digests),
        }


def _tail(text: str, limit: int = 600) -> str:
    return text.strip()[-limit:]


def _docker(
    args: list[object],
    *,
    timeout: float = 20.0,
) -> subprocess.CompletedProcess[str]:
    try:
        return run_command(["docker", *args], timeout=timeout)
    except OSError as exc:
        raise PerfFailure(f"failed to run docker: {exc}") from exc


def inspect_docker_image(image: str) -> ApplianceImage:
    """Inspect a local Docker image and record its ID and repo digest."""

    result = _docker(["image", "inspect", image], timeout=20)
    if result.returncode != 0:
        detail = _tail(result.stderr or result.stdout)
        raise PerfFailure(
            f"docker image inspect failed for {image}"
            + (f": {detail}" if detail else "")
        )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise PerfFailure(
            f"docker image inspect returned invalid JSON for {image}"
        ) from exc
    if (
        not isinstance(payload, list)
        or not payload
        or not isinstance(payload[0], dict)
    ):
        raise PerfFailure(
            f"docker image inspect returned no image data for {image}"
        )
    data = payload[0]
    image_id = data.get("Id")
    if not isinstance(image_id, str) or not image_id:
        raise PerfFailure(
            f"docker image inspect returned no image ID for {image}"
        )
    raw_digests = data.get("RepoDigests") or []
    repo_digests = tuple(str(item) for item in raw_digests if item)
    digest = ""
    for item in repo_digests:
        _, sep, value = item.partition("@")
        if sep and value:
            digest = value
            break
    if not digest and "@" in image:
        digest = image.split("@", 1)[1]
    return ApplianceImage(
        image=image,
        image_id=image_id,
        owned=False,
        digest=digest,
        repo_digests=repo_digests,
    )


def pull_docker_image(image: str) -> subprocess.CompletedProcess[str]:
    log(f"pulling Docker image {image}")
    return _docker(["pull", image], timeout=1800)


def is_floating_image_ref(image: str) -> bool:
    """Return True for a floating tag such as ``latest`` or no tag."""

    if "@" in image:
        return False
    name = image.rsplit("/", 1)[-1]
    if ":" not in name:
        return True
    tag = name.rsplit(":", 1)[1].lower()
    return tag in {"latest", "edge", "stable"}


def ensure_local_image(
    image: str,
    *,
    refresh: bool = False,
) -> ApplianceImage:
    if refresh:
        pull = pull_docker_image(image)
        if pull.returncode != 0:
            detail = _tail(pull.stderr or pull.stdout)
            raise PerfFailure(
                f"Docker image {image} could not be refreshed from its registry"
                + (f": {detail}" if detail else "")
                + f"; pull it explicitly, use an offline pinned override, or set {IMAGE_ENV_VAR}"
            )
        return inspect_docker_image(image)
    try:
        return inspect_docker_image(image)
    except PerfFailure as inspect_error:
        pull = pull_docker_image(image)
        if pull.returncode != 0:
            detail = _tail(pull.stderr or pull.stdout)
            raise PerfFailure(
                f"Docker image {image} is not available locally and pull failed"
                + (f": {detail}" if detail else "")
                + f"; pull it explicitly or set {IMAGE_ENV_VAR}"
            ) from inspect_error
        return inspect_docker_image(image)


def resolve_appliance_image(
    *,
    image_override: str = "",
    env: Mapping[str, str] | None = None,
) -> ApplianceImage:
    """Resolve the 0waf appliance image without building from source."""

    env = os.environ if env is None else env
    image = (
        image_override.strip()
        or env.get(IMAGE_ENV_VAR, "").strip()
        or DEFAULT_0WAF_IMAGE
    )
    offline = env.get(OFFLINE_ENV_VAR, "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    refresh = is_floating_image_ref(image) and not offline
    return ensure_local_image(image, refresh=refresh)


def resolve_rules_file(
    value: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the external rules catalog; rules are never bundled here."""

    env = os.environ if env is None else env
    if value is not None and str(value).strip():
        raw = str(value).strip()
        origin = "--rules"
    else:
        raw = env.get(RULES_ENV_VAR, "").strip()
        origin = RULES_ENV_VAR
    if not raw:
        raise PerfSkip(
            "external vulnerability rules catalog is not configured; set "
            f"{RULES_ENV_VAR} or pass --rules PATH (rules are not bundled in "
            "this repository)"
        )
    path = Path(raw).expanduser().resolve()
    if not path.is_file():
        raise PerfSkip(
            f"external rules catalog from {origin} was not found: {path}"
        )
    return path


def extract_binary_from_image(
    image: str,
    source_path: str,
    destination: Path,
) -> ApplianceImage:
    """Copy a binary from a fixed tool image into the temporary workspace."""

    info = ensure_local_image(image)
    create = _docker(["create", image], timeout=60)
    if create.returncode != 0:
        detail = _tail(create.stderr or create.stdout)
        raise PerfFailure(
            f"docker create failed for {image}"
            + (f": {detail}" if detail else "")
        )
    container_id = create.stdout.strip()
    if not container_id:
        raise PerfFailure(f"docker create returned no container ID for {image}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        copy = _docker(
            ["cp", f"{container_id}:{source_path}", str(destination)],
            timeout=120,
        )
        if copy.returncode != 0:
            detail = _tail(copy.stderr or copy.stdout)
            raise PerfFailure(
                f"docker cp {source_path} from {image} failed"
                + (f": {detail}" if detail else "")
            )
    finally:
        try:
            _docker(["rm", "--force", container_id], timeout=60)
        except PerfFailure:
            pass
    if not destination.is_file():
        raise PerfFailure(
            f"extracted tool was not written to {destination}"
        )
    destination.chmod(0o755)
    return info


def resolve_pack_check(
    tmp_dir: Path,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve waf-pack-check from a binary, a tools dir, or a tool image."""

    env = os.environ if env is None else env
    direct = env.get(PACK_CHECK_BIN_ENV_VAR, "").strip()
    if direct:
        path = Path(direct).expanduser()
        if not path.is_file() or not os.access(path, os.X_OK):
            raise PerfFailure(
                f"{PACK_CHECK_BIN_ENV_VAR} does not point to an executable "
                f"file: {path}"
            )
        return path.resolve()

    tools_dir = env.get(LIBWAF_TOOLS_DIR_ENV_VAR, "").strip()
    if tools_dir:
        path = Path(tools_dir).expanduser() / "waf-pack-check"
        if not path.is_file() or not os.access(path, os.X_OK):
            raise PerfFailure(
                f"{LIBWAF_TOOLS_DIR_ENV_VAR} does not contain an executable "
                f"waf-pack-check: {path}"
            )
        return path.resolve()

    tools_image = (
        env.get(LIBWAF_TOOLS_IMAGE_ENV_VAR, "").strip()
        or DEFAULT_LIBWAF_TOOLS_IMAGE
    )
    tmp_dir.mkdir(parents=True, exist_ok=True)
    destination = tmp_dir / "waf-pack-check"
    try:
        info = extract_binary_from_image(
            tools_image,
            PACK_CHECK_IN_IMAGE,
            destination,
        )
    except PerfFailure as exc:
        raise PerfSkip(
            "waf-pack-check is unavailable: "
            f"{exc}; set {PACK_CHECK_BIN_ENV_VAR} or "
            f"{LIBWAF_TOOLS_DIR_ENV_VAR}, or provide Docker image "
            f"{tools_image} (override with {LIBWAF_TOOLS_IMAGE_ENV_VAR})"
        ) from exc
    log(
        f"extracted waf-pack-check from {tools_image} "
        f"(image_id={info.image_id}"
        + (f", digest={info.digest}" if info.digest else "")
        + ")"
    )
    (tmp_dir / "tools-image.json").write_text(
        json.dumps(info.to_dict(), indent=2) + "\n",
        encoding="utf-8",
    )
    return destination


def build_pack_in_image(
    image: str,
    *,
    policy_path: Path,
    rules_path: Path,
    out_path: Path,
    tmp_dir: Path,
    timeout: float = 300.0,
) -> subprocess.CompletedProcess[str]:
    """Build a Pack inside the 0waf image using a temporary mounted directory."""

    if not policy_path.is_file():
        raise PerfFailure(f"policy file not found: {policy_path}")
    if not rules_path.is_file():
        raise PerfFailure(f"external rules catalog not found: {rules_path}")
    stage = tmp_dir / "pack-stage"
    stage.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(policy_path, stage / "policy.json")
    shutil.copyfile(rules_path, stage / "rules.json")
    out_name = "pack.out"
    result = _docker(
        [
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{stage}:/work",
            "--entrypoint",
            WAFD_IN_IMAGE,
            image,
            "pack",
            "--policy",
            "/work/policy.json",
            "--rules",
            "/work/rules.json",
            "--out",
            f"/work/{out_name}",
        ],
        timeout=timeout,
    )
    if result.returncode == 0:
        generated = stage / out_name
        if not generated.is_file():
            raise PerfFailure(
                f"wafd pack in {image} did not write /work/{out_name}"
            )
        out_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(generated, out_path)
    return result
