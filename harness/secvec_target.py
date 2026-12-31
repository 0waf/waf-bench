"""Build and lifecycle support for the supplementary SecVec HTTP target."""

from __future__ import annotations

import copy
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from . import TOOLS_DIR, log, runtime as harness
from .adapters.base import sha256_file, utc_now
from .cpu_pinning import affinity_command, verify_pid_affinity, wait_for_pid_affinity
from .errors import PerfFailure, UsageError
from .net import allocate_ports

SECVEC_REPO = "https://github.com/yaklang/secvec"
SECVEC_MODULE = "github.com/yaklang/secvec"
SECVEC_VERSION = "v0.4.2"
SECVEC_REVISION = "12ace4f4ad8f9eb1ce510e5861146fae7bc967d5"
SECVEC_MODULE_SUM = "h1:oXLsdbZUTj7M7W+FBcXomDUbOJCiIdqokbMkm/nutlk="
SECVEC_MODULE_GOMOD_SUM = "h1:rXk1i7K1uxsaNLZ24dVWIt0q7KHcm9bYFH+iJwNaXHY="
SECVEC_SERVER_TEMPLATE = TOOLS_DIR / "secvec_http_server.go.tmpl"
SECVEC_TARGET_ID = "secvec"
DEFAULT_SECVEC_MAX_REQUEST_BYTES = 16 << 20
MIN_SECVEC_MAX_REQUEST_BYTES = 1 << 10
MAX_SECVEC_MAX_REQUEST_BYTES = 128 << 20
SECVEC_MAX_REQUEST_LINE_BYTES = 64 << 10
SECVEC_MAX_HEADER_LINE_BYTES = 64 << 10
SECVEC_MAX_HEADER_BYTES = 4 * 64 << 10
SECVEC_DETECTION_LIMITS = {
    "max_regions": 8192,
    "max_payload_bytes": 128 << 10,
    "max_decode_bytes": 128 << 10,
    "min_k": 2,
    "max_k": 32,
}
SECVEC_BLOCK_MODES = ("alert", "would_block")
DEFAULT_SECVEC_BLOCK_MODE = "alert"

GO_MOD_TEMPLATE = """\
module waf-bench-secvec-http

go 1.22.12

require github.com/yaklang/secvec v0.4.2

require (
\tgithub.com/VillanCh/go-pcre2-lite v0.3.1 // indirect
\tgithub.com/klauspost/compress v1.17.9 // indirect
\tgithub.com/yaklang/minirehs v0.2.9 // indirect
\tgolang.org/x/sys v0.30.0 // indirect
\tgolang.org/x/text v0.22.0 // indirect
)
"""

GO_SUM_TEMPLATE = """\
github.com/VillanCh/go-pcre2-lite v0.3.1 h1:PGGuePB6Acn2cFB5nWL7xIH8DNONEfvXUFE89CUVS0U=
github.com/VillanCh/go-pcre2-lite v0.3.1/go.mod h1:fcKusizuM/3UUfAdqQlK5dX3RfYO/XUq12sCbzThagI=
github.com/klauspost/compress v1.17.9 h1:6KIumPrER1LHsvBVuDa0r5xaG0Es51mhhB9BQB2qeMA=
github.com/klauspost/compress v1.17.9/go.mod h1:Di0epgTjJY877eYKx5yC51cX2A2Vl2ibi7bDH9ttBbw=
github.com/yaklang/minirehs v0.2.9 h1:ix8faGB0YquP1A81MIf9S8ognxm1xTFSbQ85SCPH9eg=
github.com/yaklang/minirehs v0.2.9/go.mod h1:FbxTeA/sTqEbHpoAR7MaSwf+DirZQH1c9glvMZdzli8=
github.com/yaklang/secvec v0.4.2 h1:oXLsdbZUTj7M7W+FBcXomDUbOJCiIdqokbMkm/nutlk=
github.com/yaklang/secvec v0.4.2/go.mod h1:rXk1i7K1uxsaNLZ24dVWIt0q7KHcm9bYFH+iJwNaXHY=
golang.org/x/sys v0.30.0 h1:QjkSwP/36a20jFYWkSue1YwXzLmsV5Gfq7Eiy72C1uc=
golang.org/x/sys v0.30.0/go.mod h1:/VUhepiaJMQUp4+oa/7Zr1D23ma6VTLIYjOOTFZPUcA=
golang.org/x/text v0.22.0 h1:bofq7m3/HAFvbF51jz3Q9wLg3jkvSPuiZu/pD1XwgtM=
golang.org/x/text v0.22.0/go.mod h1:YRoo4H8PVmsu+E3Ou7cqLVH8oXWIHVoX0jqUWALQhfY=
"""

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class SecVecBuild:
    binary: Path
    binary_sha256: str
    module: dict[str, Any]
    metadata: dict[str, Any]
    resolution: dict[str, Any]


def validate_secvec_options(
    *,
    block_mode: str,
    max_request_bytes: int,
) -> None:
    if block_mode not in SECVEC_BLOCK_MODES:
        raise UsageError(
            "--secvec-block-mode must be one of "
            + ", ".join(SECVEC_BLOCK_MODES)
        )
    if not (
        MIN_SECVEC_MAX_REQUEST_BYTES
        <= max_request_bytes
        <= MAX_SECVEC_MAX_REQUEST_BYTES
    ):
        raise UsageError(
            "--secvec-max-request-bytes must be between "
            f"{MIN_SECVEC_MAX_REQUEST_BYTES} and "
            f"{MAX_SECVEC_MAX_REQUEST_BYTES}"
        )


def secvec_build_env(env: Mapping[str, str]) -> dict[str, str]:
    result = dict(env)
    result["CGO_ENABLED"] = "0"
    result["GOWORK"] = "off"
    result["GOFLAGS"] = "-mod=readonly"
    result.setdefault("GOTOOLCHAIN", "local")
    return result


def parse_json_output(text: str, *, label: str) -> dict[str, Any]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PerfFailure(f"{label} did not return valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise PerfFailure(f"{label} must return a JSON object")
    return payload


def verify_module_download(payload: Mapping[str, Any]) -> dict[str, Any]:
    if payload.get("Path") != SECVEC_MODULE:
        raise PerfFailure(
            f"unexpected SecVec module path: {payload.get('Path')!r}"
        )
    if payload.get("Version") != SECVEC_VERSION:
        raise PerfFailure(
            f"unexpected SecVec module version: {payload.get('Version')!r}"
        )
    if payload.get("Sum") != SECVEC_MODULE_SUM:
        raise PerfFailure(
            "SecVec module checksum mismatch: "
            f"got {payload.get('Sum')!r}, expected {SECVEC_MODULE_SUM!r}"
        )
    if payload.get("GoModSum") != SECVEC_MODULE_GOMOD_SUM:
        raise PerfFailure(
            "SecVec go.mod checksum mismatch: "
            f"got {payload.get('GoModSum')!r}, "
            f"expected {SECVEC_MODULE_GOMOD_SUM!r}"
        )
    return {
        "path": SECVEC_MODULE,
        "version": SECVEC_VERSION,
        "sum": SECVEC_MODULE_SUM,
        "go_mod_sum": SECVEC_MODULE_GOMOD_SUM,
        "revision": SECVEC_REVISION,
        "license": "AGPL-3.0-only OR LicenseRef-Yaklang-Commercial",
    }


def verify_secvec_metadata(
    metadata: Mapping[str, Any],
    *,
    block_mode: str,
    max_request_bytes: int,
) -> None:
    if metadata.get("secvec_version") != SECVEC_VERSION:
        raise PerfFailure(
            f"SecVec binary reports unexpected version: "
            f"{metadata.get('secvec_version')!r}"
        )
    if metadata.get("revision") != SECVEC_REVISION:
        raise PerfFailure(
            f"SecVec binary reports unexpected revision: "
            f"{metadata.get('revision')!r}"
        )
    if metadata.get("representation") != "HTTPWire1":
        raise PerfFailure("SecVec binary does not use HTTPWire1 representation")
    if "workers" in metadata:
        raise PerfFailure(
            "SecVec metadata must not report a worker count: "
            f"workers={metadata.get('workers')!r}"
        )
    gomaxprocs = metadata.get("gomaxprocs")
    if (
        not isinstance(gomaxprocs, int)
        or isinstance(gomaxprocs, bool)
        or gomaxprocs <= 0
    ):
        raise PerfFailure(
            f"SecVec runtime GOMAXPROCS is invalid: {gomaxprocs!r}"
        )
    if metadata.get("block_mode") != block_mode:
        raise PerfFailure(
            f"SecVec block mode mismatch: {metadata.get('block_mode')!r}"
        )
    if metadata.get("max_request_bytes") != max_request_bytes:
        raise PerfFailure(
            f"SecVec max request bytes mismatch: "
            f"{metadata.get('max_request_bytes')!r}"
        )
    for key, expected in (
        ("max_request_line_bytes", SECVEC_MAX_REQUEST_LINE_BYTES),
        ("max_header_line_bytes", SECVEC_MAX_HEADER_LINE_BYTES),
        ("max_header_bytes", SECVEC_MAX_HEADER_BYTES),
    ):
        if metadata.get(key) != expected:
            raise PerfFailure(
                f"SecVec {key} mismatch: "
                f"{metadata.get(key)!r}, expected {expected}"
            )
    detection_limits = metadata.get("detection_limits")
    if not isinstance(detection_limits, dict):
        raise PerfFailure("SecVec binary did not report detection limits")
    for key, expected in SECVEC_DETECTION_LIMITS.items():
        if detection_limits.get(key) != expected:
            raise PerfFailure(
                f"SecVec detection limit {key} mismatch: "
                f"{detection_limits.get(key)!r}, expected {expected}"
            )
    models = metadata.get("model_sha256")
    if not isinstance(models, dict):
        raise PerfFailure("SecVec binary did not report embedded model hashes")
    for name in ("ranker", "request", "value", "review"):
        value = models.get(name)
        if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
            raise PerfFailure(
                f"SecVec embedded model hash {name!r} is missing or invalid"
            )


def _go_version(env: Mapping[str, str]) -> str:
    result = harness.run_command(["go", "version"], env=dict(env), timeout=30)
    if result.returncode != 0:
        raise PerfFailure("failed to read Go toolchain version")
    return (result.stdout or result.stderr).strip()[:200]


def _write_build_files(build_dir: Path) -> None:
    if not SECVEC_SERVER_TEMPLATE.is_file():
        raise PerfFailure(
            f"SecVec HTTP server template is missing: {SECVEC_SERVER_TEMPLATE}"
        )
    (build_dir / "main.go").write_text(
        SECVEC_SERVER_TEMPLATE.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (build_dir / "go.mod").write_text(GO_MOD_TEMPLATE, encoding="utf-8")
    (build_dir / "go.sum").write_text(GO_SUM_TEMPLATE, encoding="utf-8")


def build_secvec_server(
    work_dir: Path,
    *,
    block_mode: str = DEFAULT_SECVEC_BLOCK_MODE,
    max_request_bytes: int = DEFAULT_SECVEC_MAX_REQUEST_BYTES,
    env: Mapping[str, str] | None = None,
) -> SecVecBuild:
    validate_secvec_options(
        block_mode=block_mode,
        max_request_bytes=max_request_bytes,
    )
    build_dir = Path(work_dir).expanduser().resolve()
    build_dir.mkdir(parents=True, exist_ok=True)
    _write_build_files(build_dir)
    build_env = secvec_build_env(os.environ if env is None else env)
    log(f"building pinned SecVec HTTP server ({SECVEC_VERSION})")
    try:
        download = harness.run_logged(
            "go mod download SecVec",
            [
                "go",
                "mod",
                "download",
                "-json",
                f"{SECVEC_MODULE}@{SECVEC_VERSION}",
            ],
            cwd=build_dir,
            log_path=build_dir / "secvec-mod-download.log",
            timeout=600,
            env=build_env,
        )
    except PerfFailure as exc:
        raise PerfFailure(
            f"failed to prepare pinned {SECVEC_MODULE}@{SECVEC_VERSION}: {exc}"
        ) from exc
    module = verify_module_download(
        parse_json_output(download.stdout, label="go mod download")
    )
    binary = build_dir / "secvec-http-server"
    harness.run_logged(
        "go build SecVec HTTP server",
        [
            "go",
            "build",
            "-tags",
            "minirehs_regions",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags",
            (
                f"-X main.builtSecvecVersion={SECVEC_VERSION} "
                f"-X main.builtSecvecRevision={SECVEC_REVISION}"
            ),
            "-o",
            str(binary),
            ".",
        ],
        cwd=build_dir,
        log_path=build_dir / "secvec-build.log",
        timeout=600,
        env=build_env,
    )
    if not binary.is_file():
        raise PerfFailure(
            f"go build did not produce the SecVec HTTP server binary: {binary.name}"
        )
    metadata_result = harness.run_command(
        [
            str(binary),
            "-metadata",
            "-block-mode",
            block_mode,
            "-max-request-bytes",
            str(max_request_bytes),
        ],
        env=build_env,
        timeout=60,
    )
    if metadata_result.returncode != 0:
        detail = (metadata_result.stderr or metadata_result.stdout).strip()[-400:]
        raise PerfFailure(
            "SecVec server metadata probe failed"
            + (f": {detail}" if detail else "")
        )
    metadata = parse_json_output(
        metadata_result.stdout, label="SecVec metadata probe"
    )
    verify_secvec_metadata(
        metadata,
        block_mode=block_mode,
        max_request_bytes=max_request_bytes,
    )
    binary_sha = sha256_file(binary)
    now = utc_now()
    models = metadata["model_sha256"]
    resolution: dict[str, Any] = {
        "name": SECVEC_TARGET_ID,
        "site_target": SECVEC_TARGET_ID,
        "product": "SecVec HTTP detector",
        "version": SECVEC_VERSION,
        "digest": f"sha256:{binary_sha}",
        "digest_kind": "binary_sha256",
        "source": {
            "kind": "go-module",
            "reference": f"{SECVEC_MODULE}@{SECVEC_VERSION}",
            "url": SECVEC_REPO,
            "revision": SECVEC_REVISION,
            "override": None,
            "latest": False,
            "resolved_at": now,
        },
        "module": module,
        "binary": {
            "sha256": binary_sha,
            "size_bytes": binary.stat().st_size,
            "build_tags": ["minirehs_regions"],
            "cgo_enabled": False,
            "go_version": _go_version(build_env),
        },
        "transport": {
            "listen": "tcp/loopback",
            "protocol": "HTTP/1.1",
            "representation": "HTTPWire1",
            "inspection_input": "complete raw request wire bytes",
            "allow_path": "forward the same request to the disposable loopback upstream",
            "block_path": "return HTTP 403 without forwarding",
            "limits": {
                "request_line_bytes": SECVEC_MAX_REQUEST_LINE_BYTES,
                "header_line_bytes": SECVEC_MAX_HEADER_LINE_BYTES,
                "header_bytes": SECVEC_MAX_HEADER_BYTES,
                "max_request_bytes": max_request_bytes,
                "request_target_path_percent_escapes": "validated like Nginx URI parsing",
            },
        },
        "decision": {
            "block_mode": block_mode,
            "block_status": 403,
            "native_alert": "SecVec DetectionResult.Alert",
            "shadow_would_block": "SecVec HTTPShadowDecision.WouldBlock",
            "max_request_bytes": max_request_bytes,
            "max_request_bytes_status": 413,
        },
        "detection": {
            "limits": dict(metadata["detection_limits"]),
            "oversized_field_behavior": (
                "fields beyond the admitted byte budget are omitted; "
                "HTTPPayloadLimit marks the scan Review/Incomplete and "
                "native Alert is not set in alert mode"
            ),
            "scenarios": {
                "body_4k_allow": {"inspection": "complete"},
                "body_64k_allow": {"inspection": "complete"},
                "body_1m_allow": {
                    "inspection": "incomplete",
                    "reason": "payload_limit",
                    "admitted_bytes": SECVEC_DETECTION_LIMITS[
                        "max_payload_bytes"
                    ],
                    "note": (
                        "SecVec v0.4.2 admits at most 128 KiB of field "
                        "payload per request by default. The 1 MiB single "
                        "form field is omitted and marked Review/Incomplete "
                        "(HTTPPayloadLimit) without setting DetectionResult."
                        "Alert in alert mode, so throughput measures "
                        "forwarding an uninspected body."
                    ),
                },
            },
            "notes": [
                "SecVec v0.4.2 admits at most 128 KiB of field payload "
                "(sum of admitted fields) and 128 KiB of decoded data per "
                "request by default.",
                "A 1 MiB single form field is omitted rather than fully "
                "scanned; 1 MiB POST throughput is not full-body inspection.",
            ],
        },
        "process": {
            "model": "single-go-process",
            "runtime": "go",
            "gomaxprocs": metadata["gomaxprocs"],
            "plan_version": metadata["plan_version"],
            "model_sha256": models,
            "observed": False,
        },
        "version_evidence": [
            f"go-module:{SECVEC_MODULE}@{SECVEC_VERSION} sum:{SECVEC_MODULE_SUM}",
            f"pinned-revision:{SECVEC_REVISION}",
            f"embedded-model:ranker={models['ranker']}",
            f"embedded-model:request={models['request']}",
            f"embedded-model:value={models['value']}",
            f"embedded-model:review={models['review']}",
            f"binary:sha256={binary_sha}",
            (
                "detection-limits:"
                f"max_payload_bytes={metadata['detection_limits']['max_payload_bytes']},"
                f"max_decode_bytes={metadata['detection_limits']['max_decode_bytes']},"
                f"max_regions={metadata['detection_limits']['max_regions']},"
                f"min_k={metadata['detection_limits']['min_k']},"
                f"max_k={metadata['detection_limits']['max_k']}"
            ),
            (
                f"single-go-process,gomaxprocs={metadata['gomaxprocs']},"
                f"representation=HTTPWire1,block_mode={block_mode}"
            ),
        ],
        "missing_evidence": [],
        "notes": [
            "SecVec is a supplementary test target and is not part of the complete four-target BlazeHTTP report gate.",
            "SecVec is a single Go process and has no worker_processes or worker-count setting; GOMAXPROCS reflects the CPUs available to the pinned process.",
            "SecVec v0.4.2's default detection limit admits 128 KiB of field payload and 128 KiB of decoded data per request; the 1 MiB synthetic POST field is omitted and marked Review/Incomplete (HTTPPayloadLimit) without setting native Alert in alert mode.",
            "The target accepts real HTTP/1.1 TCP connections, scans each complete raw request with SecVec HTTPWorker, returns HTTP 403 on the configured decision, and proxies allowed requests to the same disposable upstream as the other targets.",
            "The Go module and embedded models are fetched or read from the local Go module cache at run time; no SecVec source, model data, corpus, or binary is committed to waf-bench.",
        ],
        "resolved_at": now,
    }
    return SecVecBuild(
        binary=binary,
        binary_sha256=binary_sha,
        module=module,
        metadata=metadata,
        resolution=resolution,
    )


def _allocate_loopback_ports() -> tuple[int, int]:
    try:
        ports = allocate_ports(2, bind="127.0.0.1", forbidden=(8080, 8443, 18080))
    except RuntimeError as exc:
        raise PerfFailure(str(exc)) from exc
    return int(ports[0]), int(ports[1])


class RunningSecVecTarget:
    def __init__(
        self,
        build: SecVecBuild,
        *,
        upstream_bin: Path,
        work_dir: Path,
        block_mode: str,
        max_request_bytes: int,
        target_cpus: tuple[int, ...] = (),
        client_cpus: tuple[int, ...] = (),
        target_port: int | None = None,
        upstream_port: int | None = None,
        ready_timeout: float = 120.0,
    ) -> None:
        validate_secvec_options(
            block_mode=block_mode,
            max_request_bytes=max_request_bytes,
        )
        self.build = build
        self.upstream_bin = Path(upstream_bin)
        self.work_dir = Path(work_dir)
        self.block_mode = block_mode
        self.max_request_bytes = max_request_bytes
        self.target_cpus = tuple(target_cpus)
        self.client_cpus = tuple(client_cpus)
        self.ready_timeout = ready_timeout
        if target_port is None or upstream_port is None:
            allocated_target, allocated_upstream = _allocate_loopback_ports()
            target_port = allocated_target if target_port is None else target_port
            upstream_port = (
                allocated_upstream if upstream_port is None else upstream_port
            )
        self.target_port = int(target_port)
        self.upstream_port = int(upstream_port)
        self.process: harness.BackgroundProcess | None = None
        self.upstream: harness.BackgroundProcess | None = None
        self.ready_path = self.work_dir / "secvec-ready.json"
        self.resolution: dict[str, Any] = copy.deepcopy(build.resolution)
        self.rss_containers: list[str] = []
        self.rss_pids: list[int] = []
        self.process_model = "single-go-process"
        self.base_url = f"http://127.0.0.1:{self.target_port}"
        self.observed_metadata: dict[str, Any] = {}
        self.pin_evidence: dict[str, Any] = {}

    def __enter__(self) -> "RunningSecVecTarget":
        self.work_dir.mkdir(parents=True, exist_ok=True)
        if self.ready_path.exists():
            self.ready_path.unlink(missing_ok=True)
        upstream_command = [
            str(self.upstream_bin),
            "-listen",
            f"127.0.0.1:{self.upstream_port}",
            "-idle-timeout",
            "5m",
        ]
        if self.client_cpus:
            upstream_command = affinity_command(
                upstream_command, self.client_cpus
            )
        self.upstream = harness.BackgroundProcess(
            upstream_command,
            stdout_path=self.work_dir / "upstream-secvec.out",
            stderr_path=self.work_dir / "upstream-secvec.err",
        ).start()
        try:
            if self.client_cpus:
                self.pin_evidence["upstream"] = wait_for_pid_affinity(
                    self.upstream.pid,
                    self.client_cpus,
                    label="secvec upstream",
                    require_exact=True,
                )
            harness.wait_for_http(
                f"http://127.0.0.1:{self.upstream_port}/",
                timeout=20.0,
                alive=self.upstream.is_running,
                name=f"disposable upstream on 127.0.0.1:{self.upstream_port}",
            )
            server_command = [
                str(self.build.binary),
                "-listen",
                f"127.0.0.1:{self.target_port}",
                "-upstream",
                f"127.0.0.1:{self.upstream_port}",
                "-block-mode",
                self.block_mode,
                "-max-request-bytes",
                str(self.max_request_bytes),
                "-idle-timeout",
                "5m",
                "-upstream-timeout",
                "30s",
                "-ready-file",
                str(self.ready_path),
            ]
            if self.target_cpus:
                server_command = affinity_command(
                    server_command, self.target_cpus
                )
            self.process = harness.BackgroundProcess(
                server_command,
                stdout_path=self.work_dir / "secvec-server.out",
                stderr_path=self.work_dir / "secvec-server.err",
            ).start()
            if self.target_cpus:
                self.pin_evidence["target"] = wait_for_pid_affinity(
                    self.process.pid,
                    self.target_cpus,
                    label="secvec target",
                    require_exact=True,
                )
            ready = self._wait_ready()
            verify_secvec_metadata(
                ready,
                block_mode=self.block_mode,
                max_request_bytes=self.max_request_bytes,
            )
            if self.target_cpus and ready["gomaxprocs"] != len(self.target_cpus):
                raise PerfFailure(
                    "SecVec runtime GOMAXPROCS does not match the pinned "
                    f"target core count: gomaxprocs={ready['gomaxprocs']}, "
                    f"target_cpus={len(self.target_cpus)}"
                )
            expected_models = self.build.metadata.get("model_sha256")
            if ready.get("model_sha256") != expected_models:
                raise PerfFailure(
                    "SecVec runtime model hashes differ from the build probe"
                )
            self.observed_metadata = ready
            self.rss_pids = [self.process.pid]
            self.resolution["process"]["gomaxprocs"] = ready["gomaxprocs"]
            self.resolution["process"]["model_sha256"] = ready["model_sha256"]
            self.resolution["process"]["observed"] = True
            if self.target_cpus:
                self.pin_evidence["target"] = verify_pid_affinity(
                    self.process.pid,
                    self.target_cpus,
                    label="secvec target",
                    require_exact=True,
                )
                self.resolution["process"]["target_cpus"] = list(
                    self.target_cpus
                )
            if self.client_cpus:
                self.pin_evidence["upstream"] = verify_pid_affinity(
                    self.upstream.pid,
                    self.client_cpus,
                    label="secvec upstream",
                    require_exact=True,
                )
            from .suite import wait_for_target_smoke

            wait_for_target_smoke(self.base_url, timeout=min(self.ready_timeout, 60.0))
            return self
        except BaseException:
            self._cleanup(raise_on_failure=False)
            raise

    def verify_cpu_pinning(self) -> dict[str, Any] | None:
        if not self.target_cpus and not self.client_cpus:
            return None
        evidence: dict[str, Any] = {}
        if self.process is not None and self.target_cpus:
            evidence["target"] = verify_pid_affinity(
                self.process.pid,
                self.target_cpus,
                label="secvec target",
                require_exact=True,
            )
        if self.upstream is not None and self.client_cpus:
            evidence["upstream"] = verify_pid_affinity(
                self.upstream.pid,
                self.client_cpus,
                label="secvec upstream",
                require_exact=True,
            )
        return evidence

    def _wait_ready(self) -> dict[str, Any]:
        deadline = time.monotonic() + self.ready_timeout
        last = "ready file not written"
        while time.monotonic() < deadline:
            if self.process is not None and self.process.poll() is not None:
                detail = self._stderr_tail()
                raise PerfFailure(
                    f"SecVec HTTP server exited before readiness"
                    + (f": {detail}" if detail else "")
                )
            if self.ready_path.is_file():
                try:
                    payload = json.loads(
                        self.ready_path.read_text(encoding="utf-8")
                    )
                except (OSError, json.JSONDecodeError) as exc:
                    last = f"invalid ready metadata: {exc}"
                else:
                    if isinstance(payload, dict):
                        return payload
                    last = "ready metadata is not a JSON object"
            time.sleep(0.05)
        raise PerfFailure(
            f"SecVec HTTP server did not become ready within {self.ready_timeout:.0f}s: {last}"
        )

    def _stderr_tail(self) -> str:
        path = self.work_dir / "secvec-server.err"
        try:
            text = path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return ""
        return text[-500:]

    def _cleanup(self, *, raise_on_failure: bool) -> None:
        failed = False
        if self.process is not None:
            try:
                if not self.process.stop(timeout=10.0):
                    failed = True
            except Exception as exc:  # noqa: BLE001 - cleanup best effort
                failed = True
                log(f"[secvec] process stop warning: {exc}")
            self.process = None
        if self.upstream is not None:
            try:
                if not self.upstream.stop(timeout=5.0):
                    failed = True
            except Exception as exc:  # noqa: BLE001 - cleanup best effort
                failed = True
                log(f"[secvec] upstream stop warning: {exc}")
            self.upstream = None
        if raise_on_failure and failed:
            raise PerfFailure("[secvec] cleanup did not complete cleanly")

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self._cleanup(raise_on_failure=exc_type is None)
