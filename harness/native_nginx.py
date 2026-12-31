"""Native Nginx performance baseline (no WAF).

This tool measures an unmodified official Nginx container with the same
disposable upstream, client load generator, concurrency, and worker count as
the four-target WAF benchmark. It writes a ``native_nginx`` baseline object
that can be attached to a reviewed waf-bench report and imported into the
site's comparison page.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from . import log, runtime as harness, suite
from .adapters import docker as docker_utils
from .adapters.base import (
    env_value,
    image_evidence,
    is_exact_version,
    source_record,
    utc_now,
)
from .errors import PerfFailure, PerfSkip, UsageError
from .net import allocate_ports
from .proc import run_command
from .report import collect_environment, write_report_bundle
from .runtime import http_request
from .synthetic import run_scenarios

SCRIPT = "bench-native-nginx.py"
DEFAULT_IMAGE = "nginx:1.30.9"
IMAGE_ENV = "WAF_BENCH_NATIVE_NGINX_IMAGE"
PRODUCT = "Nginx"
DEFAULT_CONCURRENCY = 64
DEFAULT_RUNS = 1
DEFAULT_WARMUP = 0
DEFAULT_TIMEOUT = "30s"
DEFAULT_NGINX_WORKERS = 12
DEFAULT_SYNTHETIC_CONCURRENCY = 64
DEFAULT_SYNTHETIC_WARMUP = "2s"
DEFAULT_SYNTHETIC_DURATION = "10s"
DEFAULT_SYNTHETIC_TIMEOUT = "60s"
DEFAULT_ORIGIN = "self-hosted-workstation"
DEFAULT_UPSTREAM_DESCRIPTION = (
    "disposable Go HTTP upstream on loopback (upstream/)"
)
_FORBIDDEN_PORTS = (8080, 8443, 18080)
_UPSTREAM_MARKER = b"upstream-ok"
_NGINX_VERSION_RE = re.compile(r"nginx/([0-9]+(?:\.[0-9]+)+)")


@dataclass
class NativeSettings:
    image: str = DEFAULT_IMAGE
    corpus_dir: Path = Path(".data/blazehttp/testcases")
    output: Path | None = None
    report_dir: Path | None = None
    concurrency: int = DEFAULT_CONCURRENCY
    runs: int = DEFAULT_RUNS
    warmup: int = DEFAULT_WARMUP
    timeout: str = DEFAULT_TIMEOUT
    nginx_workers: int = DEFAULT_NGINX_WORKERS
    synthetic_concurrency: int = DEFAULT_SYNTHETIC_CONCURRENCY
    synthetic_warmup: str = DEFAULT_SYNTHETIC_WARMUP
    synthetic_duration: str = DEFAULT_SYNTHETIC_DURATION
    synthetic_timeout: str = DEFAULT_SYNTHETIC_TIMEOUT
    raw_dir: Path | None = None
    origin: str = DEFAULT_ORIGIN
    offline: bool = False
    require: bool = False
    env: Mapping[str, str] | None = None


def parse_nginx_version(text: str) -> str | None:
    match = _NGINX_VERSION_RE.search(text or "")
    if not match:
        return None
    candidate = match.group(1).strip()
    return candidate if is_exact_version(candidate) else None


def version_from_image_env(image: docker_utils.DockerImage) -> str | None:
    for item in image.env:
        if item.startswith("NGINX_VERSION="):
            candidate = item.split("=", 1)[1].strip()
            if is_exact_version(candidate):
                return candidate
    return None


def render_config(
    *,
    listen_port: int,
    upstream_port: int,
    nginx_workers: int,
    worker_connections: int = 1024,
) -> str:
    """Render a proxy-only Nginx config with explicit worker count."""

    if not isinstance(nginx_workers, int) or nginx_workers <= 0:
        raise PerfFailure("Nginx worker_processes must be a positive integer")
    if not isinstance(worker_connections, int) or worker_connections <= 0:
        raise PerfFailure("Nginx worker_connections must be a positive integer")
    return f"""user nginx;
worker_processes {nginx_workers};
error_log /var/log/nginx/error.log warn;
pid /run/nginx.pid;

events {{
    worker_connections {worker_connections};
}}

http {{
    access_log off;

    client_header_buffer_size 8k;
    large_client_header_buffers 4 64k;
    client_max_body_size 64m;
    client_body_buffer_size 20m;
    client_header_timeout 120s;
    client_body_timeout 120s;
    send_timeout 120s;
    keepalive_timeout 65s;
    underscores_in_headers on;
    ignore_invalid_headers off;

    upstream native_nginx_upstream {{
        server 127.0.0.1:{upstream_port};
        keepalive 128;
    }}

    server {{
        listen 127.0.0.1:{listen_port};
        server_name _;

        location / {{
            proxy_request_buffering on;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_connect_timeout 10s;
            proxy_send_timeout 120s;
            proxy_read_timeout 120s;
            proxy_pass http://native_nginx_upstream;
        }}
    }}
}}
"""


def resolve_image(
    image_ref: str,
    *,
    offline: bool = False,
    pull: bool = True,
) -> dict[str, Any]:
    ref = image_ref.strip()
    if not ref:
        raise UsageError("native Nginx image reference must not be empty")
    image = docker_utils.ensure_image(
        ref,
        pull=pull,
        refresh=False,
        offline=offline,
    )
    evidence: list[str] = []
    version: str | None = None
    try:
        probe = docker_utils.probe_image(
            image.ref,
            "nginx -v 2>&1 || /usr/sbin/nginx -v 2>&1",
        )
        version = parse_nginx_version(probe)
        if version:
            evidence.append(f"probe:nginx -v=nginx/{version}")
    except PerfFailure:
        version = None
    if version is None:
        version = version_from_image_env(image)
        if version:
            evidence.append(f"env:NGINX_VERSION={version}")
    if version is None:
        raise PerfFailure(
            f"could not establish an exact nginx version for image {ref}"
        )
    image_payload = image_evidence(image, version=version)
    digest = image_payload["digest"]
    if not isinstance(digest, str) or not digest:
        raise PerfFailure(f"image {ref} has no immutable digest or image ID")
    now = utc_now()
    return {
        "product": PRODUCT,
        "version": version,
        "digest": digest,
        "digest_kind": image_payload["digest_kind"],
        "image": image_payload,
        "source": source_record(
            "docker-image",
            image.ref,
            override=None,
            latest=docker_utils.is_floating_ref(image.ref),
            resolved_at=now,
        ),
        "resolved_at": now,
        "version_evidence": evidence,
    }


def start_nginx(
    image_ref: str,
    *,
    listen_port: int,
    upstream_port: int,
    nginx_workers: int,
    runtime_dir: Path,
) -> str:
    runtime_dir.mkdir(parents=True, exist_ok=True)
    config_path = runtime_dir / "nginx.conf"
    config_path.write_text(
        render_config(
            listen_port=listen_port,
            upstream_port=upstream_port,
            nginx_workers=nginx_workers,
        ),
        encoding="utf-8",
    )
    os.chmod(config_path, 0o644)

    test = docker_utils.run_docker(
        [
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{config_path}:/etc/nginx/nginx.conf:ro",
            "--entrypoint",
            "nginx",
            image_ref,
            "-t",
        ],
        timeout=60,
    )
    if test.returncode != 0:
        detail = (test.stderr or test.stdout).strip()[-600:]
        raise PerfFailure(
            "native Nginx configuration test failed"
            + (f": {detail}" if detail else "")
        )

    name = f"waf-bench-native-nginx-{uuid.uuid4().hex[:10]}"
    started = docker_utils.run_docker(
        [
            "run",
            "-d",
            "--name",
            name,
            "--network",
            "host",
            "--restart=no",
            "-v",
            f"{config_path}:/etc/nginx/nginx.conf:ro",
            image_ref,
        ],
        timeout=120,
    )
    if started.returncode != 0:
        detail = (started.stderr or started.stdout).strip()[-600:]
        raise PerfFailure(
            "failed to start native Nginx container"
            + (f": {detail}" if detail else "")
        )
    if not docker_utils.container_running(name):
        logs = docker_utils.run_docker(["logs", "--tail", "80", name], timeout=30)
        detail = (logs.stderr or logs.stdout).strip()[-800:]
        docker_utils.run_docker(["rm", "-f", name], timeout=60)
        raise PerfFailure(
            f"native Nginx container {name} exited after start"
            + (f": {detail}" if detail else "")
        )
    return name


def stop_container(name: str | None) -> None:
    if not name:
        return
    docker_utils.run_docker(["rm", "-f", name], timeout=60)


def wait_for_native_nginx(
    base_url: str,
    container: str,
    *,
    timeout: float = 30.0,
) -> None:
    harness.wait_for_http(
        base_url + "/",
        timeout=timeout,
        alive=lambda: docker_utils.container_running(container),
        name="native Nginx",
    )
    status, body = http_request("GET", base_url + "/", timeout=5.0)
    if status != 200 or _UPSTREAM_MARKER not in body:
        raise PerfFailure(
            f"native Nginx smoke returned HTTP {status} without upstream marker"
        )
    attack_status, _ = http_request(
        "GET",
        base_url + "/?id=1%27%20or%201=1--",
        timeout=5.0,
    )
    if attack_status != 200:
        raise PerfFailure(
            "native Nginx must pass attack smoke through without a WAF; "
            f"got HTTP {attack_status}, expected 200"
        )


def _effective_exclusions(raw_replay: Mapping[str, Any]) -> list[str]:
    corpus = raw_replay.get("corpus")
    if not isinstance(corpus, dict):
        return []
    effective = corpus.get("effective_exclusions")
    if not isinstance(effective, dict):
        return []
    raw = effective.get("exclusions")
    if not isinstance(raw, list):
        return []
    return sorted(
        {
            str(item.get("id"))
            for item in raw
            if isinstance(item, dict) and item.get("id")
        }
    )


def _go_build_env(env: Mapping[str, str]) -> dict[str, str]:
    result = dict(env)
    result["GOWORK"] = "off"
    result["GOFLAGS"] = "-mod=readonly"
    return result


def _resolve_settings(settings: NativeSettings) -> NativeSettings:
    env = dict(settings.env if settings.env is not None else os.environ)
    image = (
        settings.image.strip()
        or env.get(IMAGE_ENV, "").strip()
        or DEFAULT_IMAGE
    )
    corpus = (
        settings.corpus_dir
        if settings.corpus_dir.is_absolute()
        else harness.REPO_ROOT / settings.corpus_dir
    ).expanduser().resolve()
    if not corpus.is_dir():
        raise PerfSkip(f"BlazeHTTP corpus directory is unavailable: {corpus}")
    if not any(
        path.is_file() and path.suffix in {".black", ".white"}
        for path in corpus.rglob("*")
    ):
        raise PerfSkip(f"no .black/.white BlazeHTTP samples found under: {corpus}")
    if settings.concurrency <= 0:
        raise UsageError("--concurrency must be positive")
    if settings.runs <= 0:
        raise UsageError("--runs must be positive")
    if settings.warmup < 0:
        raise UsageError("--warmup must be non-negative")
    if settings.nginx_workers <= 0:
        raise UsageError("--nginx-workers must be positive")
    if settings.synthetic_concurrency <= 0:
        raise UsageError("--synthetic-concurrency must be positive")
    for name, value in (
        ("--timeout", settings.timeout),
        ("--synthetic-warmup", settings.synthetic_warmup),
        ("--synthetic-duration", settings.synthetic_duration),
        ("--synthetic-timeout", settings.synthetic_timeout),
    ):
        seconds = harness.parse_duration_seconds(value)
        if seconds is None or seconds <= 0:
            raise UsageError(
                f"{name} must be a positive seconds value or Go duration"
            )
    return NativeSettings(
        image=image,
        corpus_dir=corpus,
        output=settings.output.expanduser().resolve() if settings.output else None,
        report_dir=(
            settings.report_dir.expanduser().resolve()
            if settings.report_dir
            else None
        ),
        concurrency=settings.concurrency,
        runs=settings.runs,
        warmup=settings.warmup,
        timeout=harness.normalize_duration(settings.timeout),
        nginx_workers=settings.nginx_workers,
        synthetic_concurrency=settings.synthetic_concurrency,
        synthetic_warmup=harness.normalize_duration(settings.synthetic_warmup),
        synthetic_duration=harness.normalize_duration(settings.synthetic_duration),
        synthetic_timeout=harness.normalize_duration(settings.synthetic_timeout),
        raw_dir=(
            settings.raw_dir.expanduser().resolve()
            if settings.raw_dir is not None
            else None
        ),
        origin=settings.origin.strip() or DEFAULT_ORIGIN,
        offline=settings.offline,
        require=settings.require,
        env=env,
    )


def run_benchmark(settings: NativeSettings) -> dict[str, Any]:
    settings = _resolve_settings(settings)
    env = dict(settings.env or os.environ)

    docker_ok, docker_reason = harness.docker_available()
    if not docker_ok:
        raise PerfSkip(f"Docker is unavailable ({docker_reason})")
    harness.require_tools(["go"])
    harness.require_proc()
    log(f"resolving native Nginx image {settings.image}")
    resolution = resolve_image(
        settings.image,
        offline=settings.offline,
        pull=not settings.offline,
    )
    if settings.raw_dir is not None:
        settings.raw_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="waf-bench-native-nginx-") as tmp_name:
        tmp = Path(tmp_name)
        build_env = _go_build_env(env)
        log("building BlazeHTTP replay, disposable upstream, and loadgen binaries")
        replay_bin = harness.build_go_binary(
            tmp,
            "./replay",
            "waf-blazehttp-replay",
            log_name="replay-build.log",
            env=build_env,
        )
        upstream_bin = harness.build_go_binary(
            tmp,
            "./upstream",
            "perf-upstream",
            log_name="upstream-build.log",
            env=build_env,
        )
        loadgen_bin = harness.build_go_binary(
            tmp,
            "./loadgen",
            "waf-loadgen",
            log_name="loadgen-build.log",
            env=build_env,
        )
        try:
            target_port, upstream_port = allocate_ports(
                2,
                bind="127.0.0.1",
                forbidden=_FORBIDDEN_PORTS,
            )
        except RuntimeError as exc:
            raise PerfFailure(str(exc)) from exc
        log(
            f"starting disposable upstream on 127.0.0.1:{upstream_port} "
            f"and native Nginx on 127.0.0.1:{target_port}"
        )
        upstream = suite.start_disposable_upstream(
            upstream_bin,
            host="127.0.0.1",
            port=upstream_port,
            work_dir=tmp,
            label="native-nginx",
        )
        container: str | None = None
        try:
            container = start_nginx(
                resolution["image"]["ref"],
                listen_port=target_port,
                upstream_port=upstream_port,
                nginx_workers=settings.nginx_workers,
                runtime_dir=tmp / "native-nginx-runtime",
            )
            base_url = f"http://127.0.0.1:{target_port}"
            wait_for_native_nginx(base_url, container)
            observed_workers = suite.observe_worker_processes(
                "native-nginx",
                {"containers": [container]},
            )
            if observed_workers is None:
                raise PerfFailure("could not observe native Nginx worker processes")
            if observed_workers != settings.nginx_workers:
                raise PerfFailure(
                    f"native Nginx observed {observed_workers} workers, "
                    f"expected {settings.nginx_workers}"
                )
            log(
                f"native Nginx observed {observed_workers} worker processes; "
                "running BlazeHTTP full-corpus replay"
            )

            replay_path = (
                settings.raw_dir / "native-nginx-blazehttp.json"
                if settings.raw_dir is not None
                else tmp / "native-nginx-replay.json"
            )
            replay_path.parent.mkdir(parents=True, exist_ok=True)
            replay_cmd = [
                replay_bin,
                "--corpus",
                settings.corpus_dir,
                "--target",
                f"127.0.0.1:{target_port}",
                "--concurrency",
                str(settings.concurrency),
                "--runs",
                str(settings.runs),
                "--warmup",
                str(settings.warmup),
                "--timeout",
                settings.timeout,
                "--out",
                replay_path,
            ]
            sampler = suite.RssSampler([container])
            sampler.sample_once()
            sampler.start()
            try:
                replay_result = run_command(replay_cmd, timeout=7200)
            finally:
                sampler.stop()
                sampler.sample_once()
            if replay_result.returncode != 0:
                detail = (replay_result.stderr or replay_result.stdout).strip()[-800:]
                raise PerfFailure(
                    "native Nginx BlazeHTTP replay failed"
                    + (f": {detail}" if detail else "")
                )
            if not replay_path.is_file():
                raise PerfFailure("BlazeHTTP replay produced no summary JSON")
            raw_bytes = replay_path.read_bytes()
            raw_sha = hashlib.sha256(raw_bytes).hexdigest()
            try:
                raw_replay = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise PerfFailure(
                    f"native Nginx replay summary is invalid JSON: {exc}"
                ) from exc
            if not isinstance(raw_replay, dict):
                raise PerfFailure("native Nginx replay summary must be an object")
            metrics = suite.metrics_from_replay(
                raw_replay,
                rss_kib=sampler.peak_kib,
                rss_containers=[container],
            )

            environment = collect_environment(
                origin=settings.origin,
                upstream=DEFAULT_UPSTREAM_DESCRIPTION,
            )
            date = utc_now()[:10]
            synthetic_result = run_scenarios(
                loadgen_bin,
                base_url=base_url,
                work_dir=tmp / "native-synthetic",
                sampler=suite.RssSampler([container]),
                concurrency=settings.synthetic_concurrency,
                warmup=settings.synthetic_warmup,
                duration=settings.synthetic_duration,
                timeout=settings.synthetic_timeout,
                attack_status=200,
                worker_processes=settings.nginx_workers,
            )
            synthetic = {
                "runId": f"{date}-native-nginx-synthetic",
                "date": date,
                "command": (
                    "waf-bench Native Nginx baseline via loadgen "
                    "(GET + POST bodies, client_body_buffer_size=20m, "
                    "client_header_buffer_size=8k, "
                    f"concurrency {settings.synthetic_concurrency}, "
                    f"{settings.nginx_workers} workers, "
                    f"{settings.synthetic_warmup} warmup, "
                    f"{settings.synthetic_duration} per scenario)"
                ),
                "concurrency": settings.synthetic_concurrency,
                "warmup": settings.synthetic_warmup,
                "duration": settings.synthetic_duration,
                "environment": environment,
                "scenarios": synthetic_result["scenarios"],
                "peak_rss_kib": synthetic_result["peak_rss_kib"],
                "worker_processes": settings.nginx_workers,
                "notes": [
                    "Native Nginx has no WAF; every request is proxied to the disposable upstream.",
                    "Benign GET and all POST body scenarios expect HTTP 200; the SQLi GET also expects HTTP 200 because no WAF blocks it.",
                    "Nginx worker_processes, client_body_buffer_size=20m, client_header_buffer_size=8k, and large_client_header_buffers 4 64k are pinned explicitly; the observed worker count is recorded in the report summary.",
                ],
            }
            synthetic_raw_record = {
                "target": "native-nginx",
                "worker_processes": settings.nginx_workers,
                "observed_worker_processes": observed_workers,
                "peak_rss_kib": synthetic_result["peak_rss_kib"],
                "scenarios": synthetic_result["scenarios"],
            }
            synthetic_raw_bytes = (
                json.dumps(synthetic_raw_record, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
            synthetic_sha = hashlib.sha256(synthetic_raw_bytes).hexdigest()
            if settings.raw_dir is not None:
                (settings.raw_dir / "native-nginx-synthetic.json").write_bytes(
                    synthetic_raw_bytes
                )
        finally:
            stop_container(container)
            try:
                upstream.stop()
            except Exception as exc:  # noqa: BLE001 - cleanup best effort
                log(f"native Nginx upstream stop warning: {exc}")

    baseline = {
        **resolution,
        "worker_processes": settings.nginx_workers,
        "observed_worker_processes": observed_workers,
        "metrics": metrics,
        "synthetic": synthetic,
        "raw_results": {
            "blazehttp": raw_sha,
            "synthetic": synthetic_sha,
        },
        "notes": [
            "Native Nginx is a no-WAF reference baseline; all HTTP requests are proxied to the disposable upstream.",
            "BlazeHTTP full-scope metrics treat HTTP 403 as blocked; Nginx returns no 403 blocks, so detection is 0% and attacks pass through.",
            "Nginx worker_processes is pinned explicitly and verified with docker top; client_body_buffer_size=20m, client_header_buffer_size=8k, and large_client_header_buffers 4 64k match the benchmark profile.",
            "The aaWAF/SafeLine/ModSecurity-specific benchmark profiles do not apply to this baseline.",
        ],
    }
    return baseline


def merge_into_report(baseline: dict[str, Any], report_dir: Path) -> dict[str, Any]:
    report_dir = report_dir.expanduser().resolve()
    summary_path = report_dir / "summary.json"
    if not summary_path.is_file():
        raise PerfFailure(f"report summary not found: {summary_path}")
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PerfFailure(f"cannot read report summary: {exc}") from exc
    if not isinstance(summary, dict):
        raise PerfFailure("report summary must be a JSON object")
    summary["native_nginx"] = baseline
    report_path: str | None = None
    try:
        report_path = (
            report_dir.relative_to(harness.REPO_ROOT).as_posix() + "/summary.json"
        )
    except ValueError:
        report_path = None
    return write_report_bundle(
        summary,
        report_dir,
        report_path=report_path,
        generator_command=["python3", "scripts/bench-four-targets.py"],
    )


def _int_arg(value: str, name: str, *, nonnegative: bool = False) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{name} must be an integer") from exc
    if nonnegative:
        if number < 0:
            raise argparse.ArgumentTypeError(f"{name} must be non-negative")
    elif number <= 0:
        raise argparse.ArgumentTypeError(f"{name} must be positive")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/bench-native-nginx.py",
        description=(
            "Measure an unmodified official Nginx image with waf-bench's "
            "BlazeHTTP replay and synthetic loadgen as a no-WAF performance "
            "baseline. Optionally merge the result into an existing report."
        ),
    )
    parser.add_argument(
        "--image",
        default=os.environ.get(IMAGE_ENV, DEFAULT_IMAGE),
        help=f"native Nginx image (default: {DEFAULT_IMAGE}; env {IMAGE_ENV})",
    )
    parser.add_argument(
        "--corpus",
        default=(
            os.environ.get("WAF_CORPUS_DIR", "").strip()
            or str(harness.REPO_ROOT / ".data" / "blazehttp" / "testcases")
        ),
        help="BlazeHTTP corpus directory",
    )
    parser.add_argument(
        "--output",
        default="",
        help="optional path to write the native_nginx baseline JSON",
    )
    parser.add_argument(
        "--report-dir",
        default="",
        help="existing waf-bench report directory to attach native_nginx to",
    )
    parser.add_argument(
        "--raw-dir",
        default="",
        help="optional directory outside the repo (or under .data/) to retain raw results",
    )
    parser.add_argument(
        "--concurrency",
        type=lambda value: _int_arg(value, "--concurrency"),
        default=DEFAULT_CONCURRENCY,
    )
    parser.add_argument(
        "--runs",
        type=lambda value: _int_arg(value, "--runs"),
        default=DEFAULT_RUNS,
    )
    parser.add_argument(
        "--warmup",
        type=lambda value: _int_arg(value, "--warmup", nonnegative=True),
        default=DEFAULT_WARMUP,
    )
    parser.add_argument("--timeout", default=DEFAULT_TIMEOUT)
    parser.add_argument(
        "--nginx-workers",
        type=lambda value: _int_arg(value, "--nginx-workers"),
        default=DEFAULT_NGINX_WORKERS,
    )
    parser.add_argument(
        "--synthetic-concurrency",
        type=lambda value: _int_arg(value, "--synthetic-concurrency"),
        default=DEFAULT_SYNTHETIC_CONCURRENCY,
    )
    parser.add_argument("--synthetic-warmup", default=DEFAULT_SYNTHETIC_WARMUP)
    parser.add_argument("--synthetic-duration", default=DEFAULT_SYNTHETIC_DURATION)
    parser.add_argument("--synthetic-timeout", default=DEFAULT_SYNTHETIC_TIMEOUT)
    parser.add_argument("--origin", default=DEFAULT_ORIGIN)
    parser.add_argument(
        "--offline",
        action="store_true",
        help="use a locally present image only",
    )
    parser.add_argument(
        "--require",
        action="store_true",
        help="exit non-zero when Docker or another prerequisite is unavailable",
    )
    return parser


def settings_from_args(args: argparse.Namespace) -> NativeSettings:
    return NativeSettings(
        image=args.image,
        corpus_dir=Path(args.corpus),
        output=Path(args.output) if args.output else None,
        report_dir=Path(args.report_dir) if args.report_dir else None,
        raw_dir=Path(args.raw_dir) if args.raw_dir else None,
        concurrency=args.concurrency,
        runs=args.runs,
        warmup=args.warmup,
        timeout=args.timeout,
        nginx_workers=args.nginx_workers,
        synthetic_concurrency=args.synthetic_concurrency,
        synthetic_warmup=args.synthetic_warmup,
        synthetic_duration=args.synthetic_duration,
        synthetic_timeout=args.synthetic_timeout,
        origin=args.origin,
        offline=args.offline,
        require=args.require,
        env=os.environ,
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = settings_from_args(args)
        baseline = run_benchmark(settings)
        if settings.output is not None:
            settings.output.parent.mkdir(parents=True, exist_ok=True)
            settings.output.write_text(
                json.dumps(baseline, indent=2) + "\n",
                encoding="utf-8",
            )
            print(f"baseline: {settings.output}")
        if settings.report_dir is not None:
            bundle = merge_into_report(baseline, settings.report_dir)
            print(f"summary: {bundle['summary_path']}")
            print(f"report: {bundle['report_md_path']}")
            print(f"manifest: {bundle['manifest_path']}")
            print(f"site-entry: {bundle.get('site_entry_path')}")
        print(
            f"native Nginx {baseline['version']} ({baseline['digest']}) "
            f"workers={baseline['observed_worker_processes']} "
            f"BlazeHTTP RPS={baseline['metrics']['rps']['value']:.2f}"
        )
        return 0
    except UsageError as exc:
        print(f"{SCRIPT}: {exc}", file=sys.stderr)
        return 2
    except PerfSkip as exc:
        if args.require:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        print(f"SKIP: {exc}")
        return 0
    except PerfFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
