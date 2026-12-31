"""Containerized real-HTTP BlazeHTTP benchmark for the NGINX WAF module."""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping

from . import POLICY_FIXTURE, runtime as harness, targets
from .errors import PerfFailure, PerfSkip, UsageError

SCRIPT = "bench-blazehttp.py"


@dataclass(frozen=True)
class Settings:
    corpus_dir: Path | None
    nginx_workers: int
    client_concurrency: int
    runs: int
    warmup_runs: int
    block_level: str
    limit: int | None
    timeout: str
    rps_duration: str
    rules_path: Path | None = None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/bench-blazehttp.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Run a reproducible real-HTTP BlazeHTTP corpus measurement with "
            "NGINX from the appliance Docker image."
        ),
        epilog="""\
Environment overrides:
  WAF_BENCH_0WAF_IMAGE  0waf appliance image (default: 0waf/0waf:latest)
  WAF_BENCH_OFFLINE     set to 1 to inspect a local floating image without pulling
  WAF_BENCH_RULES       External rules catalog JSON for wafd pack (or --rules)
  WAF_PACK_CHECK_BIN    Existing waf-pack-check executable
  LIBWAF_TOOLS_DIR      Directory containing waf-pack-check
  WAF_BENCH_LIBWAF_TOOLS_IMAGE
                        Tool image for extraction
                        (default: 0waf/libwaf-tools:v0.1.4)
  WAF_CORPUS_DIR        BlazeHTTP testcases directory (default: .data/blazehttp/testcases)
  NGINX_WORKERS         NGINX worker_processes value (default: 12; verified via /proc)
  CLIENT_CONCURRENCY    concurrent client workers (default: 64)
  RUNS                  measured full-corpus keep-alive runs (default: 2)
  WARMUP_RUNS           warmup full-corpus runs (default: 1)
  BLOCK_LEVEL           low, medium, or high (default: low)
  LIMIT                 optional positive proportional sample limit for smoke runs
  RPS_DURATION          sustained keep-alive duration in seconds or
                        Go duration (default: 10; 0 or empty disables)
  TIMEOUT               per-request timeout in seconds or Go duration (default: 60)

Missing Docker, corpus, external rules, the 0waf image, Go, or /proc print
explicit SKIP lines and exit 0 unless --require is set. Numbers are descriptive
baselines, not an SLO or pass/fail gate.
""",
    )
    parser.add_argument(
        "--require",
        action="store_true",
        help="fail when Docker, corpus, rules, or required tools are unavailable",
    )
    parser.add_argument(
        "--rules",
        default="",
        metavar="PATH",
        help=(
            "external rules catalog JSON passed to wafd pack "
            "(overrides WAF_BENCH_RULES)"
        ),
    )
    parser.add_argument(
        "--keep-output",
        default="",
        metavar="DIR",
        help="copy summary JSON/Markdown and key artifacts to DIR (outside repo)",
    )
    return parser


def parse_settings(env: Mapping[str, str]) -> Settings:
    raw_corpus_dir = env.get("WAF_CORPUS_DIR", "").strip()
    corpus_dir = (
        Path(raw_corpus_dir).expanduser() if raw_corpus_dir else None
    )
    raw_rules = env.get("WAF_BENCH_RULES", "").strip()
    rules_path = Path(raw_rules).expanduser() if raw_rules else None
    nginx_workers = harness.parse_positive_int(
        "NGINX_WORKERS", env.get("NGINX_WORKERS", "12")
    )
    client_concurrency = harness.parse_positive_int(
        "CLIENT_CONCURRENCY", env.get("CLIENT_CONCURRENCY", "64")
    )
    runs = harness.parse_positive_int("RUNS", env.get("RUNS", "2"))
    warmup_runs = harness.parse_nonnegative_int(
        "WARMUP_RUNS", env.get("WARMUP_RUNS", "1")
    )
    block_level = env.get("BLOCK_LEVEL", "low")
    if block_level not in ("low", "medium", "high"):
        raise UsageError("BLOCK_LEVEL must be low, medium, or high")
    raw_limit = env.get("LIMIT", "")
    limit = (
        harness.parse_positive_int("LIMIT", raw_limit)
        if raw_limit
        else None
    )
    timeout_raw = env.get("TIMEOUT", "60")
    timeout_seconds = harness.parse_duration_seconds(timeout_raw)
    if timeout_seconds is None or timeout_seconds <= 0:
        raise UsageError(
            "TIMEOUT must be a positive seconds value or Go duration"
        )
    raw_rps_duration = env.get("RPS_DURATION", "10s")
    rps_duration = (
        harness.parse_optional_duration("RPS_DURATION", raw_rps_duration)
        if raw_rps_duration
        else ""
    )
    return Settings(
        corpus_dir=corpus_dir,
        nginx_workers=nginx_workers,
        client_concurrency=client_concurrency,
        runs=runs,
        warmup_runs=warmup_runs,
        block_level=block_level,
        limit=limit,
        timeout=harness.normalize_duration(timeout_raw),
        rps_duration=rps_duration,
        rules_path=rules_path,
    )


def parse_keep_output(value: str) -> Path | None:
    if not value:
        return None
    path = Path(value).expanduser().resolve()
    repo = harness.REPO_ROOT.resolve()
    if path == repo or repo in path.parents:
        raise UsageError(f"--keep-output must be outside the repository: {path}")
    if path.exists() and not path.is_dir():
        raise UsageError(f"--keep-output must be a directory path: {path}")
    return path


def render_configs(
    *,
    nginx_port: int,
    upstream_port: int,
    nginx_workers: int,
    worker_connections: int,
    prefix: str = harness.CONTAINER_PREFIX,
) -> tuple[str, str]:
    http_conf = f"""http {{
    access_log off;
    client_body_temp_path {prefix}/client_body_temp;
    proxy_temp_path {prefix}/proxy_temp;
    fastcgi_temp_path {prefix}/fastcgi_temp;
    uwsgi_temp_path {prefix}/uwsgi_temp;
    scgi_temp_path {prefix}/scgi_temp;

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

    waf_pack /test/site_waf.pack;
    waf_config_file /test/http.conf;

    waf_mode enforce;
    waf_body_mode stream;
    waf_body_window 64k;
    waf_body_overlap 4k;
    waf_body_stream_limit 16m;
    waf_stream_forward off;

    upstream waf_blazehttp_upstream {{
        server 127.0.0.1:{upstream_port};
        keepalive 128;
    }}

    server {{
        listen 127.0.0.1:{nginx_port};
        server_name _;

        location = /__waf/status {{
            allow 127.0.0.1;
            allow ::1;
            deny all;
            waf_site site_waf;
            waf_status;
        }}

        location / {{
            waf_site site_waf;
            waf_mode enforce;
            waf_body_mode stream;
            waf_body_window 64k;
            waf_body_overlap 4k;
            waf_body_stream_limit 16m;
            waf_stream_forward off;
            client_max_body_size 64m;
            proxy_request_buffering on;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_connect_timeout 10s;
            proxy_send_timeout 120s;
            proxy_read_timeout 120s;
            proxy_pass http://waf_blazehttp_upstream;
        }}
    }}
}}
"""
    nginx_conf = f"""load_module {harness.NGINX_MODULE};
worker_processes {nginx_workers};
daemon off;
master_process on;
error_log {prefix}/error.log warn;
pid {prefix}/nginx.pid;

events {{
    worker_connections {worker_connections};
}}

include /test/http.conf;
"""
    return http_conf, nginx_conf


def _corpus_has_samples(corpus_dir: Path) -> bool:
    for _root, _dirs, files in os.walk(corpus_dir):
        if any(name.endswith((".black", ".white")) for name in files):
            return True
    return False


def _check_prerequisites(settings: Settings) -> None:
    ok, reason = harness.docker_available()
    if not ok:
        raise PerfSkip(
            f"Docker is unavailable ({reason}); live BlazeHTTP replay was not run"
        )
    if settings.corpus_dir is None:
        raise PerfSkip(
            "BlazeHTTP corpus directory is not configured (set WAF_CORPUS_DIR)"
        )
    if not settings.corpus_dir.is_dir():
        raise PerfSkip(
            "BlazeHTTP corpus directory is unavailable: "
            f"{settings.corpus_dir} (set WAF_CORPUS_DIR)"
        )
    if not _corpus_has_samples(settings.corpus_dir):
        raise PerfSkip(
            "no .black/.white BlazeHTTP samples found under: "
            f"{settings.corpus_dir}"
        )
    targets.resolve_rules_file(settings.rules_path)
    harness.require_tools(["go", harness.c_compiler()])
    harness.require_proc()


def _build_pack(
    tmp: Path,
    *,
    image: str,
    rules_path: Path,
    pack_check: Path,
    workdir: Path,
    block_level: str,
) -> str:
    policy_path = tmp / "policy.json"
    policy_meta_path = tmp / "policy-meta.json"
    pack_path = workdir / "site_waf.pack"
    pack_build_path = tmp / "pack-build.json"
    pack_meta_path = tmp / "pack-meta.json"
    pack_check_txt = tmp / "pack-check.txt"

    harness.log(
        f"building temporary Pack v2 policy for site_waf (block_level={block_level})"
    )
    harness.perf_tool(
        "prepare_policy.py",
        POLICY_FIXTURE,
        policy_path,
        policy_meta_path,
        block_level,
    )
    harness.log(
        f"building Pack v2 inside {image} from external rules catalog {rules_path}"
    )
    result = targets.build_pack_in_image(
        image,
        policy_path=policy_path,
        rules_path=rules_path,
        out_path=pack_path,
        tmp_dir=tmp,
    )
    pack_build_path.write_text(result.stdout, encoding="utf-8")
    (tmp / "pack-build.err").write_text(result.stderr, encoding="utf-8")
    if result.returncode != 0:
        raise PerfFailure(
            f"wafd pack in {image} failed: {result.stderr.strip()[-600:]}"
        )

    harness.perf_tool(
        "pack_verify.py",
        "build-meta",
        pack_build_path,
        pack_path,
        pack_meta_path,
    )
    payload_sha = harness.perf_tool(
        "pack_verify.py",
        "meta-payload",
        pack_meta_path,
    ).stdout.strip()
    if not payload_sha:
        raise PerfFailure("pack payload_sha256 is empty")

    check = harness.run_command([pack_check, pack_path], timeout=120)
    pack_check_txt.write_text(check.stdout, encoding="utf-8")
    (tmp / "pack-check.err").write_text(check.stderr, encoding="utf-8")
    if check.returncode != 0:
        raise PerfFailure(
            f"waf-pack-check failed: {check.stderr.strip()[-600:]}"
        )
    harness.perf_tool(
        "pack_verify.py",
        "check-verify",
        pack_check_txt,
        pack_meta_path,
        tmp / "pack-check.json",
    )
    harness.log(f"pack verified: payload_id={payload_sha}")
    return payload_sha


def _check_workers(
    nginx: harness.NginxContainer,
    requested: int,
    destination: Path,
) -> dict[str, Any]:
    output, payload = nginx.workers_snapshot(requested)
    destination.write_text(output, encoding="utf-8")
    if (
        not payload.get("master_alive")
        or payload.get("master_comm") != "nginx"
        or payload.get("observed_workers") != requested
    ):
        raise PerfFailure(
            "NGINX master does not have exactly "
            f"{requested} worker children: {output.strip()[:500]}"
        )
    return payload


def _run_replay(
    *,
    label: str,
    args: list[Any],
    stdout_path: Path,
    stderr_path: Path,
    timeout: float = 3600.0,
) -> None:
    result = harness.run_command(args, timeout=timeout)
    stdout_path.write_text(result.stdout, encoding="utf-8")
    stderr_path.write_text(result.stderr, encoding="utf-8")
    if result.returncode != 0:
        detail = result.stderr.strip()[-600:]
        raise PerfFailure(
            f"{label} failed" + (f": {detail}" if detail else "")
        )


def _copy_keep_output(tmp: Path, keep_output: Path) -> None:
    keep_output.mkdir(parents=True, exist_ok=True)
    artifacts = [
        tmp / "results" / "summary.json",
        tmp / "results" / "summary.md",
        tmp / "results" / "full-corpus.json",
        tmp / "results" / "keepalive.json",
        tmp / "policy.json",
        tmp / "policy-meta.json",
        tmp / "pack-build.json",
        tmp / "pack-meta.json",
        tmp / "pack-check.txt",
        tmp / "image.json",
        tmp / "tools-image.json",
        tmp / "work" / "http.conf",
        tmp / "work" / "nginx.conf",
        tmp / "status-before.json",
        tmp / "status-after.json",
        tmp / "workers-before.json",
        tmp / "workers-after.json",
        tmp / "cleanup.json",
        tmp / "nginx-run" / "error.log",
        tmp / "upstream.err",
    ]
    for artifact in artifacts:
        try:
            harness.safe_copy_file(artifact, keep_output / artifact.name)
        except FileNotFoundError:
            continue
        except PerfFailure as exc:
            harness.log(f"skipping unsafe artifact {artifact.name}: {exc}")
    harness.log(f"kept measurement artifacts in {keep_output}")


def _run(settings: Settings, keep_output: Path | None) -> None:
    rules_path = targets.resolve_rules_file(settings.rules_path)
    with harness.PerfSession(
        "waf-blazehttp-perf-",
        diagnostic_files=(
            ("replay build log", "replay-build.log", 80),
            ("upstream build log", "upstream-build.log", 80),
            ("full-corpus replay stderr", "results/full-corpus.err", 80),
            ("keepalive replay stderr", "results/keepalive.err", 80),
        ),
    ) as session:
        tmp = session.tmp
        workdir = session.workdir
        assert session.image is not None
        image = session.image
        results_dir = tmp / "results"
        results_dir.mkdir(parents=True, exist_ok=True)
        harness.log(f"repository: {harness.REPO_ROOT}")
        harness.log(f"corpus: {settings.corpus_dir}")
        harness.log(f"temporary workspace: {tmp}")

        pack_check = targets.resolve_pack_check(tmp)
        replay = harness.build_go_binary(
            tmp,
            "./replay",
            "waf-blazehttp-replay",
            log_name="replay-build.log",
        )
        upstream_bin = harness.build_go_binary(
            tmp,
            "./upstream",
            "perf-upstream",
            log_name="upstream-build.log",
        )
        payload_sha = _build_pack(
            tmp,
            image=image.image,
            rules_path=rules_path,
            pack_check=pack_check,
            workdir=workdir,
            block_level=settings.block_level,
        )

        nginx_port, upstream_port = harness.allocate_ports(2)
        harness.log(
            f"allocated loopback ports: nginx={nginx_port} upstream={upstream_port}"
        )
        session.start_upstream(
            [upstream_bin, "-listen", f"127.0.0.1:{upstream_port}"],
            url=f"http://127.0.0.1:{upstream_port}/",
            name="loopback upstream",
        )

        client_slots_per_worker = (
            settings.client_concurrency + settings.nginx_workers - 1
        ) // settings.nginx_workers
        worker_connections = max(1024, client_slots_per_worker * 2 + 256)
        http_conf, nginx_conf = render_configs(
            nginx_port=nginx_port,
            upstream_port=upstream_port,
            nginx_workers=settings.nginx_workers,
            worker_connections=worker_connections,
        )
        (workdir / "http.conf").write_text(http_conf, encoding="utf-8")
        (workdir / "nginx.conf").write_text(nginx_conf, encoding="utf-8")

        nginx = session.start_nginx(
            ready_url=f"http://127.0.0.1:{nginx_port}/__waf/status"
        )
        harness.log(
            f"started NGINX container {nginx.name} on 127.0.0.1:{nginx_port} "
            f"with worker_processes={settings.nginx_workers}"
        )

        workers_before = _check_workers(
            nginx,
            settings.nginx_workers,
            tmp / "workers-before.json",
        )
        worker_pids = [worker["pid"] for worker in workers_before.get("workers", [])]
        harness.log(
            f"verified NGINX master PID {nginx.master_pid} has "
            f"{len(worker_pids)} worker children: "
            + " ".join(str(pid) for pid in worker_pids)
        )

        status_url = f"http://127.0.0.1:{nginx_port}/__waf/status"
        harness.fetch_status(status_url, tmp / "status-before.json")
        http_conf_sha = harness.sha256_hex_file(workdir / "http.conf")
        harness.perf_tool(
            "status_check.py",
            "blazehttp-before",
            tmp / "status-before.json",
            payload_sha,
            http_conf_sha,
        )
        harness.log(
            f"verified /__waf/status pack_id={payload_sha} "
            f"config_sha256=sha256:{http_conf_sha}"
        )

        target = f"127.0.0.1:{nginx_port}"
        full_args: list[Any] = [
            replay,
            "--corpus",
            settings.corpus_dir,
            "--target",
            target,
            "--concurrency",
            settings.client_concurrency,
            "--runs",
            settings.runs,
            "--warmup",
            settings.warmup_runs,
            "--timeout",
            settings.timeout,
            "--out",
            results_dir / "full-corpus.json",
        ]
        if settings.limit is not None:
            full_args.extend(["--limit", settings.limit])
        harness.log(
            "running keep-alive full-corpus BlazeHTTP replay: "
            f"concurrency={settings.client_concurrency} "
            f"warmup_runs={settings.warmup_runs} measured_runs={settings.runs} "
            f"limit={settings.limit if settings.limit is not None else 'all'}"
        )
        _run_replay(
            label="BlazeHTTP keep-alive full-corpus replay",
            args=full_args,
            stdout_path=results_dir / "full-corpus.stdout.json",
            stderr_path=results_dir / "full-corpus.err",
        )
        if not nginx.is_running() or not nginx.pid_alive(nginx.master_pid):
            raise PerfFailure(
                "containerized NGINX exited during the keep-alive full-corpus replay"
            )
        harness.perf_tool(
            "replay_check.py",
            "full",
            results_dir / "full-corpus.json",
            settings.runs,
            settings.warmup_runs,
        )

        keepalive_ran = "0"
        if settings.rps_duration:
            keepalive_ran = "1"
            harness.log(
                "running separate sustained keep-alive RPS scenario: "
                f"duration={settings.rps_duration} "
                f"concurrency={settings.client_concurrency}"
            )
            keepalive_args: list[Any] = [
                replay,
                "--corpus",
                settings.corpus_dir,
                "--target",
                target,
                "--concurrency",
                settings.client_concurrency,
                "--runs",
                "1",
                "--timeout",
                settings.timeout,
                "--keepalive",
                "--duration",
                settings.rps_duration,
                "--out",
                results_dir / "keepalive.json",
            ]
            _run_replay(
                label="BlazeHTTP keep-alive RPS scenario",
                args=keepalive_args,
                stdout_path=results_dir / "keepalive.stdout.json",
                stderr_path=results_dir / "keepalive.err",
            )
            if not nginx.is_running() or not nginx.pid_alive(nginx.master_pid):
                raise PerfFailure(
                    "containerized NGINX exited during the keep-alive RPS scenario"
                )
            harness.perf_tool(
                "replay_check.py",
                "keepalive",
                results_dir / "keepalive.json",
            )

        _check_workers(
            nginx,
            settings.nginx_workers,
            tmp / "workers-after.json",
        )
        harness.fetch_status(status_url, tmp / "status-after.json")
        harness.perf_tool(
            "status_check.py",
            "blazehttp-after",
            tmp / "status-after.json",
            tmp / "pack-meta.json",
            http_conf_sha,
        )

        upstream = session.upstream
        assert upstream is not None
        upstream_pid = upstream.pid
        container_stopped = nginx.stop()
        upstream_stopped = upstream.stop()
        if nginx.proc_in_container:
            pids_gone = not nginx.pid_alive(nginx.master_pid) and all(
                not nginx.pid_alive(pid) for pid in worker_pids
            )
            master_stopped = not nginx.pid_alive(nginx.master_pid)
            verification = "docker inspect and container /proc/<pid>/stat"
        else:
            pids_gone = harness.wait_pids_gone(
                [nginx.master_pid, *worker_pids],
                timeout=10,
            )
            master_stopped = not harness.pid_alive(nginx.master_pid)
            verification = "docker inspect and /proc/<pid>/stat"
        upstream_gone = harness.wait_pids_gone([upstream_pid], timeout=5)
        cleanup = {
            "nginx_container": nginx.name,
            "nginx_container_removed": container_stopped,
            "nginx_master_pid": nginx.master_pid,
            "nginx_master_stopped": master_stopped,
            "worker_pids": worker_pids,
            "workers_stopped": pids_gone,
            "upstream_pid": upstream_pid,
            "upstream_stopped": upstream_stopped and upstream_gone,
            "verification": verification,
        }
        harness.write_json(tmp / "cleanup.json", cleanup)
        if not (
            container_stopped
            and cleanup["nginx_master_stopped"]
            and cleanup["workers_stopped"]
            and cleanup["upstream_stopped"]
        ):
            raise PerfFailure(
                "one or more measurement processes are still running after cleanup"
            )
        harness.log(
            "verified NGINX container removed, worker PIDs and upstream stopped"
        )
        session.nginx = None
        session.upstream = None

        summary_args: list[Any] = [
            tmp,
            results_dir,
            settings.corpus_dir,
            image.image_id,
            settings.nginx_workers,
            settings.client_concurrency,
            settings.runs,
            settings.warmup_runs,
            settings.block_level,
            settings.limit if settings.limit is not None else "",
            settings.timeout,
            settings.rps_duration,
            keepalive_ran,
            nginx_port,
            upstream_port,
            worker_connections,
            http_conf_sha,
            harness.go_version(),
            keep_output if keep_output is not None else "",
        ]
        summary = harness.perf_tool("summarize_blazehttp.py", *summary_args)
        (results_dir / "summary.stdout.md").write_text(
            summary.stdout,
            encoding="utf-8",
        )
        sys.stdout.write(summary.stdout)

        if keep_output is not None:
            _copy_keep_output(tmp, keep_output)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    harness.install_signal_handlers()
    try:
        settings = parse_settings(os.environ)
        if args.rules:
            settings = replace(
                settings,
                rules_path=Path(args.rules).expanduser(),
            )
        if settings.corpus_dir is None:
            cached = harness.REPO_ROOT / ".data" / "blazehttp" / "testcases"
            if cached.is_dir():
                settings = replace(settings, corpus_dir=cached)
        keep_output = parse_keep_output(args.keep_output)
    except UsageError as exc:
        print(f"{SCRIPT}: {exc}", file=sys.stderr)
        return 2
    try:
        _check_prerequisites(settings)
        _run(settings, keep_output)
    except PerfSkip as exc:
        print(f"SKIP: {exc}", flush=True)
        if args.require:
            print(
                "FAIL: --require was set and a prerequisite is missing",
                file=sys.stderr,
            )
            return 1
        print("SKIP: live BlazeHTTP measurement was not run", flush=True)
        return 0
    except PerfFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
