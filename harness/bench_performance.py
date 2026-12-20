"""Containerized synthetic NGINX WAF performance baseline."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Mapping

from . import policy, runtime as harness, targets
from .errors import PerfFailure, PerfSkip, UsageError

SCRIPT = "bench-performance.py"
ALLOW_TOKEN = "waf-perf-allow-never-matches-c4d9e2a7"
BLOCK_TOKEN = "waf-perf-block-token-7c1e5a9d"
OBSERVE_TOKEN = "waf-perf-observe-token-4f8a1c3b"
BAN_SITE_ID = "site_perf_allow"
BAN_MATCH_IP = "127.0.0.1"
BAN_CONTAINER_SOCKET = f"{harness.CONTAINER_PREFIX}/ban.sock"
BAN_CONTAINER_TOOL = f"{harness.CONTAINER_PREFIX}/bantool"


@dataclass(frozen=True)
class Settings:
    duration: str
    concurrency: int
    nginx_workers: int
    timeout: str
    pack_load_runs: int
    body_16m_requests: int
    body_16m_concurrency: int
    cc_duration: str
    observe_duration: str
    ban_only: bool
    rules_path: Path | None = None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/bench-performance.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Run a descriptive single-worker WAF performance baseline using "
            "the NGINX binary and module from the appliance Docker image."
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
                        (default: 0waf/libwaf-tools:v0.1.0)
  DURATION              per-scenario duration in seconds or Go duration (default: 3)
  CONCURRENCY           concurrent keep-alive connections (default: 8)
  NGINX_WORKERS         NGINX worker_processes value (default: 8; verified via /proc)
  TIMEOUT               per-request timeout in seconds or Go duration (default: 60)
  PACK_LOAD_RUNS        waf-pack-check load timing runs (default: 3)
  BODY_16M_REQUESTS     number of 16 MiB requests per stream/buffer scenario,
                        0 disables both (default: 1)
  BODY_16M_CONCURRENCY  concurrency for 16 MiB scenarios (default: 1)
  CC_DURATION           duration for shared-memory CC scenario, 0 disables (default: DURATION)
  OBSERVE_DURATION      duration for observe scenario, 0 disables (default: DURATION)
  BAN_ONLY              1 runs only the ban scenarios (useful for a separate
                        saturation run such as CONCURRENCY=64 BAN_ONLY=1)

Missing Docker, external rules, the 0waf image, Go, or /proc print explicit
SKIP lines and exit 0 unless --require is set. This is a descriptive baseline,
not an SLO pass/fail gate.
""",
    )
    parser.add_argument(
        "--output",
        default="",
        metavar="PATH",
        help="write the summary to PATH (.json writes JSON, otherwise Markdown)",
    )
    parser.add_argument(
        "--require",
        action="store_true",
        help="fail when Docker, rules, or required tools are unavailable",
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
    return parser


def parse_settings(env: Mapping[str, str]) -> Settings:
    raw_duration = env.get("DURATION", "3")
    duration, _ = harness.parse_positive_duration("DURATION", raw_duration)
    concurrency = harness.parse_positive_int(
        "CONCURRENCY", env.get("CONCURRENCY", "8")
    )
    nginx_workers = harness.parse_positive_int(
        "NGINX_WORKERS", env.get("NGINX_WORKERS", "8")
    )
    timeout, _ = harness.parse_positive_duration(
        "TIMEOUT", env.get("TIMEOUT", "60")
    )
    pack_load_runs = harness.parse_positive_int(
        "PACK_LOAD_RUNS", env.get("PACK_LOAD_RUNS", "3")
    )
    body_16m_requests = harness.parse_nonnegative_int(
        "BODY_16M_REQUESTS", env.get("BODY_16M_REQUESTS", "1")
    )
    body_16m_concurrency = harness.parse_positive_int(
        "BODY_16M_CONCURRENCY", env.get("BODY_16M_CONCURRENCY", "1")
    )
    cc_raw = env.get("CC_DURATION") or raw_duration
    observe_raw = env.get("OBSERVE_DURATION") or raw_duration
    ban_only_raw = env.get("BAN_ONLY", "").strip().lower()
    if ban_only_raw in ("", "0", "false", "no", "off"):
        ban_only = False
    elif ban_only_raw in ("1", "true", "yes", "on"):
        ban_only = True
    else:
        raise UsageError("BAN_ONLY must be a boolean (0/1/true/false)")
    raw_rules = env.get("WAF_BENCH_RULES", "").strip()
    rules_path = Path(raw_rules).expanduser() if raw_rules else None
    return Settings(
        duration=duration,
        concurrency=concurrency,
        nginx_workers=nginx_workers,
        timeout=timeout,
        pack_load_runs=pack_load_runs,
        body_16m_requests=body_16m_requests,
        body_16m_concurrency=body_16m_concurrency,
        cc_duration=harness.parse_optional_duration("CC_DURATION", cc_raw),
        observe_duration=harness.parse_optional_duration(
            "OBSERVE_DURATION", observe_raw
        ),
        ban_only=ban_only,
        rules_path=rules_path,
    )


@dataclass(frozen=True)
class BodyLocation:
    key: str
    site: str
    mode: str
    window: str = ""
    overlap: str = ""
    limit: str = ""


@dataclass(frozen=True)
class BanState:
    key: str
    manual_count: int = 0
    manual_scope: str = "site"
    manual_match: bool = False
    policy_enabled: bool = False
    policy_threshold: int = 10
    policy_window: int = 120
    policy_scope: str = "site"
    auto_hit: str = "none"


@dataclass(frozen=True)
class Scenario:
    name: str
    limit_kind: str
    limit: str
    concurrency: int
    url: str
    method: str
    body_file: Path | None
    description: str
    expected_status: int | None
    mode: str = "-"
    body_size: str = "-"
    params: str = "-"
    ban_state: BanState | None = None


BODY_LOCATIONS: tuple[BodyLocation, ...] = (
    BodyLocation("header_only_allow", "site_perf_allow", "header_only"),
    BodyLocation(
        "stream_allow", "site_perf_allow", "stream", "64k", "4k", "16m"
    ),
    BodyLocation(
        "stream_block", "site_perf_block", "stream", "64k", "4k", "16m"
    ),
    BodyLocation(
        "stream_16k_allow", "site_perf_allow", "stream", "16k", "2k", "16m"
    ),
    BodyLocation(
        "stream_256k_allow", "site_perf_allow", "stream", "256k", "16k", "16m"
    ),
    BodyLocation(
        "stream_limit256k_allow",
        "site_perf_allow",
        "stream",
        "64k",
        "4k",
        "256k",
    ),
    BodyLocation("buffer_allow", "site_perf_allow", "buffer", limit="16m"),
    BodyLocation("buffer_block", "site_perf_block", "buffer", limit="16m"),
    BodyLocation(
        "buffer_limit256k_allow", "site_perf_allow", "buffer", limit="256k"
    ),
    BodyLocation(
        "buffer_limit1m_allow", "site_perf_allow", "buffer", limit="1m"
    ),
)


def _render_body_location(spec: BodyLocation) -> str:
    lines = [
        f"        location = /body/{spec.key} {{",
        f"            waf_site {spec.site};",
        "            waf_mode enforce;",
        f"            waf_body_mode {spec.mode};",
    ]
    if spec.window:
        lines.append(f"            waf_body_window {spec.window};")
    if spec.overlap:
        lines.append(f"            waf_body_overlap {spec.overlap};")
    if spec.limit:
        lines.append(f"            waf_body_stream_limit {spec.limit};")
    lines.extend(
        [
            "            waf_stream_forward off;",
            "            client_max_body_size 20m;",
            "            client_body_buffer_size 20m;",
            "            proxy_request_buffering on;",
            "            proxy_http_version 1.1;",
            '            proxy_set_header Connection "";',
            "            proxy_pass http://waf_perf_upstream;",
            "        }",
        ]
    )
    return "\n".join(lines)


def parse_output_path(value: str) -> Path | None:
    if not value:
        return None
    path = Path(value).expanduser()
    if path.is_dir():
        raise UsageError(f"--output must be a file path, not a directory: {path}")
    if not path.parent.is_dir():
        raise UsageError(f"--output directory does not exist: {path.parent}")
    return path


def render_configs(
    *,
    nginx_port: int,
    upstream_port: int,
    nginx_workers: int,
    prefix: str = harness.CONTAINER_PREFIX,
) -> tuple[str, str]:
    body_locations = "\n\n".join(
        _render_body_location(spec) for spec in BODY_LOCATIONS
    )
    http_conf = f"""http {{
    access_log off;
    client_body_temp_path {prefix}/client_body_temp;
    proxy_temp_path {prefix}/proxy_temp;
    fastcgi_temp_path {prefix}/fastcgi_temp;
    uwsgi_temp_path {prefix}/uwsgi_temp;
    scgi_temp_path {prefix}/scgi_temp;

    waf_pack /test/perf.pack;
    waf_config_file /test/http.conf;
    waf_cc_zone waf_cc 16m;
    waf_ban_zone waf_ban 16m;
    waf_ban_sock {prefix}/ban.sock;
    waf_ban_event_interval 60;

    waf_body_mode stream;
    waf_body_window 64k;
    waf_body_overlap 4k;
    waf_body_stream_limit 16m;
    waf_stream_forward off;

    upstream waf_perf_upstream {{
        server 127.0.0.1:{upstream_port};
        keepalive 128;
    }}

    server {{
        listen 127.0.0.1:{nginx_port};

        location = /__waf/status {{
            allow 127.0.0.1;
            allow ::1;
            deny all;
            waf_status;
        }}

        location = /baseline {{
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://waf_perf_upstream;
        }}

        location = /allow {{
            waf_site site_perf_allow;
            waf_mode enforce;
            waf_body_mode header_only;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://waf_perf_upstream;
        }}

        location = /block {{
            waf_site site_perf_block;
            waf_mode enforce;
            waf_body_mode header_only;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://waf_perf_upstream;
        }}

        location = /observe {{
            waf_site site_perf_observe;
            waf_mode observe;
            waf_body_mode header_only;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://waf_perf_upstream;
        }}

        location = /cc {{
            waf_site site_perf_cc;
            waf_mode enforce;
            waf_body_mode header_only;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://waf_perf_upstream;
        }}

        # Body locations keep benchmark bodies in memory and use buffered
        # upstream requests so only WAF body mode/parameters differ.
{body_locations}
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
    worker_connections 1024;
}}

include /test/http.conf;
"""
    return http_conf, nginx_conf


def _snapshot_rss(nginx: harness.NginxContainer, destination: Path) -> None:
    payload = nginx.snapshot_rss()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _check_workers(
    nginx: harness.NginxContainer,
    requested: int,
    destination: Path,
) -> None:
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


def _smoke_request(
    *,
    label: str,
    url: str,
    expected: int,
    method: str = "GET",
    body_path: Path | None = None,
) -> None:
    headers: dict[str, str] = {}
    body: bytes | None = None
    if body_path is not None:
        headers["Content-Type"] = "application/octet-stream"
        body = body_path.read_bytes()
    try:
        status, response_body = harness.http_request(
            method,
            url,
            headers=headers,
            body=body,
            timeout=60.0,
        )
    except (OSError, http.client.HTTPException) as exc:
        raise PerfFailure(f"smoke request failed: {label}: {exc}") from exc
    if status != expected:
        snippet = response_body[:200].decode("utf-8", errors="replace")
        raise PerfFailure(
            f"smoke request {label} returned HTTP {status}, want {expected}"
            + (f": {snippet}" if snippet else "")
        )
    harness.log(f"smoke {label}: HTTP {status}")


def _build_pack(
    tmp: Path,
    image: str,
    rules_path: Path,
    workdir: Path,
) -> tuple[Path, str, int]:
    policy_path = tmp / "policy.json"
    harness.log("writing self-contained bench policy fixture")
    policy.write_bench_policy(policy_path, ALLOW_TOKEN, BLOCK_TOKEN, OBSERVE_TOKEN)
    pack_path = workdir / "perf.pack"
    build_json = tmp / "pack-build.json"
    build_err = tmp / "pack-build.err"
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
    build_json.write_text(result.stdout, encoding="utf-8")
    build_err.write_text(result.stderr, encoding="utf-8")
    if result.returncode != 0:
        raise PerfFailure(
            f"wafd pack in {image} failed: {result.stderr.strip()[-600:]}"
        )
    payload_sha = harness.perf_tool(
        "pack_verify.py",
        "build-payload",
        build_json,
        pack_path,
    ).stdout.strip()
    if not payload_sha:
        raise PerfFailure("pack build metadata is incomplete")
    build_doc = json.loads(build_json.read_text(encoding="utf-8"))
    return pack_path, payload_sha, int(build_doc["vuln_rules"])


def _bantool_json(
    container_id: str,
    args: list[str],
    *,
    timeout: float = 60.0,
) -> object:
    result = harness.run_command(
        [
            "docker",
            "exec",
            container_id,
            BAN_CONTAINER_TOOL,
            *args,
        ],
        timeout=timeout,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-600:]
        raise PerfFailure(
            f"ban tool {' '.join(args[:1])} failed"
            + (f": {detail}" if detail else "")
        )
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise PerfFailure(
            f"ban tool returned invalid JSON: {result.stdout[:400]}"
        ) from exc


def _apply_ban_state(
    container_id: str,
    state: BanState,
) -> dict[str, object]:
    args = [
        "setup",
        f"--socket={BAN_CONTAINER_SOCKET}",
        f"--manual-count={state.manual_count}",
        f"--manual-scope={state.manual_scope}",
        f"--manual-site-id={BAN_SITE_ID}",
        f"--manual-match={'true' if state.manual_match else 'false'}",
        f"--policy-enabled={'true' if state.policy_enabled else 'false'}",
        f"--policy-threshold={state.policy_threshold}",
        f"--policy-window={state.policy_window}",
        f"--policy-scope={state.policy_scope}",
        f"--auto-hit={state.auto_hit}",
        f"--auto-site-id={BAN_SITE_ID}",
        f"--auto-ip={BAN_MATCH_IP}",
    ]
    stats = _bantool_json(container_id, args)
    if not isinstance(stats, dict):
        raise PerfFailure(f"ban state {state.key} returned non-object stats")
    expected_auto = 0 if state.auto_hit == "none" else 1
    checks = [
        (
            stats.get("manual_count") == state.manual_count,
            f"manual_count={stats.get('manual_count')} want {state.manual_count}",
        ),
        (
            stats.get("policy_enabled") is state.policy_enabled,
            f"policy_enabled={stats.get('policy_enabled')} want {state.policy_enabled}",
        ),
        (
            stats.get("auto_entries") == expected_auto,
            f"auto_entries={stats.get('auto_entries')} want {expected_auto}",
        ),
        (
            stats.get("policy_scope") == state.policy_scope,
            f"policy_scope={stats.get('policy_scope')} want {state.policy_scope}",
        ),
    ]
    for ok, detail in checks:
        if not ok:
            raise PerfFailure(
                f"ban state {state.key} verification failed: {detail}"
            )
    return stats


def _ban_scenarios(nginx_base: str, settings: Settings) -> list[Scenario]:
    def make(
        name: str,
        *,
        expected: int,
        description: str,
        params: str,
        state: BanState,
        path: str = "/allow",
    ) -> Scenario:
        return Scenario(
            name=name,
            limit_kind="duration",
            limit=settings.duration,
            concurrency=settings.concurrency,
            url=f"{nginx_base}{path}",
            method="GET",
            body_file=None,
            description=description,
            expected_status=expected,
            mode="header_only",
            params=params,
            ban_state=state,
        )

    return [
        make(
            "header_waf_ban_disabled",
            expected=200,
            description=(
                "ban zone configured, automatic-ban policy disabled, zero manual rules"
            ),
            params="manual=0, auto=off",
            state=BanState("ban_disabled"),
        ),
        make(
            "header_waf_manual_1k_miss",
            expected=200,
            description="1024 site-scoped manual rules, non-matching client IP",
            params="manual=1024, scope=site, miss",
            state=BanState("manual_1k_miss", manual_count=1024),
        ),
        make(
            "header_waf_manual_4k_miss",
            expected=200,
            description=(
                "4096 site-scoped manual rules (capacity), non-matching client IP"
            ),
            params="manual=4096, scope=site, miss",
            state=BanState("manual_4k_miss", manual_count=4096),
        ),
        make(
            "header_waf_manual_4k_hit",
            expected=403,
            description=(
                "4096 site-scoped manual rules, matching 127.0.0.1 returns ban stage"
            ),
            params="manual=4096, scope=site, hit",
            state=BanState(
                "manual_4k_hit",
                manual_count=4096,
                manual_match=True,
            ),
        ),
        make(
            "header_waf_manual_4k_global_hit",
            expected=403,
            description=(
                "4096 global manual rules, matching 127.0.0.1 returns ban stage"
            ),
            params="manual=4096, scope=global, hit",
            state=BanState(
                "manual_4k_global_hit",
                manual_count=4096,
                manual_scope="global",
                manual_match=True,
            ),
        ),
        make(
            "header_waf_auto_on_allow",
            expected=200,
            description=(
                "automatic-ban policy enabled with no entries (allow path)"
            ),
            params="auto=on, entries=0",
            state=BanState("auto_on_allow", policy_enabled=True),
        ),
        make(
            "header_waf_auto_hit",
            expected=403,
            description=(
                "automatic-ban policy enabled with a pre-seeded site ban"
            ),
            params="auto=on, scope=site, hit",
            state=BanState(
                "auto_hit",
                policy_enabled=True,
                auto_hit="site",
            ),
        ),
        make(
            "header_waf_auto_global_hit",
            expected=403,
            description=(
                "automatic-ban policy enabled with a pre-seeded global ban"
            ),
            params="auto=on, scope=global, hit",
            state=BanState(
                "auto_global_hit",
                policy_enabled=True,
                policy_scope="global",
                auto_hit="global",
            ),
        ),
        make(
            "header_waf_auto_offense",
            expected=403,
            description=(
                "WAF block with automatic-ban offense accounting; 1s window "
                "and maximum threshold avoid triggering a ban"
            ),
            params="auto=on, threshold=100000, window=1s, offense",
            state=BanState(
                "auto_offense",
                policy_enabled=True,
                policy_threshold=100_000,
                policy_window=1,
            ),
            path=f"/block?probe={BLOCK_TOKEN}",
        ),
    ]


def _run_scenarios(
    *,
    tmp: Path,
    loadgen: Path,
    bodies_dir: Path,
    nginx_base: str,
    nginx: harness.NginxContainer,
    settings: Settings,
) -> None:
    results_dir = tmp / "results"
    rss_dir = tmp / "rss"
    cpu_dir = tmp / "cpu"
    results_dir.mkdir(parents=True, exist_ok=True)
    rss_dir.mkdir(parents=True, exist_ok=True)
    cpu_dir.mkdir(parents=True, exist_ok=True)
    order_path = tmp / "scenario-order.txt"
    order_path.write_text("", encoding="utf-8")

    def body_scenario(
        *,
        name: str,
        mode: str,
        location: str,
        body_file: str,
        body_size: str,
        params: str,
        description: str,
        expected_status: int = 200,
        limit_kind: str = "duration",
        limit: str | None = None,
        concurrency: int | None = None,
    ) -> Scenario:
        return Scenario(
            name=name,
            limit_kind=limit_kind,
            limit=settings.duration if limit is None else limit,
            concurrency=(
                settings.concurrency if concurrency is None else concurrency
            ),
            url=f"{nginx_base}{location}",
            method="POST",
            body_file=bodies_dir / body_file,
            description=description,
            expected_status=expected_status,
            mode=mode,
            body_size=body_size,
            params=params,
        )

    stream_default = "window=64k, overlap=4k, limit=16m"
    scenarios: list[Scenario] = [
        Scenario(
            name="header_baseline",
            limit_kind="duration",
            limit=settings.duration,
            concurrency=settings.concurrency,
            url=f"{nginx_base}/baseline",
            method="GET",
            body_file=None,
            description="header-only baseline location without waf_site",
            expected_status=200,
            mode="none",
        ),
        Scenario(
            name="header_waf_allow",
            limit_kind="duration",
            limit=settings.duration,
            concurrency=settings.concurrency,
            url=f"{nginx_base}/allow",
            method="GET",
            body_file=None,
            description=(
                "header-only WAF allow (non-matching literal, common+vuln)"
            ),
            expected_status=200,
            mode="header_only",
        ),
        Scenario(
            name="header_waf_block",
            limit_kind="duration",
            limit=settings.duration,
            concurrency=settings.concurrency,
            url=f"{nginx_base}/block?probe={BLOCK_TOKEN}",
            method="GET",
            body_file=None,
            description="header-only WAF block (literal match in target)",
            expected_status=403,
            mode="header_only",
        ),
    ]
    if settings.cc_duration:
        scenarios.append(
            Scenario(
                name="header_waf_cc",
                limit_kind="duration",
                limit=settings.cc_duration,
                concurrency=settings.concurrency,
                url=f"{nginx_base}/cc",
                method="GET",
                body_file=None,
                description=(
                    "header-only WAF allow with shared-memory CC increment"
                ),
                expected_status=200,
                mode="header_only",
            )
        )
    if settings.observe_duration:
        scenarios.append(
            Scenario(
                name="header_waf_observe",
                limit_kind="duration",
                limit=settings.observe_duration,
                concurrency=settings.concurrency,
                url=f"{nginx_base}/observe?probe={OBSERVE_TOKEN}",
                method="GET",
                body_file=None,
                description="header-only WAF observe (literal match, would_block)",
                expected_status=200,
                mode="header_only",
            )
        )

    header_scenarios = list(scenarios)
    body_scenarios: list[Scenario] = []
    body_scenarios.extend(
        [
            body_scenario(
                name="header_only_64k_allow",
                mode="header_only",
                location="/body/header_only_allow",
                body_file="64k_allow.bin",
                body_size="64 KiB",
                params="-",
                description=(
                    "64 KiB body in header_only mode (proxied without WAF "
                    "body inspection)"
                ),
            ),
            body_scenario(
                name="header_only_1m_allow",
                mode="header_only",
                location="/body/header_only_allow",
                body_file="1m_allow.bin",
                body_size="1 MiB",
                params="-",
                description=(
                    "1 MiB body in header_only mode (proxied without WAF "
                    "body inspection)"
                ),
            ),
            body_scenario(
                name="stream_64k_allow",
                mode="stream",
                location="/body/stream_allow",
                body_file="64k_allow.bin",
                body_size="64 KiB",
                params=stream_default,
                description="64 KiB body stream allow (64k window/4k overlap/16m limit)",
            ),
            body_scenario(
                name="stream_64k_block",
                mode="stream",
                location="/body/stream_block",
                body_file="64k_block.bin",
                body_size="64 KiB",
                params=stream_default,
                description="64 KiB body stream block (literal match in body)",
                expected_status=403,
            ),
            body_scenario(
                name="stream_1m_allow",
                mode="stream",
                location="/body/stream_allow",
                body_file="1m_allow.bin",
                body_size="1 MiB",
                params=stream_default,
                description="1 MiB body stream allow (64k window/4k overlap/16m limit)",
            ),
            body_scenario(
                name="stream_64k_w16k_allow",
                mode="stream",
                location="/body/stream_16k_allow",
                body_file="64k_allow.bin",
                body_size="64 KiB",
                params="window=16k, overlap=2k, limit=16m",
                description="64 KiB body stream allow (16k window/2k overlap/16m limit)",
            ),
            body_scenario(
                name="stream_1m_w256k_allow",
                mode="stream",
                location="/body/stream_256k_allow",
                body_file="1m_allow.bin",
                body_size="1 MiB",
                params="window=256k, overlap=16k, limit=16m",
                description="1 MiB body stream allow (256k window/16k overlap/16m limit)",
            ),
            body_scenario(
                name="stream_1m_limit256k_allow",
                mode="stream",
                location="/body/stream_limit256k_allow",
                body_file="1m_allow.bin",
                body_size="1 MiB",
                params="window=64k, overlap=4k, limit=256k",
                description=(
                    "1 MiB body stream allow (64k window/4k overlap/256k "
                    "limit; remainder forwarded)"
                ),
            ),
        ]
    )
    if settings.body_16m_requests != 0:
        body_scenarios.append(
            body_scenario(
                name="stream_16m_allow",
                mode="stream",
                location="/body/stream_allow",
                body_file="16m_allow.bin",
                body_size="16 MiB",
                params=stream_default,
                description=(
                    "16 MiB body stream allow (64k window/4k overlap/16m "
                    "limit; request-count limited)"
                ),
                limit_kind="requests",
                limit=str(settings.body_16m_requests),
                concurrency=settings.body_16m_concurrency,
            )
        )
    body_scenarios.extend(
        [
            body_scenario(
                name="buffer_64k_allow",
                mode="buffer",
                location="/body/buffer_allow",
                body_file="64k_allow.bin",
                body_size="64 KiB",
                params="limit=16m",
                description="64 KiB body buffered allow (16m buffer limit)",
            ),
            body_scenario(
                name="buffer_64k_block",
                mode="buffer",
                location="/body/buffer_block",
                body_file="64k_block.bin",
                body_size="64 KiB",
                params="limit=16m",
                description="64 KiB body buffered block (literal match in body)",
                expected_status=403,
            ),
            body_scenario(
                name="buffer_1m_allow",
                mode="buffer",
                location="/body/buffer_allow",
                body_file="1m_allow.bin",
                body_size="1 MiB",
                params="limit=16m",
                description="1 MiB body buffered allow (16m buffer limit)",
            ),
            body_scenario(
                name="buffer_64k_limit256k_allow",
                mode="buffer",
                location="/body/buffer_limit256k_allow",
                body_file="64k_allow.bin",
                body_size="64 KiB",
                params="limit=256k",
                description="64 KiB body buffered allow (256k buffer limit)",
            ),
            body_scenario(
                name="buffer_1m_limit1m_allow",
                mode="buffer",
                location="/body/buffer_limit1m_allow",
                body_file="1m_allow.bin",
                body_size="1 MiB",
                params="limit=1m",
                description="1 MiB body buffered allow (1m buffer limit)",
            ),
            body_scenario(
                name="buffer_1m_limit256k_allow",
                mode="buffer",
                location="/body/buffer_limit256k_allow",
                body_file="1m_allow.bin",
                body_size="1 MiB",
                params="limit=256k",
                description=(
                    "1 MiB body buffered allow (256k buffer limit; "
                    "remainder forwarded)"
                ),
            ),
        ]
    )
    if settings.body_16m_requests != 0:
        body_scenarios.append(
            body_scenario(
                name="buffer_16m_allow",
                mode="buffer",
                location="/body/buffer_allow",
                body_file="16m_allow.bin",
                body_size="16 MiB",
                params="limit=16m",
                description=(
                    "16 MiB body buffered allow (16m buffer limit; "
                    "request-count limited)"
                ),
                limit_kind="requests",
                limit=str(settings.body_16m_requests),
                concurrency=settings.body_16m_concurrency,
            )
        )

    ban_scenarios = _ban_scenarios(nginx_base, settings)
    if settings.ban_only:
        scenarios = ban_scenarios
    else:
        scenarios = header_scenarios + ban_scenarios + body_scenarios

    harness.write_json(
        tmp / "scenario-meta.json",
        {
            scenario.name: {
                "description": scenario.description,
                "expected_status": scenario.expected_status,
                "mode": scenario.mode,
                "body": scenario.body_size,
                "params": scenario.params,
                "concurrency": scenario.concurrency,
                "ban_state": (
                    scenario.ban_state.key if scenario.ban_state else None
                ),
            }
            for scenario in scenarios
        },
    )

    current_ban_key = ""
    initial_stats = _bantool_json(
        nginx.container_id,
        ["stats", f"--socket={BAN_CONTAINER_SOCKET}"],
    )
    if not isinstance(initial_stats, dict) or (
        initial_stats.get("manual_count") != 0
        or initial_stats.get("policy_enabled") is not False
        or initial_stats.get("auto_entries") != 0
    ):
        raise PerfFailure(
            f"unexpected initial ban stats: {initial_stats!r}"
        )

    for scenario in scenarios:
        name = scenario.name
        if scenario.ban_state is not None:
            state = scenario.ban_state
            if state.key != current_ban_key:
                stats = _apply_ban_state(nginx.container_id, state)
                harness.log(
                    f"ban state {state.key}: manual={stats.get('manual_count')} "
                    f"policy={stats.get('policy_enabled')} "
                    f"auto_entries={stats.get('auto_entries')}"
                )
                _smoke_request(
                    label=f"ban state {state.key}",
                    url=scenario.url,
                    expected=scenario.expected_status,
                )
                current_ban_key = state.key
        result_path = results_dir / f"{name}.json"
        stderr_path = results_dir / f"{name}.err"
        args: list[object] = [
            loadgen,
            "-name",
            name,
            "-url",
            scenario.url,
            "-method",
            scenario.method,
            "-concurrency",
            scenario.concurrency,
            "-timeout",
            settings.timeout,
            "-max-response-bytes",
            "1048576",
        ]
        if scenario.limit_kind == "duration":
            args.extend(["-duration", scenario.limit])
        else:
            args.extend(["-requests", scenario.limit])
        if scenario.body_file is not None:
            args.extend(["-body-file", scenario.body_file])
        harness.log(
            f"scenario {name}: method={scenario.method} mode={scenario.mode} "
            f"concurrency={scenario.concurrency} "
            f"{scenario.limit_kind}={scenario.limit} "
            f"body={scenario.body_file.name if scenario.body_file else 'none'}"
        )
        if scenario.limit_kind == "duration":
            run_timeout = max(
                120.0,
                (harness.parse_duration_seconds(scenario.limit) or 0) + 60,
            )
        else:
            run_timeout = max(300.0, float(scenario.limit) * 60)
        before_snapshot = nginx.snapshot_rss()
        before_cpu = int(before_snapshot.get("total_cpu_ticks", 0))
        result = harness.run_command(args, timeout=run_timeout)
        after_snapshot = nginx.snapshot_rss()
        result_path.write_text(result.stdout, encoding="utf-8")
        stderr_path.write_text(result.stderr, encoding="utf-8")
        if result.returncode != 0:
            detail = result.stderr.strip()[-600:]
            raise PerfFailure(
                f"load generator failed for scenario {name}"
                + (f": {detail}" if detail else "")
            )
        if not nginx.is_running():
            raise PerfFailure(f"containerized NGINX exited during scenario {name}")
        with order_path.open("a", encoding="utf-8") as handle:
            handle.write(f"{name}\n")
        harness.write_json(rss_dir / f"{name}.json", after_snapshot)
        after_cpu = int(after_snapshot.get("total_cpu_ticks", 0))
        harness.write_json(
            cpu_dir / f"{name}.json",
            {
                "clock_ticks": int(os.sysconf("SC_CLK_TCK")),
                "before_cpu_ticks": before_cpu,
                "after_cpu_ticks": after_cpu,
                "delta_ticks": max(0, after_cpu - before_cpu),
            },
        )
        if (
            scenario.ban_state is not None
            and scenario.ban_state.key == "auto_offense"
        ):
            entries = _bantool_json(
                nginx.container_id,
                [
                    "snapshot",
                    f"--socket={BAN_CONTAINER_SOCKET}",
                    f"--site-id={BAN_SITE_ID}",
                ],
            )
            matched = [
                entry
                for entry in (entries if isinstance(entries, list) else [])
                if isinstance(entry, dict)
                and entry.get("ip") == BAN_MATCH_IP
                and entry.get("scope") == "site"
            ]
            if not matched or int(matched[0].get("offense_count", 0)) <= 0:
                raise PerfFailure(
                    "auto offense scenario did not persist an offense count"
                )
            harness.log(
                f"verified auto-ban offense_count={matched[0]['offense_count']} "
                f"for {name}"
            )

    if current_ban_key and scenarios and any(
        scenario.ban_state is not None for scenario in scenarios
    ):
        _apply_ban_state(
            nginx.container_id,
            BanState("ban_disabled"),
        )
        harness.log("reset ban state to disabled/empty after ban scenarios")


def _run_ban_hot_update(
    *,
    tmp: Path,
    nginx: harness.NginxContainer,
    settings: Settings,
) -> None:
    _, before = nginx.workers_snapshot(settings.nginx_workers)
    before_pids = sorted(int(item["pid"]) for item in before.get("workers", []))
    operations = _bantool_json(
        nginx.container_id,
        [
            "bench-update",
            f"--socket={BAN_CONTAINER_SOCKET}",
            "--manual-counts=1024,4096",
            "--iterations=10",
            "--warmup=1",
            "--policy-iterations=10",
            f"--site-id={BAN_SITE_ID}",
        ],
        timeout=120,
    )
    _, after = nginx.workers_snapshot(settings.nginx_workers)
    after_pids = sorted(int(item["pid"]) for item in after.get("workers", []))
    unchanged = bool(before_pids) and before_pids == after_pids
    harness.write_json(
        tmp / "ban-hot-update.json",
        {
            "operations": operations,
            "workers_before": before_pids,
            "workers_after": after_pids,
            "workers_unchanged": unchanged,
        },
    )
    _apply_ban_state(nginx.container_id, BanState("ban_disabled"))
    if not unchanged:
        raise PerfFailure(
            "ban hot update changed NGINX worker PIDs: "
            f"{before_pids} -> {after_pids}"
        )
    harness.log(
        "measured ban hot-update latency without reload; "
        f"workers unchanged: {before_pids}"
    )


def _run(
    settings: Settings,
    output_path: Path | None,
) -> None:
    rules_path = targets.resolve_rules_file(settings.rules_path)
    with harness.PerfSession(
        "waf-perf-baseline-",
        diagnostic_files=(
            ("loadgen build log", "loadgen-build.log", 80),
            ("upstream build log", "upstream-build.log", 80),
            ("banstate build log", "banstate-build.log", 80),
        ),
    ) as session:
        tmp = session.tmp
        workdir = session.workdir
        assert session.image is not None
        image = session.image.image
        loadgen = harness.build_go_binary(
            tmp, "./loadgen", "waf-loadgen", log_name="loadgen-build.log"
        )
        upstream_bin = harness.build_go_binary(
            tmp,
            "./upstream",
            "perf-upstream",
            log_name="upstream-build.log",
        )
        bantool = harness.build_go_binary(
            tmp,
            "./banstate",
            "waf-bantool",
            log_name="banstate-build.log",
            env={**os.environ, "CGO_ENABLED": "0"},
        )
        pack_check = targets.resolve_pack_check(tmp)
        pack_path, payload_sha, vuln_rules = _build_pack(
            tmp,
            image,
            rules_path,
            workdir,
        )

        harness.log(
            f"measuring pack load time with waf-pack-check ({settings.pack_load_runs} runs)"
        )
        load_result = harness.perf_tool(
            "pack_verify.py",
            "load-timing",
            pack_check,
            pack_path,
            settings.pack_load_runs,
            payload_sha,
            str(vuln_rules),
        )
        (tmp / "pack-load.json").write_text(load_result.stdout, encoding="utf-8")

        bodies_dir = tmp / "bodies"
        bodies_dir.mkdir(parents=True, exist_ok=True)
        harness.perf_tool("gen_bodies.py", bodies_dir, BLOCK_TOKEN)

        nginx_port, upstream_port = harness.allocate_ports(2)
        nginx_base = f"http://127.0.0.1:{nginx_port}"
        upstream_url = f"http://127.0.0.1:{upstream_port}"
        harness.log(
            f"allocated loopback ports: nginx={nginx_port} upstream={upstream_port}"
        )

        session.start_upstream(
            [upstream_bin, "-listen", f"127.0.0.1:{upstream_port}"],
            url=f"{upstream_url}/",
            name="disposable upstream",
        )
        harness.log(f"disposable upstream ready on 127.0.0.1:{upstream_port}")

        http_conf, nginx_conf = render_configs(
            nginx_port=nginx_port,
            upstream_port=upstream_port,
            nginx_workers=settings.nginx_workers,
        )
        (workdir / "http.conf").write_text(http_conf, encoding="utf-8")
        (workdir / "nginx.conf").write_text(nginx_conf, encoding="utf-8")

        nginx = session.start_nginx(ready_url=f"{nginx_base}/__waf/status")
        ban_socket = nginx.runtime_dir / "ban.sock"
        harness.log(
            f"started NGINX container {nginx.name} on 127.0.0.1:{nginx_port} "
            f"(host master PID {nginx.master_pid})"
        )
        harness.wait_for(
            lambda: ban_socket.exists(),
            timeout=10,
            message="ban admin socket",
        )
        container_bantool = nginx.runtime_dir / "bantool"
        shutil.copy2(bantool, container_bantool)
        container_bantool.chmod(0o755)
        _check_workers(
            nginx,
            settings.nginx_workers,
            tmp / "workers-before.json",
        )
        harness.log(
            f"verified {settings.nginx_workers} NGINX workers via /proc"
        )

        harness.fetch_status(
            f"{nginx_base}/__waf/status",
            tmp / "status-before.json",
            timeout=10,
        )
        http_conf_sha = harness.sha256_hex_file(workdir / "http.conf")
        harness.perf_tool(
            "status_check.py",
            "perf-before",
            tmp / "status-before.json",
            payload_sha,
            http_conf_sha,
        )
        harness.log(
            f"verified /__waf/status: pack_id={payload_sha} "
            f"config_sha256=sha256:{http_conf_sha}"
        )

        _smoke_request(
            label="header baseline",
            url=f"{nginx_base}/baseline",
            expected=200,
        )
        _smoke_request(
            label="header WAF allow",
            url=f"{nginx_base}/allow",
            expected=200,
        )
        _smoke_request(
            label="header WAF block",
            url=f"{nginx_base}/block?probe={BLOCK_TOKEN}",
            expected=403,
        )
        _smoke_request(
            label="observe allow",
            url=f"{nginx_base}/observe?probe={OBSERVE_TOKEN}",
            expected=200,
        )
        _smoke_request(
            label="CC allow",
            url=f"{nginx_base}/cc",
            expected=200,
        )
        _smoke_request(
            label="64 KiB header_only body allow",
            url=f"{nginx_base}/body/header_only_allow",
            expected=200,
            method="POST",
            body_path=bodies_dir / "64k_allow.bin",
        )
        _smoke_request(
            label="64 KiB stream body allow",
            url=f"{nginx_base}/body/stream_allow",
            expected=200,
            method="POST",
            body_path=bodies_dir / "64k_allow.bin",
        )
        _smoke_request(
            label="64 KiB stream body block",
            url=f"{nginx_base}/body/stream_block",
            expected=403,
            method="POST",
            body_path=bodies_dir / "64k_block.bin",
        )
        _smoke_request(
            label="1 MiB stream body allow",
            url=f"{nginx_base}/body/stream_allow",
            expected=200,
            method="POST",
            body_path=bodies_dir / "1m_allow.bin",
        )
        _smoke_request(
            label="64 KiB stream 16k-window body allow",
            url=f"{nginx_base}/body/stream_16k_allow",
            expected=200,
            method="POST",
            body_path=bodies_dir / "64k_allow.bin",
        )
        _smoke_request(
            label="1 MiB stream 256k-limit body allow",
            url=f"{nginx_base}/body/stream_limit256k_allow",
            expected=200,
            method="POST",
            body_path=bodies_dir / "1m_allow.bin",
        )
        _smoke_request(
            label="64 KiB buffer body allow",
            url=f"{nginx_base}/body/buffer_allow",
            expected=200,
            method="POST",
            body_path=bodies_dir / "64k_allow.bin",
        )
        _smoke_request(
            label="64 KiB buffer body block",
            url=f"{nginx_base}/body/buffer_block",
            expected=403,
            method="POST",
            body_path=bodies_dir / "64k_block.bin",
        )
        _smoke_request(
            label="1 MiB buffer body allow",
            url=f"{nginx_base}/body/buffer_limit1m_allow",
            expected=200,
            method="POST",
            body_path=bodies_dir / "1m_allow.bin",
        )
        _smoke_request(
            label="1 MiB buffer 256k-limit body allow",
            url=f"{nginx_base}/body/buffer_limit256k_allow",
            expected=200,
            method="POST",
            body_path=bodies_dir / "1m_allow.bin",
        )

        _snapshot_rss(nginx, tmp / "rss" / "initial.json")
        _run_scenarios(
            tmp=tmp,
            loadgen=loadgen,
            bodies_dir=bodies_dir,
            nginx_base=nginx_base,
            nginx=nginx,
            settings=settings,
        )
        _run_ban_hot_update(
            tmp=tmp,
            nginx=nginx,
            settings=settings,
        )
        _snapshot_rss(nginx, tmp / "rss" / "final.json")
        _check_workers(
            nginx,
            settings.nginx_workers,
            tmp / "workers-after.json",
        )

        harness.fetch_status(
            f"{nginx_base}/__waf/status",
            tmp / "status-after.json",
            timeout=10,
        )
        cc_ran = "1" if settings.cc_duration else "0"
        harness.perf_tool(
            "status_check.py",
            "perf-after",
            tmp / "status-after.json",
            payload_sha,
            http_conf_sha,
            cc_ran,
        )

        if not session.stop_upstream():
            raise PerfFailure("disposable upstream did not stop")
        if not session.stop_nginx():
            raise PerfFailure("containerized NGINX did not stop")

        uname = os.uname()
        os_name = f"{uname.sysname} {uname.release} {uname.machine}"
        cpu_count = str(os.cpu_count() or "unknown")
        nginx_version = harness.perf_tool(
            "status_check.py",
            "nginx-version",
            tmp / "status-before.json",
        ).stdout.strip()

        harness.perf_tool(
            "run_meta.py",
            tmp / "run-meta.json",
            settings.duration,
            settings.concurrency,
            settings.nginx_workers,
            settings.timeout,
            settings.pack_load_runs,
            settings.body_16m_requests,
            settings.body_16m_concurrency,
            settings.cc_duration,
            settings.observe_duration,
            "1" if settings.ban_only else "0",
            nginx_version,
            harness.go_version(),
            os_name,
            cpu_count,
        )
        harness.perf_tool("summarize_perf.py", tmp)
        summary_md = (tmp / "summary.md").read_text(encoding="utf-8")

        if output_path is not None:
            source = (
                tmp / "summary.json"
                if output_path.name.endswith(".json")
                else tmp / "summary.md"
            )
            if output_path.parent:
                output_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, output_path)
            harness.log(f"wrote summary to {output_path}")

        sys.stdout.write(summary_md)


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
        output_path = parse_output_path(args.output)
    except UsageError as exc:
        print(f"{SCRIPT}: {exc}", file=sys.stderr)
        return 2
    try:
        ok, reason = harness.docker_available()
        if not ok:
            raise PerfSkip(
                f"Docker is unavailable ({reason}); containerized NGINX "
                "performance benchmark was not run"
            )
        targets.resolve_rules_file(settings.rules_path)
        harness.require_tools(["go", harness.c_compiler()])
        harness.require_proc()
        _run(settings, output_path)
    except PerfSkip as exc:
        print(f"SKIP: {exc}", flush=True)
        if args.require:
            print(
                "FAIL: --require was set and a prerequisite is missing",
                file=sys.stderr,
            )
            return 1
        print("SKIP: performance benchmark was not run", flush=True)
        return 0
    except PerfFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
