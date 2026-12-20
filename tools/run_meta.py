#!/usr/bin/env python3
"""Write run metadata for the performance benchmark summary."""

import sys

try:
    from .bench_common import usage_error, write_json
except ImportError:
    from bench_common import usage_error, write_json


def build_run_meta(
    duration,
    concurrency,
    nginx_workers,
    timeout,
    pack_load_runs,
    body_16m_requests,
    body_16m_concurrency,
    cc_duration,
    observe_duration,
    ban_only,
    nginx_version,
    go_version,
    os_name,
    cpu_count,
):
    return {
        "settings": {
            "scenario_duration": duration,
            "concurrency": int(concurrency),
            "nginx_workers": int(nginx_workers),
            "request_timeout": timeout,
            "pack_load_runs": int(pack_load_runs),
            "body_16m_requests": (
                int(body_16m_requests) if int(body_16m_requests) > 0 else None
            ),
            "body_16m_concurrency": (
                int(body_16m_concurrency)
                if int(body_16m_requests) > 0
                else None
            ),
            "cc_duration": cc_duration or None,
            "observe_duration": observe_duration or None,
            "ban_only": ban_only == "1",
        },
        "environment": {
            "nginx_version": nginx_version,
            "go_version": go_version,
            "os": os_name,
            "cpu_count": cpu_count,
        },
    }


def write_run_meta(dest, *values):
    write_json(dest, build_run_meta(*values))


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 15:
        usage_error(
            "expected DEST DURATION CONCURRENCY NGINX_WORKERS TIMEOUT "
            "PACK_LOAD_RUNS "
            "BODY_16M_REQUESTS BODY_16M_CONCURRENCY CC_DURATION "
            "OBSERVE_DURATION BAN_ONLY "
            "NGINX_VERSION GO_VERSION OS_NAME CPU_COUNT"
        )
    write_run_meta(args[0], *args[1:])


if __name__ == "__main__":
    main()
