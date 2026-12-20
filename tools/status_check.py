#!/usr/bin/env python3
"""Validate /__waf/status snapshots for the benchmark scripts."""

import sys

try:
    from .bench_common import load_json, require_args, usage_error
except ImportError:
    from bench_common import load_json, require_args, usage_error


def check_blazehttp_before(status, expected_pack_id, expected_config_hex):
    checks = [
        (status.get("schema_version") == 1, "schema_version != 1"),
        (status.get("pack_format") == 2, "pack_format != 2"),
        (status.get("pack_id") == expected_pack_id, "pack_id mismatch"),
        (
            status.get("config_sha256") == "sha256:" + expected_config_hex,
            "config_sha256 mismatch",
        ),
        (status.get("mode") == "enforce", "mode != enforce"),
        (status.get("common_enabled") is True, "common_enabled != true"),
        (status.get("vuln_enabled") is True, "vuln_enabled != true"),
        (status.get("body_mode") == "stream", "body_mode != stream"),
        (status.get("body_window_bytes") == 65536, "body_window_bytes != 65536"),
        (status.get("body_overlap_bytes") == 4096, "body_overlap_bytes != 4096"),
        (
            status.get("body_stream_limit_bytes") == 16777216,
            "body_stream_limit_bytes != 16777216",
        ),
        (status.get("stream_forward") is False, "stream_forward != false"),
        (
            isinstance(status.get("nginx_version"), str)
            and bool(status["nginx_version"]),
            "nginx_version missing",
        ),
    ]
    for ok, message in checks:
        if not ok:
            raise SystemExit(message)


def check_blazehttp_after(status, meta, expected_config_hex):
    checks = [
        (status.get("pack_id") == meta["payload_sha256"], "pack_id changed"),
        (status.get("pack_format") == 2, "pack_format changed"),
        (
            status.get("config_sha256") == "sha256:" + expected_config_hex,
            "config_sha256 changed",
        ),
        (status.get("mode") == "enforce", "mode changed"),
        (
            status.get("common_enabled") is True
            and status.get("vuln_enabled") is True,
            "site detector flags changed",
        ),
        (status.get("body_mode") == "stream", "body_mode changed"),
        (status.get("body_window_bytes") == 65536, "body_window_bytes changed"),
        (status.get("body_overlap_bytes") == 4096, "body_overlap_bytes changed"),
        (
            status.get("body_stream_limit_bytes") == 16777216,
            "body_stream_limit_bytes changed",
        ),
        (status.get("stream_forward") is False, "stream_forward changed"),
    ]
    for ok, message in checks:
        if not ok:
            raise SystemExit(message)


def check_perf_before(status, expected_pack_id, expected_config_hex):
    if status.get("schema_version") != 1:
        raise AssertionError(status)
    if status.get("pack_format") != 2:
        raise AssertionError(status)
    if status.get("pack_id") != expected_pack_id:
        raise AssertionError((status.get("pack_id"), expected_pack_id))
    if status.get("config_sha256") != "sha256:" + expected_config_hex:
        raise AssertionError((status.get("config_sha256"), expected_config_hex))
    if status.get("cc_zone_configured") is not True:
        raise AssertionError(status)
    if status.get("body_mode") != "stream":
        raise AssertionError(status)
    if status.get("body_window_bytes") != 65536:
        raise AssertionError(status)
    if status.get("body_overlap_bytes") != 4096:
        raise AssertionError(status)
    if status.get("body_stream_limit_bytes") != 16777216:
        raise AssertionError(status)
    if status.get("stream_forward") is not False:
        raise AssertionError(status)
    if status.get("ban_zone_configured") is not True:
        raise AssertionError(status)
    if status.get("ban_zone_name") != "waf_ban":
        raise AssertionError(status)
    if int(status.get("ban_manual_rule_count", -1)) != 0:
        raise AssertionError(status)
    if status.get("ban_policy_enabled") is not False:
        raise AssertionError(status)
    if int(status.get("ban_zone_entries", -1)) != 0:
        raise AssertionError(status)
    if int(status.get("ban_zone_full_total", -1)) != 0:
        raise AssertionError(status)


def check_perf_after(status, expected_pack_id, expected_config_hex, cc_ran):
    if status.get("schema_version") != 1:
        raise AssertionError(status)
    if status.get("pack_format") != 2:
        raise AssertionError(status)
    if status.get("pack_id") != expected_pack_id:
        raise AssertionError(status)
    if status.get("config_sha256") != "sha256:" + expected_config_hex:
        raise AssertionError(status)
    if status.get("cc_zone_configured") is not True:
        raise AssertionError(status)
    if status.get("geoip_configured") is not False:
        raise AssertionError(status)
    if status.get("event_socket_configured") is not False:
        raise AssertionError(status)
    if status.get("ban_zone_configured") is not True:
        raise AssertionError(status)
    if int(status.get("ban_manual_rule_count", -1)) != 0:
        raise AssertionError(status)
    if status.get("ban_policy_enabled") is not False:
        raise AssertionError(status)
    if int(status.get("ban_zone_entries", -1)) != 0:
        raise AssertionError(status)
    if int(status.get("ban_zone_full_total", -1)) != 0:
        raise AssertionError(status)
    if cc_ran == "1":
        if int(status.get("cc_zone_entries", 0)) < 1:
            raise AssertionError(status)
        if int(status.get("cc_shm_full_total", 0)) != 0:
            raise AssertionError(status)


def print_nginx_version(status_path):
    status = load_json(status_path)
    print(status.get("nginx_version", "unknown"))


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        usage_error(
            "expected subcommand: blazehttp-before | blazehttp-after | "
            "perf-before | perf-after | nginx-version"
        )
    command = args[0]
    rest = args[1:]
    if command == "blazehttp-before":
        require_args(
            rest,
            3,
            "status_check.py blazehttp-before STATUS_JSON PACK_ID CONFIG_HEX",
        )
        check_blazehttp_before(load_json(rest[0]), rest[1], rest[2])
    elif command == "blazehttp-after":
        require_args(
            rest,
            3,
            "status_check.py blazehttp-after STATUS_JSON META_JSON CONFIG_HEX",
        )
        check_blazehttp_after(
            load_json(rest[0]), load_json(rest[1]), rest[2]
        )
    elif command == "perf-before":
        require_args(
            rest,
            3,
            "status_check.py perf-before STATUS_JSON PACK_ID CONFIG_HEX",
        )
        check_perf_before(load_json(rest[0]), rest[1], rest[2])
    elif command == "perf-after":
        require_args(
            rest,
            4,
            "status_check.py perf-after STATUS_JSON PACK_ID CONFIG_HEX CC_RAN",
        )
        check_perf_after(load_json(rest[0]), rest[1], rest[2], rest[3])
    elif command == "nginx-version":
        require_args(rest, 1, "status_check.py nginx-version STATUS_JSON")
        print_nginx_version(rest[0])
    else:
        usage_error(f"unknown subcommand: {command}")


if __name__ == "__main__":
    main()
