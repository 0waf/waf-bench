#!/usr/bin/env python3
"""Validate Pack v2 builds and waf-pack-check output for benchmark runs."""

import json
import os
import statistics
import subprocess
import sys
import time

try:
    from .bench_common import (
        load_json,
        require_args,
        sha256_prefixed_file,
        usage_error,
        write_json,
    )
except ImportError:
    from bench_common import (
        load_json,
        require_args,
        sha256_prefixed_file,
        usage_error,
        write_json,
    )


def parse_check_fields(text):
    tokens = text.split()
    fields = {}
    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            fields[key] = value
    return tokens, fields


def validate_pack_build(
    build_path,
    pack_path,
    *,
    size_message="pack size_bytes does not match the generated file",
    sha_message="pack_sha256 does not match the generated file",
    require_build_id=False,
):
    build = load_json(build_path)
    if build.get("format_version") != 2:
        raise SystemExit(f"pack format_version={build.get('format_version')!r}, want 2")
    vuln_rules = build.get("vuln_rules")
    if (
        isinstance(vuln_rules, bool)
        or not isinstance(vuln_rules, int)
        or vuln_rules <= 0
    ):
        raise SystemExit(
            f"pack vuln_rules={vuln_rules!r}, want a positive integer"
        )
    if build.get("size_bytes") != os.path.getsize(pack_path):
        raise SystemExit(size_message)
    if build.get("pack_sha256") != sha256_prefixed_file(pack_path):
        raise SystemExit(sha_message)
    payload_sha = build.get("payload_sha256")
    if not isinstance(payload_sha, str) or not payload_sha.startswith("sha256:"):
        raise SystemExit("pack payload_sha256 is missing or malformed")
    build_id = build.get("build_id")
    if require_build_id and (not isinstance(build_id, str) or not build_id):
        raise SystemExit("pack build_id is missing")
    return build, payload_sha


def build_meta(build_path, pack_path, meta_path):
    build, payload_sha = validate_pack_build(
        build_path,
        pack_path,
        size_message="pack size_bytes does not match generated file",
        sha_message="pack_sha256 does not match generated file",
        require_build_id=True,
    )
    meta = {
        "format_version": build["format_version"],
        "size_bytes": build["size_bytes"],
        "pack_sha256": build["pack_sha256"],
        "payload_sha256": payload_sha,
        "build_id": build["build_id"],
        "vuln_rules": build.get("vuln_rules"),
        "vuln_sites": build.get("vuln_sites"),
        "vuln_overrides": build.get("vuln_overrides"),
    }
    write_json(meta_path, meta)
    return meta


def build_payload(build_path, pack_path):
    _, payload_sha = validate_pack_build(
        build_path,
        pack_path,
        size_message="pack size_bytes does not match the generated file",
        sha_message="pack_sha256 does not match the generated file",
        require_build_id=False,
    )
    return payload_sha


def pack_check_fields(fields, *, include_layout):
    result = {
        "pack_id": fields.get("pack_id"),
        "format": int(fields["format"]),
        "bytes": int(fields["bytes"]) if include_layout else int(fields.get("bytes", "0")),
    }
    if include_layout:
        result["sites"] = int(fields.get("sites", "0"))
        result["sections"] = int(fields.get("sections", "0"))
    result["vuln_rules"] = int(fields["vuln_rules"])
    result["vuln_sites"] = int(fields.get("vuln_sites", "0"))
    result["vuln_overrides"] = int(fields.get("vuln_overrides", "0"))
    result["vectorscan"] = int(fields.get("vectorscan", "0"))
    result["xs_patterns"] = int(fields.get("xs_patterns", "0"))
    if include_layout:
        result["build_id"] = fields.get("build_id")
    return result


def verify_pack_check(check_path, meta_path, out_path):
    with open(check_path, "r", encoding="utf-8") as handle:
        text = handle.read().strip()
    tokens, fields = parse_check_fields(text)
    meta = load_json(meta_path)
    if not tokens or tokens[0] != "ok":
        raise SystemExit(f"waf-pack-check did not report ok: {text!r}")
    if fields.get("format") != "2":
        raise SystemExit(f"waf-pack-check format={fields.get('format')!r}, want 2")
    expected_rules = meta.get("vuln_rules")
    if fields.get("vuln_rules") != str(expected_rules):
        raise SystemExit(
            f"waf-pack-check vuln_rules={fields.get('vuln_rules')!r}, "
            f"want {expected_rules!r}"
        )
    if fields.get("pack_id") != meta["payload_sha256"]:
        raise SystemExit(
            f"waf-pack-check pack_id={fields.get('pack_id')!r}, "
            f"want {meta['payload_sha256']!r}"
        )
    if fields.get("bytes") != str(meta["size_bytes"]):
        raise SystemExit(
            f"waf-pack-check bytes={fields.get('bytes')!r}, want {meta['size_bytes']}"
        )
    result = pack_check_fields(fields, include_layout=True)
    write_json(out_path, result)
    return result


def measure_pack_load(
    pack_check,
    pack_path,
    runs_raw,
    expected_pack_id,
    expected_vuln_rules=None,
):
    runs = int(runs_raw)
    samples = []
    last_stdout = ""
    for _ in range(runs):
        start = time.perf_counter()
        proc = subprocess.run(
            [pack_check, pack_path],
            capture_output=True,
            text=True,
        )
        elapsed = time.perf_counter() - start
        if proc.returncode != 0:
            if proc.stderr:
                sys.stderr.write(proc.stderr)
            raise SystemExit(f"waf-pack-check failed with status {proc.returncode}")
        last_stdout = proc.stdout.strip()
        samples.append(elapsed)

    _, fields = parse_check_fields(last_stdout)
    if fields.get("format") != "2":
        raise SystemExit(f"waf-pack-check format={fields.get('format')!r}, want '2'")
    if expected_vuln_rules not in (None, ""):
        if fields.get("vuln_rules") != str(expected_vuln_rules):
            raise SystemExit(
                f"waf-pack-check vuln_rules={fields.get('vuln_rules')!r}, "
                f"want {expected_vuln_rules!r}"
            )
    else:
        try:
            parsed_rules = int(fields.get("vuln_rules", ""))
        except ValueError:
            parsed_rules = 0
        if parsed_rules <= 0:
            raise SystemExit(
                f"waf-pack-check vuln_rules={fields.get('vuln_rules')!r}, "
                "want a positive integer"
            )
    if fields.get("pack_id") != expected_pack_id:
        raise SystemExit(
            f"waf-pack-check pack_id={fields.get('pack_id')!r}, want {expected_pack_id!r}"
        )

    sorted_samples = sorted(samples)
    return {
        "runs": runs,
        "min_seconds": sorted_samples[0],
        "median_seconds": statistics.median(samples),
        "mean_seconds": statistics.fmean(samples),
        "max_seconds": sorted_samples[-1],
        "samples_seconds": samples,
        "waf_pack_check": pack_check_fields(fields, include_layout=False),
    }


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        usage_error(
            "expected subcommand: build-meta | build-payload | meta-payload | "
            "check-verify | load-timing"
        )
    command = args[0]
    rest = args[1:]
    if command == "build-meta":
        require_args(rest, 3, "pack_verify.py build-meta BUILD_JSON PACK_PATH META_OUT")
        build_meta(rest[0], rest[1], rest[2])
    elif command == "build-payload":
        require_args(rest, 2, "pack_verify.py build-payload BUILD_JSON PACK_PATH")
        print(build_payload(rest[0], rest[1]))
    elif command == "meta-payload":
        require_args(rest, 1, "pack_verify.py meta-payload META_JSON")
        print(load_json(rest[0])["payload_sha256"])
    elif command == "check-verify":
        require_args(
            rest, 3, "pack_verify.py check-verify CHECK_TXT META_JSON OUT_JSON"
        )
        verify_pack_check(rest[0], rest[1], rest[2])
    elif command == "load-timing":
        if len(rest) not in (4, 5):
            usage_error(
                "pack_verify.py load-timing PACK_CHECK PACK_PATH RUNS "
                "EXPECTED_PACK_ID [EXPECTED_VULN_RULES]"
            )
        result = measure_pack_load(
            rest[0],
            rest[1],
            rest[2],
            rest[3],
            rest[4] if len(rest) == 5 else None,
        )
        print(json.dumps(result, indent=2))
    else:
        usage_error(f"unknown subcommand: {command}")


if __name__ == "__main__":
    main()
