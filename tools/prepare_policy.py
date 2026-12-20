#!/usr/bin/env python3
"""Prepare the site_waf Pack v2 policy and metadata for BlazeHTTP runs."""

import hashlib
import json
import sys

try:
    from .bench_common import require_args, usage_error
except ImportError:
    from bench_common import require_args, usage_error


def prepare_policy(source_path, dest_path, meta_path, block_level):
    with open(source_path, "rb") as handle:
        source_bytes = handle.read()
    policy = json.loads(source_bytes)
    sites = policy.get("sites")
    if not isinstance(sites, list) or not sites:
        raise SystemExit("policy.json: sites must be a non-empty list")

    site_waf = None
    for index, site in enumerate(sites):
        if not isinstance(site, dict):
            raise SystemExit(f"policy.json: sites[{index}] must be an object")
        site["block_level"] = block_level
        policy_doc = site.get("policy")
        if not isinstance(policy_doc, dict):
            raise SystemExit(f"policy.json: sites[{index}].policy is missing")
        waf = policy_doc.get("waf")
        if not isinstance(waf, dict):
            raise SystemExit(f"policy.json: sites[{index}].policy.waf is missing")
        common = waf.get("common")
        if not isinstance(common, dict):
            raise SystemExit(
                f"policy.json: sites[{index}].policy.waf.common is missing"
            )
        common["block_level"] = block_level
        if site.get("id") == "site_waf":
            site_waf = site

    if site_waf is None:
        raise SystemExit("policy.json: site_waf is missing")
    site_policy = site_waf["policy"]
    waf = site_policy["waf"]
    common = waf["common"]
    vuln = waf.get("vuln", {})
    body = waf.get("body", {})
    checks = [
        (site_waf.get("mode") == "enforce", "site mode must be enforce"),
        (site_policy.get("mode") == "enforce", "policy mode must be enforce"),
        (common.get("enabled") is True, "common detectors must be enabled"),
        (vuln.get("enabled") is True, "vuln rules must be enabled"),
        (body.get("mode") == "stream", "body mode must be stream"),
        (body.get("window_bytes") == 65536, "body window_bytes must be 65536"),
        (body.get("overlap_bytes") == 4096, "body overlap_bytes must be 4096"),
        (body.get("stream_limit") == 16777216, "body stream_limit must be 16777216"),
        (body.get("stream_forward") is False, "body stream_forward must be false"),
        (body.get("overflow") == "block", "body overflow must be block"),
    ]
    for ok, message in checks:
        if not ok:
            raise SystemExit(f"policy.json site_waf: {message}")

    with open(dest_path, "w", encoding="utf-8") as handle:
        json.dump(policy, handle, indent=2)
        handle.write("\n")

    with open(dest_path, "rb") as handle:
        generated_sha = "sha256:" + hashlib.sha256(handle.read()).hexdigest()

    meta = {
        "source_policy": source_path,
        "source_policy_sha256": "sha256:" + hashlib.sha256(source_bytes).hexdigest(),
        "generated_policy_sha256": generated_sha,
        "site_id": "site_waf",
        "mode": site_policy.get("mode"),
        "fail_mode": site_policy.get("fail_mode"),
        "block_level": block_level,
        "common_enabled": common.get("enabled"),
        "common_block_level": common.get("block_level"),
        "vuln_enabled": vuln.get("enabled"),
        "body": body,
        "allowlist_enabled": site_policy.get("allowlist", {}).get("enabled"),
        "http_limits_enabled": site_policy.get("http", {}).get("enabled"),
        "exceptions_enabled": site_policy.get("exceptions", {}).get("enabled"),
        "geo_enabled": site_policy.get("geo", {}).get("enabled"),
        "cc_enabled": site_policy.get("cc", {}).get("enabled"),
    }
    with open(meta_path, "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=2)
        handle.write("\n")


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 4:
        usage_error("expected SOURCE_POLICY DEST_POLICY DEST_META BLOCK_LEVEL")
    prepare_policy(args[0], args[1], args[2], args[3])


if __name__ == "__main__":
    main()
