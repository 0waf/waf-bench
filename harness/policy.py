"""Self-contained policy fixtures for benchmark targets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

BENCH_BODY_WINDOW_BYTES = 65536
BENCH_BODY_OVERLAP_BYTES = 4096
BENCH_BODY_STREAM_LIMIT_BYTES = 16777216


def _body_policy() -> dict[str, Any]:
    return {
        "mode": "stream",
        "window_bytes": BENCH_BODY_WINDOW_BYTES,
        "overlap_bytes": BENCH_BODY_OVERLAP_BYTES,
        "stream_limit": BENCH_BODY_STREAM_LIMIT_BYTES,
        "stream_forward": False,
        "overflow": "block",
    }


def _site_rule(
    rule_id: str,
    literal: str,
    status: int = 403,
    stage: str = "waf_common",
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "literal": literal,
        "status": status,
        "stage": stage,
    }


def _policy_skeleton(
    mode: str,
    *,
    common: bool,
    vuln: bool,
    body: bool = False,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "schema_version": 1,
        "mode": mode,
        "fail_mode": "open",
    }
    if extra:
        policy.update(extra)
    policy["waf"] = {
        "common": {"enabled": common, "block_level": "medium"},
        "vuln": {"enabled": vuln, "rule_overrides": {}},
    }
    if body:
        policy["waf"]["body"] = _body_policy()
    return policy


def _pack_site(
    site_id: str,
    *,
    mode: str = "enforce",
    block_level: str = "medium",
    rules: list[dict[str, Any]] | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "id": site_id,
        "mode": mode,
        "fail_mode": "open",
        "block_level": block_level,
        "rules": list(rules or []),
    }
    if policy is not None:
        value["policy"] = policy
    return value


def bench_policy(
    allow_token: str,
    block_token: str,
    observe_token: str,
) -> dict[str, Any]:
    """Build the four-site performance benchmark policy fixture."""

    def perf_site(
        site_id: str,
        mode: str,
        rule: dict[str, Any],
        *,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return _pack_site(
            site_id,
            mode=mode,
            rules=[rule],
            policy=_policy_skeleton(
                mode,
                common=True,
                vuln=True,
                body=True,
                extra=extra,
            ),
        )

    cc_rule = {
        "id": "perf.cc.ip",
        "path": {"type": "exact", "value": "/cc"},
        "key": "ip",
        "threshold": 1000000,
        "window_seconds": 60,
        "action": "block",
        "status": 429,
        "expires_at": None,
        "enabled": True,
    }
    return {
        "sites": [
            perf_site(
                "site_perf_allow",
                "enforce",
                _site_rule("perf.allow.nonmatching", allow_token),
            ),
            perf_site(
                "site_perf_block",
                "enforce",
                _site_rule("perf.block.literal", block_token),
            ),
            perf_site(
                "site_perf_observe",
                "observe",
                _site_rule("perf.observe.literal", observe_token),
            ),
            perf_site(
                "site_perf_cc",
                "enforce",
                _site_rule("perf.cc.nonmatching", allow_token),
                extra={"cc": {"enabled": True, "rules": [cc_rule]}},
            ),
        ],
    }


def write_bench_policy(
    path: Path,
    allow_token: str,
    block_token: str,
    observe_token: str,
) -> dict[str, Any]:
    payload = bench_policy(allow_token, block_token, observe_token)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload
