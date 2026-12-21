#!/usr/bin/env python3
"""Shared resolve/prepare/start/stop/cleanup/status CLI for the four targets."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.adapters import (
    TARGET_ORDER,
    ResolveOptions,
    get_adapter,
    list_targets,
)
from harness.errors import PerfFailure, PerfSkip, UsageError

SCRIPT = "targetctl.py"


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer port") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be between 1 and 65535")
    return port


def _add_target_options(
    parser: argparse.ArgumentParser,
    *,
    start: bool = False,
) -> None:
    parser.add_argument("target", choices=TARGET_ORDER)
    parser.add_argument("--image", default="", help="primary image override")
    parser.add_argument("--image-prefix", default="", help="SafeLine IMAGE_PREFIX override")
    parser.add_argument("--image-tag", default="", help="SafeLine IMAGE_TAG override")
    parser.add_argument(
        "--compose-url", default="", help="SafeLine official compose URL override"
    )
    parser.add_argument(
        "--compose-path", default="", help="SafeLine local compose file override"
    )
    parser.add_argument(
        "--compose-sha256",
        default="",
        help="SafeLine compose SHA-256 pin for integrity verification",
    )
    parser.add_argument(
        "--trust-compose",
        action="store_true",
        help=(
            "explicitly trust an unpinned SafeLine compose source; security "
            "policy validation still runs"
        ),
    )
    parser.add_argument(
        "--cloudwaf-url", default="", help="aaWAF program package URL override"
    )
    parser.add_argument(
        "--images-url", default="", help="aaWAF image package URL override"
    )
    parser.add_argument(
        "--cloudwaf-package", default="", help="aaWAF local program package override"
    )
    parser.add_argument(
        "--images-package", default="", help="aaWAF local image package override"
    )
    parser.add_argument(
        "--rules", default="", help="0waf external rules catalog path"
    )
    parser.add_argument(
        "--rules-source", default="", help="human-readable 0waf rules source label"
    )
    parser.add_argument("--cache-dir", default="", help="cache directory")
    parser.add_argument("--state-dir", default="", help="lifecycle state directory")
    parser.add_argument("--runtime-dir", default="", help="target runtime directory")
    parser.add_argument(
        "--target-port", type=_port, default=None, help="target HTTP port"
    )
    parser.add_argument(
        "--upstream-port", type=_port, default=None, help="disposable upstream port"
    )
    parser.add_argument(
        "--ssl-port", type=_port, default=None, help="target HTTPS port"
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="use local images/packages/compose and cache only; no network pulls",
    )
    parser.add_argument(
        "--no-pull",
        action="store_true",
        help="do not pull missing images",
    )
    parser.add_argument(
        "--use-cache",
        action="store_true",
        help="reuse cached compose/packages without refreshing latest",
    )
    parser.add_argument(
        "--require",
        action="store_true",
        help="exit 1 when a prerequisite is unavailable",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print JSON (default for resolve/prepare/start/stop/cleanup)",
    )
    if start:
        parser.add_argument(
            "--pack",
            default="",
            help="0waf ready Pack file for targetctl start",
        )


def _options_from_args(args: argparse.Namespace) -> ResolveOptions:
    local_packages: dict[str, Path] = {}
    if getattr(args, "cloudwaf_package", ""):
        local_packages["cloudwaf"] = Path(args.cloudwaf_package)
    if getattr(args, "images_package", ""):
        local_packages["images"] = Path(args.images_package)
    urls: dict[str, str] = {}
    if getattr(args, "cloudwaf_url", ""):
        urls["cloudwaf"] = args.cloudwaf_url
    if getattr(args, "images_url", ""):
        urls["images"] = args.images_url
    return ResolveOptions(
        env=os.environ,
        cache_dir=Path(args.cache_dir) if getattr(args, "cache_dir", "") else None,
        state_dir=Path(args.state_dir) if getattr(args, "state_dir", "") else None,
        runtime_dir=Path(args.runtime_dir) if getattr(args, "runtime_dir", "") else None,
        offline=bool(getattr(args, "offline", False)),
        pull=not bool(getattr(args, "no_pull", False)),
        use_cache=bool(getattr(args, "use_cache", False)),
        image=getattr(args, "image", ""),
        image_prefix=getattr(args, "image_prefix", ""),
        image_tag=getattr(args, "image_tag", ""),
        compose_url=getattr(args, "compose_url", ""),
        compose_path=(
            Path(args.compose_path) if getattr(args, "compose_path", "") else None
        ),
        compose_sha256=getattr(args, "compose_sha256", ""),
        trust_compose=bool(getattr(args, "trust_compose", False)),
        urls=urls,
        local_packages=local_packages,
        rules_path=Path(args.rules) if getattr(args, "rules", "") else None,
        rules_source=getattr(args, "rules_source", ""),
        target_port=getattr(args, "target_port", None),
        upstream_port=getattr(args, "upstream_port", None),
        ssl_port=getattr(args, "ssl_port", None),
        pack_path=Path(args.pack) if getattr(args, "pack", "") else None,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/targetctl.py",
        description=(
            "Resolve, prepare, start, stop, clean up, and inspect the four "
            "waf-bench targets. Only one target may be active at a time."
        ),
        epilog="""\
Examples:
  python3 scripts/targetctl.py list
  python3 scripts/targetctl.py resolve 0waf
  python3 scripts/targetctl.py prepare baota-aawaf
  python3 scripts/targetctl.py start nginx-modsecurity --target-port 18081 --upstream-port 18082
  python3 scripts/targetctl.py status
  python3 scripts/targetctl.py stop nginx-modsecurity
  python3 scripts/targetctl.py cleanup baota-aawaf

Each target defaults to the latest official image or package. Override with
target-specific flags or environment variables for pinned/offline review.
Live runs require Docker, network access (unless offline overrides are used),
and a self-hosted workstation. Unit tests never invoke this CLI against real
Docker.
""",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    list_parser = sub.add_parser("list", help="list target manifests and site mappings")
    list_parser.add_argument("--json", action="store_true", help="print JSON")

    for name in ("resolve", "prepare"):
        sub_parser = sub.add_parser(
            name, help=f"{name} one target and print resolved evidence"
        )
        _add_target_options(sub_parser)

    start_parser = sub.add_parser(
        "start", help="start one prepared target (single-target lease enforced)"
    )
    _add_target_options(start_parser, start=True)

    for name in ("stop", "cleanup"):
        sub_parser = sub.add_parser(
            name, help=f"{name} one target and release the active-target lease"
        )
        sub_parser.add_argument("target", choices=TARGET_ORDER)
        sub_parser.add_argument("--cache-dir", default="", help="cache directory")
        sub_parser.add_argument("--state-dir", default="", help="lifecycle state directory")
        sub_parser.add_argument("--require", action="store_true")
        sub_parser.add_argument("--json", action="store_true")

    status_parser = sub.add_parser(
        "status", help="show lifecycle and active-target status"
    )
    status_parser.add_argument(
        "target", nargs="?", choices=TARGET_ORDER, default=None
    )
    status_parser.add_argument("--cache-dir", default="", help="cache directory")
    status_parser.add_argument("--state-dir", default="", help="lifecycle state directory")
    status_parser.add_argument(
        "--skip-runtime",
        action="store_true",
        help="report state files only and skip Docker runtime inspection",
    )
    status_parser.add_argument("--json", action="store_true", help="print JSON")
    return parser


def _print_status_text(payload: Any) -> None:
    items = payload if isinstance(payload, list) else [payload]
    for item in items:
        if not isinstance(item, dict):
            print(item)
            continue
        active = item.get("active_target")
        active_text = (
            f"{active.get('target')} (pid {active.get('pid')})"
            if isinstance(active, dict)
            else "none"
        )
        print(
            f"{item.get('target')}: state={item.get('state')} "
            f"active={item.get('is_active')} active_target={active_text}"
        )
        resolution = item.get("resolution")
        if isinstance(resolution, dict):
            print(
                f"  version={resolution.get('version')} "
                f"digest={resolution.get('digest')}"
            )
        runtime = item.get("runtime")
        if isinstance(runtime, dict) and runtime and not runtime.get("skipped"):
            print(f"  runtime={json.dumps(runtime, ensure_ascii=False)}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            targets = list_targets()
            if args.json:
                print(json.dumps(targets, indent=2, ensure_ascii=False))
            else:
                for item in targets:
                    print(
                        f"{item['name']} -> site:{item['site_target']} "
                        f"[{item['status']}] {item['product']}"
                    )
            return 0

        if args.command == "status":
            options = ResolveOptions(
                env=os.environ,
                cache_dir=Path(args.cache_dir) if args.cache_dir else None,
                state_dir=Path(args.state_dir) if args.state_dir else None,
            )
            names = [args.target] if args.target else list(TARGET_ORDER)
            payloads = [
                get_adapter(name).status(
                    options, check_runtime=not args.skip_runtime
                )
                for name in names
            ]
            payload: Any = payloads[0] if args.target else payloads
            if args.json:
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                _print_status_text(payload)
            return 0

        options = _options_from_args(args)
        adapter = get_adapter(args.target)
        if args.command == "resolve":
            print(json.dumps(adapter.resolve(options), indent=2, ensure_ascii=False))
            return 0
        if args.command == "prepare":
            print(json.dumps(adapter.prepare(options), indent=2, ensure_ascii=False))
            return 0
        if args.command == "start":
            print(json.dumps(adapter.start(options), indent=2, ensure_ascii=False))
            return 0
        if args.command == "stop":
            print(json.dumps(adapter.stop(options), indent=2, ensure_ascii=False))
            return 0
        if args.command == "cleanup":
            print(json.dumps(adapter.cleanup(options), indent=2, ensure_ascii=False))
            return 0
        raise UsageError(f"unsupported command: {args.command}")
    except UsageError as exc:
        print(f"{SCRIPT}: {exc}", file=sys.stderr)
        return 2
    except PerfSkip as exc:
        print(f"SKIP: {exc}")
        if getattr(args, "require", False):
            print("FAIL: --require was set and a prerequisite is missing", file=sys.stderr)
            return 1
        return 0
    except PerfFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
