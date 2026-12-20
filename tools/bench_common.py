#!/usr/bin/env python3
"""Shared helpers for the benchmark helper tools under tools/."""

import hashlib
import json
import os
import sys


def load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path, payload):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def sha256_hex_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_prefixed_file(path):
    return "sha256:" + sha256_hex_file(path)


def usage_error(message):
    print(f"usage error: {message}", file=sys.stderr)
    raise SystemExit(2)


def require_args(args, count, usage):
    if len(args) != count:
        usage_error(f"expected {count} argument(s): {usage}")


def cmd_abspath(args):
    require_args(args, 1, "bench_common.py abspath PATH")
    print(os.path.abspath(args[0]))


def cmd_sha256_file(args):
    require_args(args, 1, "bench_common.py sha256-file PATH")
    print(sha256_hex_file(args[0]))


COMMANDS = {
    "abspath": cmd_abspath,
    "sha256-file": cmd_sha256_file,
}


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in COMMANDS:
        usage_error("expected subcommand: abspath | sha256-file")
    COMMANDS[args[0]](args[1:])


if __name__ == "__main__":
    main()
