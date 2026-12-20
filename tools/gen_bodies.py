#!/usr/bin/env python3
"""Generate deterministic request bodies for the performance benchmark."""

import os
import sys

try:
    from .bench_common import usage_error
except ImportError:
    from bench_common import usage_error

PATTERN = b"waf-perf-benign-body-0123456789abcdef\n"


def make_body(size):
    return bytearray((PATTERN * (size // len(PATTERN) + 1))[:size])


def write_body(outdir, name, data):
    with open(os.path.join(outdir, name), "wb") as handle:
        handle.write(data)


def generate_bodies(outdir, block_token):
    write_body(outdir, "64k_allow.bin", make_body(64 * 1024))

    block_body = make_body(64 * 1024)
    marker = block_token.encode("ascii")
    offset = len(block_body) // 2
    block_body[offset : offset + len(marker)] = marker
    write_body(outdir, "64k_block.bin", block_body)

    write_body(outdir, "1m_allow.bin", make_body(1024 * 1024))
    write_body(outdir, "16m_allow.bin", make_body(16 * 1024 * 1024))


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        usage_error("expected OUTDIR BLOCK_TOKEN")
    generate_bodies(args[0], args[1])


if __name__ == "__main__":
    main()
