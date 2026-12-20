#!/usr/bin/env python3
"""Entrypoint for the containerized synthetic performance benchmark."""

from __future__ import annotations

from harness.bench_performance import main


if __name__ == "__main__":
    raise SystemExit(main())
