#!/usr/bin/env python3
"""Entrypoint for the containerized BlazeHTTP benchmark."""

from __future__ import annotations

from harness.bench_blazehttp import main


if __name__ == "__main__":
    raise SystemExit(main())
