#!/usr/bin/env python3
"""Entrypoint for the native Nginx no-WAF performance baseline."""

from __future__ import annotations

from harness.native_nginx import main


if __name__ == "__main__":
    raise SystemExit(main())
