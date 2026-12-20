#!/usr/bin/env python3
"""Report validation entrypoint (thin wrapper for tools/validate_report.py)."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.validate_report import main


if __name__ == "__main__":
    raise SystemExit(main())
