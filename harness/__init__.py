"""Python harness and helpers for the waf-bench benchmarks."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
TARGETS_DIR = REPO_ROOT / "targets"
POLICY_FIXTURE = TARGETS_DIR / "0waf" / "fixtures" / "policy.json"

__all__ = [
    "POLICY_FIXTURE",
    "REPO_ROOT",
    "TARGETS_DIR",
    "TOOLS_DIR",
    "log",
]


def log(message: str) -> None:
    print(f"==> {message}", file=sys.stderr, flush=True)
