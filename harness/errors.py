"""Exception types shared by the benchmark harness."""

from __future__ import annotations


class PerfSkip(Exception):
    """Raised when a benchmark prerequisite is unavailable."""


class PerfFailure(Exception):
    """Raised when a benchmark step fails."""


class UsageError(Exception):
    """Raised for invalid benchmark arguments or settings."""
