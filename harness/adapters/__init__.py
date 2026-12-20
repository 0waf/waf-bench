"""Target adapters for the four waf-bench comparison targets."""

from __future__ import annotations

from .base import (
    SITE_TARGET_ORDER,
    TARGET_ORDER,
    TARGET_TO_SITE,
    ResolveOptions,
    TargetBusyError,
    get_adapter,
    list_targets,
)

__all__ = [
    "SITE_TARGET_ORDER",
    "TARGET_ORDER",
    "TARGET_TO_SITE",
    "ResolveOptions",
    "TargetBusyError",
    "get_adapter",
    "list_targets",
]
