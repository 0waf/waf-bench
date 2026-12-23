"""Sanity checks for complete four-target reports before release import."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

REQUIRED_TARGETS = ("0waf", "safeline", "baota-aawaf", "nginx-modsecurity")


def check_summary(summary: Any, *, min_detection: float = 0.01) -> list[str]:
    """Return release-blocking anomalies in a complete report summary."""
    issues: list[str] = []
    if not isinstance(summary, dict):
        return ["summary.json is not a JSON object"]
    if not summary.get("complete") or summary.get("status") != "complete":
        issues.append(
            f"report is not complete (status={summary.get('status')!r}, complete={summary.get('complete')!r})"
        )
    metrics = summary.get("metrics")
    if not isinstance(metrics, dict):
        return issues + ["summary has no metrics object"]
    for target in REQUIRED_TARGETS:
        item = metrics.get(target)
        if not isinstance(item, dict):
            issues.append(f"{target}: missing metrics")
            continue
        detection = item.get("detection")
        if not isinstance(detection, dict) or detection.get("status") != "measured":
            issues.append(f"{target}: detection is not measured")
        else:
            value = detection.get("value")
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                issues.append(f"{target}: detection value is invalid ({value!r})")
            elif value < min_detection:
                issues.append(
                    f"{target}: detection {value:.4f} is below sanity threshold {min_detection:.4f}"
                )
        fp = item.get("false_positive_rate")
        if not isinstance(fp, dict) or fp.get("status") != "measured":
            issues.append(f"{target}: false_positive_rate is not measured")
        else:
            value = fp.get("value")
            if (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or value < 0
                or value > 1
            ):
                issues.append(f"{target}: false_positive_rate is invalid ({value!r})")
        rps = item.get("rps")
        if not isinstance(rps, dict) or rps.get("status") != "measured":
            issues.append(f"{target}: rps is not measured")
        else:
            value = rps.get("value")
            if (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or value <= 0
            ):
                issues.append(f"{target}: rps is invalid ({value!r})")
    return issues


def check_report_file(
    report_dir: Path,
    *,
    min_detection: float = 0.01,
) -> tuple[dict[str, Any], list[str]]:
    """Load summary.json and return (summary, anomalies)."""
    path = report_dir / "summary.json"
    if not path.is_file():
        return {}, [f"summary.json not found: {path}"]
    try:
        summary = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {}, [f"cannot read summary.json: {exc}"]
    return summary, check_summary(summary, min_detection=min_detection)
