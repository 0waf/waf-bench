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


METRIC_KEYS = (
    ("detection", "detection"),
    ("false_positive_rate", "false_positive_rate"),
    ("rps", "rps"),
)


def compare_with_baseline(
    current: Any,
    baseline: Any,
    *,
    max_deviation: float = 0.35,
) -> list[str]:
    """Return anomalies when a target metric deviates sharply from baseline."""
    issues: list[str] = []
    if not isinstance(current, dict) or not isinstance(baseline, dict):
        return issues
    current_metrics = current.get("metrics") or {}
    baseline_metrics = baseline.get("metrics") or {}
    if not isinstance(current_metrics, dict) or not isinstance(baseline_metrics, dict):
        return issues
    for target in REQUIRED_TARGETS:
        now = current_metrics.get(target) or {}
        prev = baseline_metrics.get(target) or {}
        if not isinstance(now, dict) or not isinstance(prev, dict):
            continue
        for key, label in METRIC_KEYS:
            now_item = now.get(key)
            prev_item = prev.get(key)
            if not isinstance(now_item, dict) or not isinstance(prev_item, dict):
                continue
            value = now_item.get("value")
            base = prev_item.get("value")
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                continue
            if not isinstance(base, (int, float)) or isinstance(base, bool):
                continue
            if key == "false_positive_rate" and base <= 0.005:
                if value > base + 0.02:
                    issues.append(
                        f"{target}: {label} increased {base:.4f} -> {value:.4f} "
                        f"vs baseline (absolute threshold 0.0200)"
                    )
                continue
            if base <= 1e-9:
                continue
            ratio = abs(value - base) / base
            if ratio > max_deviation:
                issues.append(
                    f"{target}: {label} {base:.4f} -> {value:.4f} "
                    f"({ratio * 100:.1f}% deviation > {max_deviation * 100:.1f}%)"
                )
    return issues


def find_previous_summary(
    reports_dir: Path,
    *,
    exclude_dir: Path,
) -> tuple[Path, dict[str, Any]] | None:
    """Return the most recent complete summary.json other than exclude_dir."""
    candidates: list[tuple[str, Path, dict[str, Any]]] = []
    if not reports_dir.is_dir():
        return None
    for summary_path in reports_dir.glob("*/summary.json"):
        if summary_path.parent.resolve() == exclude_dir.resolve():
            continue
        try:
            doc = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(doc, dict) or not doc.get("complete") or doc.get("status") != "complete":
            continue
        date = str(doc.get("date") or doc.get("generated_at") or summary_path.parent.name)
        candidates.append((date, summary_path, doc))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    _, path, doc = candidates[0]
    return path, doc
