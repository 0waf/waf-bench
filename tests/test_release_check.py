"""Unit tests for release report anomaly checks."""

from __future__ import annotations

import unittest

from harness.release_check import check_summary


def metrics(detection=0.9, fp=0.0, rps=1000.0):
    return {
        "detection": {"status": "measured", "value": detection},
        "false_positive_rate": {"status": "measured", "value": fp},
        "rps": {"status": "measured", "value": rps},
    }


def summary(**overrides):
    base = {
        "status": "complete",
        "complete": True,
        "metrics": {
            "0waf": metrics(),
            "safeline": metrics(),
            "baota-aawaf": metrics(),
            "nginx-modsecurity": metrics(),
        },
    }
    base.update(overrides)
    return base


class ReleaseCheckTests(unittest.TestCase):
    def test_complete_healthy_report_passes(self):
        self.assertEqual(check_summary(summary()), [])

    def test_zero_detection_is_flagged(self):
        doc = summary()
        doc["metrics"]["safeline"] = metrics(detection=0.0)
        issues = check_summary(doc)
        self.assertTrue(any("safeline" in issue and "detection" in issue for issue in issues))

    def test_missing_target_and_invalid_metrics_are_flagged(self):
        doc = summary()
        del doc["metrics"]["baota-aawaf"]
        doc["metrics"]["0waf"] = metrics(rps=0.0)
        doc["metrics"]["nginx-modsecurity"] = metrics(fp=1.5)
        issues = check_summary(doc)
        self.assertTrue(any("baota-aawaf" in issue for issue in issues))
        self.assertTrue(any("0waf" in issue and "rps" in issue for issue in issues))
        self.assertTrue(any("nginx-modsecurity" in issue and "false_positive_rate" in issue for issue in issues))

    def test_incomplete_report_is_flagged(self):
        issues = check_summary(summary(status="partial", complete=False))
        self.assertTrue(any("not complete" in issue for issue in issues))


if __name__ == "__main__":
    unittest.main()
