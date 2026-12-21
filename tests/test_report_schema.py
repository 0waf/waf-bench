"""Unit tests for the unified report schema, completeness, and site mapping."""

from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from harness import report as report_helpers
from harness.report import (
    collect_environment,
    format_cpu_set,
    format_memory,
    hash_corpus_tree,
    inspect_blazehttp_corpus,
    parse_cpu_set,
    read_cpu_model,
    read_mem_total_kib,
    validate_report_path,
    write_report_bundle,
)
from harness.report_schema import (
    SITE_TARGET_ORDER,
    ReportIncompleteError,
    build_site_entry,
    compute_completeness,
    find_forbidden_urls,
    validate_manifest,
    validate_report_url,
    validate_site_index,
    validate_summary,
)
from harness.synthetic import SCENARIO_NAMES, canonical_json_sha256

REPO_ROOT = Path(__file__).resolve().parents[1]
SHA_A = "sha256:" + "a" * 64
SHA_B = "sha256:" + "b" * 64
SHA_C = "sha256:" + "c" * 64
SHA_D = "sha256:" + "d" * 64
SHA_E = "sha256:" + "e" * 64
SHA_F = "sha256:" + "f" * 64
SHA_G = "sha256:" + "7" * 64
BARE_B = "b" * 64
BARE_C = "c" * 64
BARE_E = "e" * 64
TS = "2026-01-02T03:04:05Z"


def measured(value: object) -> dict[str, object]:
    return {"status": "measured", "value": value}


def latency_metric(value: float = 1.0) -> dict[str, object]:
    return measured(
        {
            "mean": value,
            "p50": value * 0.9,
            "p95": value * 1.4,
            "p99": value * 1.8,
        }
    )


def native_baseline() -> dict[str, object]:
    def scenario(status: str = "200") -> dict[str, object]:
        return {
            "requests_per_sec": 1234.5,
            "elapsed_seconds": 10.0,
            "total_requests": 12345,
            "completed_requests": 12345,
            "error_count": 0,
            "status_counts": {status: 12345},
            "latency_ms": {
                "mean": 1.0,
                "p50": 0.9,
                "p95": 1.4,
                "p99": 1.8,
            },
        }

    return {
        "product": "Nginx",
        "version": "1.30.6",
        "digest": SHA_F,
        "digest_kind": "repo_digest",
        "source": {
            "kind": "docker-image",
            "reference": "nginx:1.30.6",
            "url": None,
            "override": None,
            "latest": False,
            "resolved_at": TS,
        },
        "version_evidence": ["probe:nginx -v=nginx/1.30.6"],
        "worker_processes": 8,
        "observed_worker_processes": 8,
        "metrics": {
            "detection": measured(0.0),
            "false_positive_rate": measured(0.0),
            "accuracy": measured(0.98),
            "rps": measured(1234.5),
            "latency_ms": latency_metric(),
            "rss_kib": measured(4096.0),
        },
        "synthetic": {
            "runId": "test-native-synthetic",
            "date": "2026-01-02",
            "command": "waf-bench native Nginx baseline",
            "concurrency": 64,
            "warmup": "2s",
            "duration": "10s",
            "scenarios": {
                "benign_get": scenario(),
                "attack_get": scenario(),
                "body_4k_allow": scenario(),
                "body_64k_allow": scenario(),
                "body_1m_allow": scenario(),
            },
            "peak_rss_kib": 4096.0,
            "worker_processes": 8,
            "notes": ["test baseline"],
        },
        "raw_results": {
            "blazehttp": "a" * 64,
            "synthetic": "b" * 64,
        },
        "notes": ["test baseline"],
    }


def summary_synthetic() -> dict[str, object]:
    targets = ("0waf", "safeline", "aawaf", "modsecurity")
    result = {
        "requests_per_sec": 1234.5,
        "elapsed_seconds": 10.0,
        "total_requests": 12345,
        "completed_requests": 12345,
        "error_count": 0,
        "status_counts": {"200": 12345},
        "latency_ms": {"mean": 1.0, "p50": 0.9, "p95": 1.4, "p99": 1.8},
    }
    synthetic = {
        "runId": "test-four-target-synthetic",
        "date": "2026-01-02",
        "command": "waf-bench synthetic test",
        "concurrency": 64,
        "warmup": "2s",
        "duration": "10s",
        "environment": {"host": "test-host"},
        "scenarios": {
            scenario: {target: dict(result) for target in targets}
            for scenario in SCENARIO_NAMES
        },
        "peak_rss_kib": {target: 2048.0 for target in targets},
        "worker_processes": {target: 8 for target in targets},
        "rawResults": {target: "c" * 64 for target in targets},
        "notes": ["test"],
    }
    synthetic["sha256"] = canonical_json_sha256(synthetic)
    return synthetic


def make_raw_summary() -> dict[str, object]:
    """Build a synthetic complete report input (test values only)."""

    targets = [
        {
            "name": "0waf",
            "site_target": "0waf",
            "product": "0waf",
            "version": "0.1.0-test",
            "digest": SHA_A,
            "digest_kind": "repo_digest",
            "source": {
                "kind": "docker-image",
                "reference": "example.invalid/0waf:test",
                "url": None,
                "override": None,
                "latest": True,
                "resolved_at": TS,
            },
            "image": {
                "ref": "example.invalid/0waf:test",
                "image_id": SHA_A,
                "digest": SHA_A,
                "repo_digest": SHA_A,
                "digest_kind": "repo_digest",
                "version": "0.1.0-test",
            },
            "images": [
                {
                    "ref": "example.invalid/0waf:test",
                    "image_id": SHA_A,
                    "digest": SHA_A,
                    "version": "0.1.0-test",
                }
            ],
            "resident": {"name": "nginx", "version": "1.2.3-test"},
            "rules": {
                "source": "test-rules",
                "version": "rules-1",
                "sha256": BARE_B,
                "count": 2,
            },
            "version_evidence": ["label:org.opencontainers.image.version=0.1.0-test"],
            "missing_evidence": [],
            "resolved_at": TS,
        },
        {
            "name": "safeline",
            "site_target": "safeline",
            "product": "SafeLine CE",
            "version": "v2.0.0-test",
            "digest": SHA_A,
            "digest_kind": "repo_digest",
            "source": {
                "kind": "official-compose",
                "reference": "https://example.org/compose.yaml",
                "url": "https://example.org/compose.yaml",
                "override": None,
                "latest": True,
                "resolved_at": TS,
                "sha256": BARE_C,
            },
            "images": [
                {
                    "role": "mgt",
                    "ref": "example.invalid/safeline-mgt:test",
                    "version": "v2.0.0-test",
                    "image_id": SHA_A,
                    "digest": SHA_A,
                },
                {
                    "role": "detector",
                    "ref": "example.invalid/safeline-detector:test",
                    "version": "v2.0.0-test",
                    "image_id": SHA_B,
                    "digest": SHA_B,
                },
                {
                    "role": "postgres",
                    "ref": "example.invalid/safeline-postgres:1.0-test",
                    "version": "1.0-test",
                    "image_id": SHA_C,
                    "digest": SHA_C,
                },
                {
                    "role": "tengine",
                    "ref": "example.invalid/safeline-tengine:test",
                    "version": "v2.0.0-test",
                    "image_id": SHA_D,
                    "digest": SHA_D,
                },
                {
                    "role": "luigi",
                    "ref": "example.invalid/safeline-luigi:test",
                    "version": "v2.0.0-test",
                    "image_id": SHA_E,
                    "digest": SHA_E,
                },
                {
                    "role": "fvm",
                    "ref": "example.invalid/safeline-fvm:test",
                    "version": "v2.0.0-test",
                    "image_id": SHA_F,
                    "digest": SHA_F,
                },
                {
                    "role": "chaos",
                    "ref": "example.invalid/safeline-chaos:test",
                    "version": "v2.0.0-test",
                    "image_id": SHA_G,
                    "digest": SHA_G,
                },
            ],
            "image": {
                "role": "mgt",
                "ref": "example.invalid/safeline-mgt:test",
                "version": "v2.0.0-test",
                "image_id": SHA_A,
                "digest": SHA_A,
            },
            "resident": {"name": "safeline-mgt", "version": "v2.0.0-test"},
            "rules": {
                "source": "bundled in safeline-detector component image",
                "version": "v2.0.0-test",
                "sha256": None,
                "bundled": True,
            },
            "version_evidence": ["file:/app/version=v2.0.0-test"],
            "resolved_at": TS,
        },
        {
            "name": "baota-aawaf",
            "site_target": "aawaf",
            "product": "宝塔 aaWAF",
            "version": "7.9-test",
            "digest": SHA_C,
            "digest_kind": "package_sha256",
            "source": {
                "kind": "official-package",
                "reference": "https://example.org/cloudwaf-latest.tar.gz",
                "url": "https://example.org/cloudwaf-latest.tar.gz",
                "resolved_at": TS,
                "sha256": BARE_C,
                "size_bytes": 123,
            },
            "packages": {
                "cloudwaf": {
                    "kind": "official-package",
                    "reference": "https://example.org/cloudwaf-latest.tar.gz",
                    "url": "https://example.org/cloudwaf-latest.tar.gz",
                    "resolved_at": TS,
                    "sha256": BARE_C,
                    "size_bytes": 123,
                },
                "images": {
                    "kind": "official-package",
                    "reference": "https://example.org/images-latest.tar.gz",
                    "url": "https://example.org/images-latest.tar.gz",
                    "resolved_at": TS,
                    "sha256": BARE_E,
                    "size_bytes": 456,
                },
            },
            "version_file": {"path": "console/.ver", "value": "7.9-test"},
            "images": [
                {
                    "role": "openresty",
                    "ref": "btwaf-openresty:latest",
                    "version": "1.0-test",
                    "image_id": SHA_A,
                    "digest": SHA_A,
                    "repo_tags": ["btwaf-openresty:latest"],
                },
                {
                    "role": "mysql",
                    "ref": "btwaf-mysql:latest",
                    "version": None,
                    "image_id": SHA_B,
                    "digest": SHA_B,
                    "repo_tags": ["btwaf-mysql:latest"],
                },
            ],
            "resident": {
                "name": "btwaf-console",
                "version": "7.9-test",
                "engine_version": "5.4-test",
            },
            "rules": {
                "source": "bundled in cloudwaf program package",
                "version": "5.4-test",
                "sha256": None,
                "bundled": True,
            },
            "version_evidence": ["file:console/.ver=7.9-test"],
            "resolved_at": TS,
        },
        {
            "name": "nginx-modsecurity",
            "site_target": "modsecurity",
            "product": "ModSecurity + OWASP CRS",
            "version": "crs-9.9-test",
            "digest": SHA_D,
            "digest_kind": "repo_digest",
            "source": {
                "kind": "docker-image",
                "reference": "example.invalid/modsecurity-crs:test",
                "resolved_at": TS,
            },
            "image": {
                "ref": "example.invalid/modsecurity-crs:test",
                "image_id": SHA_D,
                "digest": SHA_D,
                "version": "crs-9.9-test",
            },
            "resident": {
                "name": "ModSecurity",
                "version": "3.0.99-test",
                "nginx_version": "1.99.0",
            },
            "rules": {
                "source": "OWASP CRS bundled in the official image",
                "version": "crs-9.9-test",
                "sha256": None,
                "count": 10,
                "bundled": True,
            },
            "version_evidence": ["probe:/opt/owasp-crs/crs-setup.conf=crs:crs-9.9-test"],
            "resolved_at": TS,
        },
    ]
    metrics = {}
    for target in ("0waf", "safeline", "baota-aawaf", "nginx-modsecurity"):
        metrics[target] = {
            "detection": measured(0.75),
            "false_positive_rate": measured(0.01),
            "accuracy": measured(0.99),
            "rps": measured(123.45),
            "latency_ms": latency_metric(),
            "rss_kib": measured(4096.0),
        }
    return {
        "schema_version": 1,
        "kind": "waf-bench-report",
        "run_id": "test-run-0001",
        "date": "2026-01-02",
        "generated_at": TS,
        "environment": {
            "host": "test-host",
            "cpu": "Test CPU Model",
            "cpu_count": 4,
            "memory": "16.0 GiB",
            "memory_total_kib": 16777216,
            "kernel": "6.0.0-test",
            "docker": "29.0.0-test",
            "cpuset": "0-3",
            "origin": "unit-test",
            "upstream": "test loopback upstream",
        },
        "targets": targets,
        "ruleset": {
            "source": "test-rules",
            "version": "rules-1",
            "sha256": BARE_B,
            "count": 2,
        },
        "datasets": [
            {
                "name": "BlazeHTTP",
                "id": "blazehttp",
                "version": "v0.3.0",
                "source": "https://example.org/blazehttp",
                "revision": "test-revision",
                "samples": 4,
                "black": 2,
                "white": 2,
                "sha256": BARE_E,
                "hash_kind": "sorted-file-sha256-tree",
                "scopes": {
                    "full": {
                        "samples": 4,
                        "black": 2,
                        "white": 2,
                        "exclusions": [],
                    },
                    "effective": {
                        "samples": 3,
                        "black": 1,
                        "white": 2,
                        "exclusions": ["fixture.black"],
                    },
                },
            }
        ],
        "metrics": metrics,
        "provenance": {
            "tool": "waf-bench",
            "tool_version": "0.1.0-test",
            "command": ["python3", "tools/generate_report.py"],
            "inputs": [
                {"kind": "rules", "path": "rules.json", "sha256": BARE_B},
                {"kind": "corpus", "source": "BlazeHTTP", "sha256": BARE_E},
            ],
            "scenario": {
                "nginx_workers": 8,
                "observed_worker_processes": {
                    "0waf": 8,
                    "safeline": 8,
                    "baota-aawaf": 8,
                    "nginx-modsecurity": 8,
                },
            },
        },
        "hashes": {
            "ruleset": BARE_B,
            "datasets": [{"name": "BlazeHTTP", "sha256": BARE_E}],
            "raw_results": [{"path": "raw/0waf.json", "sha256": "f" * 64}],
        },
    }


def finalized(summary: dict[str, object]) -> dict[str, object]:
    payload = copy.deepcopy(summary)
    completeness = compute_completeness(payload)
    payload["completeness"] = completeness
    payload["complete"] = bool(completeness["complete"])
    payload["status"] = "complete" if payload["complete"] else "partial"
    return payload


class ReportValidationTests(unittest.TestCase):
    def test_valid_complete_summary_and_site_mapping(self) -> None:
        summary = finalized(make_raw_summary())
        result = validate_summary(summary)
        self.assertEqual(result.errors, [])
        self.assertEqual(result.incomplete, [])
        self.assertTrue(result.complete)
        self.assertTrue(result.ok(require_complete=True))

        digest = "1" * 64
        entry = build_site_entry(
            summary,
            digest,
            report_path="reports/test-run-0001/summary.json",
        )
        self.assertEqual(entry["id"], "test-run-0001")
        self.assertEqual(entry["date"], "2026-01-02")
        self.assertEqual(
            entry["reportPath"], "reports/test-run-0001/summary.json"
        )
        self.assertEqual(
            [item["target"] for item in entry["versions"]],
            list(SITE_TARGET_ORDER),
        )
        self.assertEqual(entry["sha256"], digest)
        self.assertEqual(
            set(entry["environment"]),
            {"host", "cpu", "memory", "kernel", "docker", "cpuset"},
        )
        self.assertEqual(entry["ruleset"]["sha256"], BARE_B)
        self.assertEqual(validate_site_index([entry]), [])

    def test_optional_native_nginx_baseline_is_validated_and_mapped(self) -> None:
        raw = make_raw_summary()
        raw["native_nginx"] = native_baseline()
        summary = finalized(raw)
        result = validate_summary(summary)
        self.assertEqual(result.errors, [])
        self.assertTrue(result.complete)
        entry = build_site_entry(
            summary,
            "1" * 64,
            report_path="reports/test-run-0001/summary.json",
        )
        native = entry["nativeNginx"]
        self.assertEqual(native["version"], "1.30.6")
        self.assertEqual(native["workerProcesses"], 8)
        self.assertEqual(
            set(native["synthetic"]["scenarios"]),
            {
                "benign_get",
                "attack_get",
                "body_4k_allow",
                "body_64k_allow",
                "body_1m_allow",
            },
        )
        self.assertEqual(validate_site_index([entry]), [])

        raw["native_nginx"]["observed_worker_processes"] = 7
        bad = finalized(raw)
        bad_result = validate_summary(bad)
        self.assertFalse(bad_result.complete)
        self.assertTrue(
            any(
                "observed_worker_processes must match" in error
                for error in bad_result.errors
            ),
            bad_result.errors,
        )

    def test_synthetic_summary_is_validated_and_mapped_to_site_entry(self) -> None:
        raw = make_raw_summary()
        raw["synthetic"] = summary_synthetic()
        summary = finalized(raw)
        result = validate_summary(summary)
        self.assertEqual(result.errors, [])
        self.assertTrue(result.complete)
        entry = build_site_entry(
            summary,
            "1" * 64,
            report_path="reports/test-run-0001/summary.json",
        )
        self.assertEqual(entry["synthetic"]["sha256"], raw["synthetic"]["sha256"])
        self.assertEqual(entry["metrics"]["0waf"]["rps"]["value"], 123.45)
        self.assertEqual(entry["workerProcesses"], {
            "0waf": 8,
            "safeline": 8,
            "aawaf": 8,
            "modsecurity": 8,
        })
        self.assertEqual(validate_site_index([entry]), [])

        raw["synthetic"]["sha256"] = "0" * 64
        bad = finalized(raw)
        bad_result = validate_summary(bad)
        self.assertFalse(bad_result.complete)
        self.assertTrue(
            any("does not match the canonical" in error for error in bad_result.errors),
            bad_result.errors,
        )

    def test_worker_count_mismatch_blocks_complete_report(self) -> None:
        raw = make_raw_summary()
        raw["provenance"]["scenario"]["observed_worker_processes"]["safeline"] = 7
        summary = finalized(raw)
        result = validate_summary(summary)
        self.assertFalse(result.complete)
        self.assertTrue(
            any("must match nginx_workers" in error for error in result.errors),
            result.errors,
        )

    def test_missing_target_is_not_complete_and_cannot_be_marked_complete(self) -> None:
        raw = make_raw_summary()
        raw["targets"] = [
            target for target in raw["targets"] if target["name"] != "safeline"
        ]
        summary = finalized(raw)
        self.assertFalse(summary["complete"])
        self.assertEqual(summary["status"], "partial")
        result = validate_summary(summary)
        self.assertEqual(result.errors, [])
        self.assertFalse(result.complete)
        self.assertTrue(
            any("safeline" in item for item in result.incomplete), result.incomplete
        )
        with self.assertRaises(ReportIncompleteError):
            build_site_entry(summary, "1" * 64, report_path="reports/x/summary.json")

        claimed = copy.deepcopy(summary)
        claimed["status"] = "complete"
        claimed["complete"] = True
        claimed["completeness"] = dict(claimed["completeness"], complete=True)
        claimed_result = validate_summary(claimed)
        self.assertGreater(len(claimed_result.errors), 0)
        self.assertFalse(claimed_result.complete)
        self.assertTrue(
            any("claims complete" in error for error in claimed_result.errors),
            claimed_result.errors,
        )

    def test_missing_version_and_digest_evidence_are_incomplete(self) -> None:
        raw = make_raw_summary()
        raw["targets"][0]["version"] = None
        raw["targets"][0]["digest"] = None
        raw["targets"][0]["version_evidence"] = []
        summary = finalized(raw)
        result = validate_summary(summary)
        self.assertFalse(result.complete)
        self.assertEqual(result.errors, [])
        self.assertTrue(
            any("targets[0].version is missing" in item for item in result.incomplete),
            result.incomplete,
        )
        self.assertTrue(
            any("targets[0].digest is missing" in item for item in result.incomplete),
            result.incomplete,
        )

    def test_placeholder_and_malformed_values_are_errors(self) -> None:
        raw = make_raw_summary()
        raw["targets"][0]["version"] = "latest"
        raw["targets"][0]["digest"] = "not-a-digest"
        raw["environment"]["docker"] = "unknown"
        raw["ruleset"]["sha256"] = "abc"
        summary = finalized(raw)
        result = validate_summary(summary)
        self.assertFalse(result.complete)
        joined = "\n".join(result.errors)
        self.assertIn("exact version", joined)
        self.assertIn("SHA-256 digest", joined)
        self.assertIn("environment.docker", joined)
        self.assertIn("ruleset.sha256", joined)

    def test_not_run_metric_requires_null_and_blocks_complete(self) -> None:
        raw = make_raw_summary()
        raw["metrics"]["0waf"]["rps"] = {
            "status": "not_run",
            "value": 0,
            "reason": "performance scenario not executed",
        }
        bad = finalized(raw)
        bad_result = validate_summary(bad)
        self.assertFalse(bad_result.complete)
        self.assertTrue(
            any("value must be null" in error for error in bad_result.errors),
            bad_result.errors,
        )

        raw["metrics"]["0waf"]["rps"] = {
            "status": "not_run",
            "value": None,
            "reason": "performance scenario not executed",
        }
        partial = finalized(raw)
        partial_result = validate_summary(partial)
        self.assertEqual(partial_result.errors, [])
        self.assertFalse(partial_result.complete)
        self.assertFalse(partial_result.ok(require_complete=True))
        self.assertTrue(partial_result.ok(require_complete=False))
        self.assertTrue(
            any("metrics.0waf.rps" in item for item in partial_result.incomplete)
        )
        with self.assertRaises(ReportIncompleteError):
            build_site_entry(partial, "1" * 64, report_path="reports/x/summary.json")
        markdown = report_helpers.render_markdown_report(partial)
        self.assertIn("NOT RUN (value=null): performance scenario not executed", markdown)
        self.assertIn("not complete and cannot be imported", markdown)

    def test_measured_metric_rejects_fake_or_invalid_numbers(self) -> None:
        for bad_value in (True, "0.9", float("nan"), float("inf"), -0.1, 1.1):
            raw = make_raw_summary()
            raw["metrics"]["safeline"]["detection"] = measured(bad_value)
            result = validate_summary(finalized(raw))
            self.assertFalse(result.complete, bad_value)
            self.assertGreater(len(result.errors), 0, bad_value)
        raw = make_raw_summary()
        raw["metrics"]["safeline"]["latency_ms"] = measured({"mean": 1.0})
        result = validate_summary(finalized(raw))
        self.assertTrue(any("value.p50" in error for error in result.errors))
        raw = make_raw_summary()
        raw["metrics"]["safeline"]["rps"] = measured(0)
        result = validate_summary(finalized(raw))
        self.assertTrue(any("positive" in error for error in result.errors))

    def test_dataset_scopes_and_hashes_are_required(self) -> None:
        raw = make_raw_summary()
        raw["datasets"][0]["scopes"]["effective"]["samples"] = 99
        result = validate_summary(finalized(raw))
        self.assertFalse(result.complete)
        self.assertTrue(any("effective" in error for error in result.errors))

        raw = make_raw_summary()
        del raw["datasets"][0]["scopes"]["effective"]
        result = validate_summary(finalized(raw))
        self.assertFalse(result.complete)
        self.assertTrue(
            any("effective is missing" in item for item in result.incomplete),
            result.incomplete,
        )

        raw = make_raw_summary()
        raw["datasets"].append(
            {
                "name": "Other",
                "version": "1.0",
                "source": "test",
                "samples": 1,
                "sha256": "1" * 64,
                "scopes": {
                    "full": {"samples": 1, "black": 0, "white": 1},
                    "effective": {"samples": 1, "black": 0, "white": 1},
                },
            }
        )
        raw["datasets"] = [item for item in raw["datasets"] if item["name"] != "BlazeHTTP"]
        result = validate_summary(finalized(raw))
        self.assertTrue(
            any("BlazeHTTP" in item for item in result.incomplete),
            result.incomplete,
        )

    def test_private_repository_urls_are_rejected(self) -> None:
        gh = "github." + "com"
        raw = make_raw_summary()
        private_url = "https://" + gh + "/0waf/" + "lib" + "waf"
        raw["provenance"]["inputs"].append(
            {
                "kind": "doc",
                "path": private_url,
                "sha256": "1" * 64,
            }
        )
        result = validate_summary(finalized(raw))
        self.assertFalse(result.complete)
        self.assertTrue(
            any("private/non-public" in error for error in result.errors),
            result.errors,
        )
        unknown_url = "https://" + gh + "/0waf/nonexistent"
        self.assertIn(
            unknown_url,
            find_forbidden_urls("see " + unknown_url),
        )
        self.assertEqual(
            find_forbidden_urls("see https://" + gh + "/0waf/waf-bench"), []
        )
        private_slug = "waf-rule-" + "manager"
        private_slug_url = "https://" + gh + "/0waf/" + private_slug
        self.assertIn(
            private_slug_url,
            find_forbidden_urls(private_slug_url),
        )

    def test_forbidden_url_normalization_variants(self) -> None:
        gh = "github." + "com"
        raw_gh = "raw." + "githubusercontent." + "com"
        api_gh = "api." + gh
        private_slug = "lib" + "waf"
        unknown_slug = "some-private-" + "repo"
        bypass_cases = (
            "https://" + gh + ":443/0waf/" + private_slug,
            "https://" + gh + "./0waf/" + private_slug,
            "https://" + gh + "/0waf/%6cibwaf",
            "https://" + gh + "/0waf/%77af-bench/%2e%2e/%6cibwaf",
            "https://" + gh + "//0waf//" + private_slug,
            "HTTPS://" + gh.upper() + ":443/0waf/" + unknown_slug,
            "https://www." + gh + "/0waf/" + unknown_slug,
            "https://" + raw_gh + "/0waf/" + unknown_slug + "/main/README.md",
            "https://" + api_gh + "/repos/0waf/" + unknown_slug,
            "https://codeload." + gh + "/0waf/" + private_slug + "/tar.gz",
            "git@" + gh + ":0waf/" + unknown_slug + ".git",
            "https://" + gh + "/0waf/%6cibwaf/%2e%2e/README",
        )
        for candidate in bypass_cases:
            with self.subTest(candidate=candidate):
                self.assertTrue(find_forbidden_urls(candidate))
        allowed_cases = (
            "https://" + gh + "/0waf/waf-bench",
            "https://" + gh + ":443/0waf/0waf.git",
            "https://" + raw_gh + "/0waf/waf-bench/main/file",
            "https://" + api_gh + "/repos/0waf/0waf-site",
            "https://" + gh + "/another-org/" + private_slug,
            "https://example.org/0waf/" + unknown_slug,
        )
        for candidate in allowed_cases:
            with self.subTest(candidate=candidate):
                self.assertEqual(find_forbidden_urls(candidate), [])

    def test_report_url_rejects_non_public_hosts_and_userinfo(self) -> None:
        rejected = (
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/report",
            "https://10.0.0.1/report",
            "https://172.16.0.1/report",
            "https://192.168.1.1/report",
            "https://100.64.0.1/report",
            "https://0.0.0.0/report",
            "https://224.0.0.1/report",
            "https://240.0.0.1/report",
            "https://255.255.255.255/report",
            "https://127.1/report",
            "https://2130706433/report",
            "https://0177.0.0.1/report",
            "https://[::1]/report",
            "https://[::]/report",
            "https://[fc00::1]/report",
            "https://[fe80::1]/report",
            "https://[ff02::1]/report",
            "https://[::ffff:127.0.0.1]/report",
            "https://[::ffff:8.8.8.8]/report",
            "https://localhost./report",
            "https://localhost.localdomain/report",
            "https://app.local./report",
            "https://svc.internal/report",
            "https://user@example.com/report",
            "https://user:pass@example.com/report",
            "https://@example.com/report",
            "http://example.com/report",
            "https://example.com:bad/report",
            "https:///missing-host",
        )
        for candidate in rejected:
            with self.subTest(candidate=candidate):
                self.assertIsNotNone(validate_report_url(candidate), candidate)
        accepted = (
            "https://example.com/report",
            "https://example.com./report",
            "https://8.8.8.8/report",
            "https://[2606:4700:4700::1111]/report",
            "https://github.com/0waf/waf-bench",
        )
        for candidate in accepted:
            with self.subTest(candidate=candidate):
                self.assertIsNone(validate_report_url(candidate), candidate)
        entry = build_site_entry(
            finalized(make_raw_summary()),
            "1" * 64,
            report_path="reports/test-run-0001/summary.json",
        )
        entry["reportUrl"] = "https://169.254.169.254/latest/meta-data/"
        site_errors = validate_site_index([entry])
        self.assertTrue(
            any("reportUrl" in error for error in site_errors), site_errors
        )
        entry["reportUrl"] = "https://example.com/report"
        self.assertEqual(validate_site_index([entry]), [])

    def test_target_evidence_cross_field_invariants(self) -> None:
        raw = make_raw_summary()
        raw["targets"][1]["images"] = [
            item
            for item in raw["targets"][1]["images"]
            if item.get("role") != "tengine"
        ]
        result = validate_summary(finalized(raw))
        self.assertFalse(result.complete)
        self.assertTrue(
            any("required SafeLine component roles" in error for error in result.errors),
            result.errors,
        )

        raw = make_raw_summary()
        safeline = raw["targets"][1]
        safeline["images"].append(
            copy.deepcopy(next(
                item for item in safeline["images"] if item["role"] == "detector"
            ))
        )
        result = validate_summary(finalized(raw))
        self.assertTrue(
            any("duplicate SafeLine role" in error for error in result.errors),
            result.errors,
        )

        raw = make_raw_summary()
        raw["targets"][1]["digest"] = SHA_B
        result = validate_summary(finalized(raw))
        self.assertTrue(
            any("must match" in error and "digest" in error for error in result.errors),
            result.errors,
        )

        raw = make_raw_summary()
        raw["targets"][0]["version"] = "v9.9.9-test"
        result = validate_summary(finalized(raw))
        self.assertTrue(
            any("must match" in error and "version" in error for error in result.errors),
            result.errors,
        )

        raw = make_raw_summary()
        raw["targets"][2]["resident"]["version"] = "8.0-test"
        result = validate_summary(finalized(raw))
        self.assertTrue(
            any("resident.version must match" in error for error in result.errors),
            result.errors,
        )

    def test_synthetic_counts_and_worker_relationships(self) -> None:
        raw = make_raw_summary()
        raw["synthetic"] = summary_synthetic()
        raw["synthetic"]["scenarios"]["benign_get"]["0waf"]["status_counts"] = {
            "200": 1
        }
        result = validate_summary(finalized(raw))
        self.assertTrue(
            any("status_counts must sum to completed_requests" in error for error in result.errors),
            result.errors,
        )

        raw = make_raw_summary()
        raw["synthetic"] = summary_synthetic()
        raw["synthetic"]["worker_processes"]["0waf"] = 7
        raw["synthetic"]["sha256"] = canonical_json_sha256(
            {
                key: value
                for key, value in raw["synthetic"].items()
                if key != "sha256"
            }
        )
        result = validate_summary(finalized(raw))
        self.assertTrue(
            any(
                "synthetic.worker_processes.0waf must match" in error
                for error in result.errors
            ),
            result.errors,
        )

        raw = make_raw_summary()
        raw["native_nginx"] = native_baseline()
        raw["native_nginx"]["synthetic"]["worker_processes"] = 7
        result = validate_summary(finalized(raw))
        self.assertTrue(
            any(
                "native_nginx.synthetic.worker_processes must match" in error
                for error in result.errors
            ),
            result.errors,
        )

    def test_report_markdown_escapes_untrusted_values(self) -> None:
        raw = make_raw_summary()
        payload = (
            "<script>alert('x')</script> "
            "[click](https://evil.example/x) | `code` *bold* _em_ ![](x) "
            "\\tail\n# Injected heading"
        )
        raw["targets"][0]["product"] = payload
        raw["targets"][0]["source"]["reference"] = payload
        raw["provenance"]["tool"] = payload
        raw["datasets"][0]["source"] = payload
        summary = finalized(raw)
        self.assertEqual(validate_summary(summary).errors, [])
        markdown = report_helpers.render_markdown_report(summary)
        self.assertNotIn("<script", markdown)
        self.assertNotIn("[click](", markdown)
        self.assertNotIn("`code`", markdown)
        self.assertNotIn("\n# Injected heading", markdown)
        self.assertIn("&lt;script&gt;", markdown)
        self.assertIn("&#124;", markdown)
        self.assertIn("\\[click\\]", markdown)
        self.assertIn("\\`code\\`", markdown)


class ReportBundleTests(unittest.TestCase):
    def test_write_bundle_and_validate_directory(self) -> None:
        raw = make_raw_summary()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report"
            written = write_report_bundle(raw, output)
            self.assertTrue(written["complete"])
            for name in (
                "summary.json",
                "manifest.json",
                "report.md",
                "site-entry.json",
            ):
                self.assertTrue((output / name).is_file(), name)
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "complete")
            self.assertTrue(summary["complete"])
            self.assertTrue(summary["completeness"]["complete"])
            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(manifest["complete"])
            self.assertEqual(
                manifest["files"]["summary"]["sha256"],
                written["summary_sha256"],
            )
            validation = validate_report_path(output)
            self.assertEqual(validation.errors, [])
            self.assertTrue(validation.complete)
            self.assertTrue(validation.ok(require_complete=True))
            entry = json.loads(
                (output / "site-entry.json").read_text(encoding="utf-8")
            )
            self.assertEqual(len(entry), 1)
            self.assertEqual(validate_site_index(entry), [])
            self.assertEqual(
                entry[0]["sha256"], written["summary_sha256"]
            )
            self.assertEqual(entry[0]["reportPath"], "reports/test-run-0001/summary.json")

            for target in (
                output / "summary.json",
                output / "manifest.json",
            ):
                result = validate_report_path(target)
                self.assertEqual(result.errors, [], target)
                self.assertTrue(result.complete, target)

    def test_bundle_tampering_and_missing_report_are_detected(self) -> None:
        raw = make_raw_summary()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report"
            write_report_bundle(raw, output)
            summary_path = output / "summary.json"
            summary_path.write_text(
                summary_path.read_text(encoding="utf-8") + "\n", encoding="utf-8"
            )
            result = validate_report_path(output)
            self.assertGreater(len(result.errors), 0)
            self.assertTrue(
                any("does not match summary.json" in error for error in result.errors)
                or any("sha256" in error for error in result.errors),
                result.errors,
            )
            (output / "report.md").unlink()
            result = validate_report_path(output)
            self.assertTrue(any("report.md" in error for error in result.errors))

    def test_report_redacts_url_credentials_and_query_secrets(self) -> None:
        raw = make_raw_summary()
        secret = "REPORT_URL_SECRET_123456"
        for target in raw["targets"]:
            if target["name"] == "safeline":
                target["source"]["url"] = (
                    f"https://user:{secret}@example.org/compose.yaml"
                    f"?token={secret}"
                )
                target["source"]["reference"] = target["source"]["url"]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report"
            written = write_report_bundle(raw, output)
            self.assertTrue(written["complete"])
            for name in ("summary.json", "report.md", "site-entry.json"):
                text = (output / name).read_text(encoding="utf-8")
                self.assertNotIn(secret, text, name)
            summary = json.loads(
                (output / "summary.json").read_text(encoding="utf-8")
            )
            safeline = next(
                item for item in summary["targets"] if item["name"] == "safeline"
            )
            self.assertEqual(
                safeline["source"]["url"],
                "https://***@example.org/compose.yaml?[redacted]",
            )
            self.assertEqual(validate_report_path(output).errors, [])

    def test_partial_generation_never_writes_or_keeps_site_entry(self) -> None:
        raw = make_raw_summary()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report"
            write_report_bundle(raw, output)
            self.assertTrue((output / "site-entry.json").is_file())
            partial_input = make_raw_summary()
            partial_input["metrics"]["baota-aawaf"]["rss_kib"] = {
                "status": "not_run",
                "value": None,
                "reason": "RSS not collected",
            }
            written = write_report_bundle(partial_input, output)
            self.assertFalse(written["complete"])
            self.assertIsNone(written["site_entry_path"])
            self.assertFalse((output / "site-entry.json").exists())
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "partial")
            self.assertFalse(summary["complete"])
            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            self.assertFalse(manifest["complete"])
            self.assertNotIn("site_entry", manifest["files"])
            validation = validate_report_path(output)
            self.assertEqual(validation.errors, [])
            self.assertFalse(validation.complete)
            self.assertFalse(validation.ok(require_complete=True))
            self.assertTrue(validation.ok(require_complete=False))

    def test_manifest_requires_consistent_status(self) -> None:
        manifest = {
            "schema_version": 1,
            "kind": "waf-bench-report-manifest",
            "run_id": "test-run-0001",
            "date": "2026-01-02",
            "status": "partial",
            "complete": True,
            "files": {},
        }
        result = validate_manifest(manifest)
        self.assertFalse(result.complete)
        self.assertGreater(len(result.errors), 0)


class ReportCliTests(unittest.TestCase):
    def _run(self, script: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(REPO_ROOT / "tools" / script), *args],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )

    def test_validate_cli_help_and_positive_negative_cases(self) -> None:
        help_result = self._run("validate_report.py", "--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("--allow-incomplete", help_result.stdout)
        self.assertIn("--emit-site-entry", help_result.stdout)
        self.assertIn("--manifest", help_result.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            good = tmp_path / "good"
            write_report_bundle(make_raw_summary(), good)
            positive = self._run("validate_report.py", str(good))
            self.assertEqual(positive.returncode, 0, positive.stderr)
            self.assertIn("VALID: complete", positive.stdout)
            json_result = self._run(
                "validate_report.py", "--format", "json", str(good)
            )
            self.assertEqual(json_result.returncode, 0, json_result.stderr)
            payload = json.loads(json_result.stdout)
            self.assertTrue(payload["complete"])
            self.assertTrue(payload["importable"])
            self.assertEqual(payload["errors"], [])

            emitted = tmp_path / "site.json"
            emit_result = self._run(
                "validate_report.py",
                str(good),
                "--emit-site-entry",
                str(emitted),
            )
            self.assertEqual(emit_result.returncode, 0, emit_result.stderr)
            entries = json.loads(emitted.read_text(encoding="utf-8"))
            self.assertEqual(validate_site_index(entries), [])

            bad = tmp_path / "bad"
            shutil.copytree(good, bad)
            summary = json.loads((bad / "summary.json").read_text(encoding="utf-8"))
            summary["targets"] = summary["targets"][:-1]
            (bad / "summary.json").write_text(
                json.dumps(summary, indent=2) + "\n", encoding="utf-8"
            )
            negative = self._run("validate_report.py", str(bad))
            self.assertNotEqual(negative.returncode, 0)
            self.assertIn("INVALID", negative.stderr)

            partial_input = make_raw_summary()
            partial_input["metrics"]["0waf"]["rps"] = {
                "status": "not_run",
                "value": None,
                "reason": "not executed",
            }
            partial_dir = tmp_path / "partial"
            write_report_bundle(partial_input, partial_dir)
            strict = self._run("validate_report.py", str(partial_dir))
            self.assertEqual(strict.returncode, 1)
            self.assertIn("INCOMPLETE", strict.stderr)
            allowed = self._run(
                "validate_report.py", "--allow-incomplete", str(partial_dir)
            )
            self.assertEqual(allowed.returncode, 0, allowed.stderr)
            self.assertIn("VALID PARTIAL", allowed.stdout)
            refused_emit = self._run(
                "validate_report.py",
                "--allow-incomplete",
                str(partial_dir),
                "--emit-site-entry",
                str(tmp_path / "partial-site.json"),
            )
            self.assertEqual(refused_emit.returncode, 1)
            self.assertFalse((tmp_path / "partial-site.json").exists())

    def test_generate_cli_writes_complete_and_partial_reports(self) -> None:
        help_result = self._run("generate_report.py", "--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            good_input = tmp_path / "good-input.json"
            good_input.write_text(
                json.dumps(make_raw_summary(), indent=2) + "\n",
                encoding="utf-8",
            )
            output = tmp_path / "report"
            result = self._run(
                "generate_report.py",
                "--input",
                str(good_input),
                "--output-dir",
                str(output),
                "--require-complete",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("status: complete", result.stdout)
            self.assertTrue((output / "site-entry.json").is_file())

            partial_input = make_raw_summary()
            partial_input["targets"] = partial_input["targets"][:3]
            partial_file = tmp_path / "partial-input.json"
            partial_file.write_text(
                json.dumps(partial_input, indent=2) + "\n", encoding="utf-8"
            )
            partial_out = tmp_path / "partial-report"
            result = self._run(
                "generate_report.py",
                "--input",
                str(partial_file),
                "--output-dir",
                str(partial_out),
                "--require-complete",
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("status: partial", result.stdout)
            self.assertFalse((partial_out / "site-entry.json").exists())
            summary = json.loads(
                (partial_out / "summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(summary["status"], "partial")
            self.assertFalse(summary["complete"])

    def test_report_markdown_uses_not_run_not_zero(self) -> None:
        raw = make_raw_summary()
        raw["metrics"]["nginx-modsecurity"]["latency_ms"] = {
            "status": "not_run",
            "value": None,
            "reason": "latency not collected",
        }
        summary = finalized(raw)
        markdown = report_helpers.render_markdown_report(summary)
        self.assertIn("NOT RUN (value=null): latency not collected", markdown)
        self.assertIn("| nginx-modsecurity | 75.00% | 1.00% | 99.00% | 123.45 | NOT RUN", markdown)
        self.assertNotRegex(markdown, re.compile(r"NOT RUN \(value=null\)[^\n]*\b0\.00\b"))


class EnvironmentAndCorpusTests(unittest.TestCase):
    def test_cpu_and_memory_parsers(self) -> None:
        self.assertEqual(format_cpu_set([0, 1, 2, 4, 5, 7]), "0-2,4-5,7")
        self.assertEqual(parse_cpu_set("0-2,4,6-7"), [0, 1, 2, 4, 6, 7])
        self.assertEqual(format_memory(16 * 1024 * 1024), "16.0 GiB")
        self.assertIsNone(format_memory(None))
        with tempfile.TemporaryDirectory() as tmp:
            cpuinfo = Path(tmp) / "cpuinfo"
            cpuinfo.write_text("model name : Test CPU 123\n", encoding="utf-8")
            self.assertEqual(read_cpu_model(cpuinfo), "Test CPU 123")
            cpuinfo.write_text(
                "processor : 0\nmodel name : Test CPU 456\n",
                encoding="utf-8",
            )
            self.assertEqual(read_cpu_model(cpuinfo), "Test CPU 456")
            meminfo = Path(tmp) / "meminfo"
            meminfo.write_text("MemTotal:       2097152 kB\n", encoding="utf-8")
            self.assertEqual(read_mem_total_kib(meminfo), 2097152)

    def test_collect_environment_records_required_fields(self) -> None:
        env = collect_environment(
            origin="unit-test-origin",
            upstream="unit-test-upstream",
            docker_version="29.0.0-test",
        )
        self.assertEqual(env["origin"], "unit-test-origin")
        self.assertEqual(env["upstream"], "unit-test-upstream")
        self.assertEqual(env["docker"], "29.0.0-test")
        for key in (
            "host",
            "cpu",
            "memory",
            "kernel",
            "docker",
            "cpuset",
            "origin",
            "upstream",
        ):
            self.assertIn(key, env)

    def test_corpus_tree_hash_and_full_effective_scopes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            (corpus / "nested").mkdir(parents=True)
            (corpus / "a.black").write_text("GET /?id=1 HTTP/1.1\r\n\r\n", encoding="utf-8")
            (corpus / "nested" / "b.black").write_text(
                "GET /?id=2 HTTP/1.1\r\n\r\n", encoding="utf-8"
            )
            (corpus / "c.white").write_text("GET / HTTP/1.1\r\n\r\n", encoding="utf-8")
            tree = hash_corpus_tree(corpus)
            self.assertEqual(tree["samples"], 3)
            self.assertEqual(tree["black"], 2)
            self.assertEqual(tree["white"], 1)
            self.assertRegex(tree["sha256"], r"^[a-f0-9]{64}$")
            dataset = inspect_blazehttp_corpus(
                corpus,
                version="v0.3.0",
                revision="test-revision",
                effective_exclusions=["a.black"],
            )
            self.assertEqual(dataset["samples"], 3)
            self.assertEqual(dataset["scopes"]["full"]["samples"], 3)
            self.assertEqual(dataset["scopes"]["effective"]["samples"], 2)
            self.assertEqual(dataset["scopes"]["effective"]["black"], 1)
            self.assertEqual(dataset["scopes"]["effective"]["white"], 1)
            self.assertEqual(
                dataset["scopes"]["effective"]["exclusions"], ["a.black"]
            )
            with self.assertRaises(ValueError):
                inspect_blazehttp_corpus(
                    corpus,
                    version="v0.3.0",
                    effective_exclusions=["missing.black"],
                )


if __name__ == "__main__":
    unittest.main()
