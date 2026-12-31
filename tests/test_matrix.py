"""Tests for the unified six-target, five-workload matrix runner."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from harness import matrix
from harness.cpu_pinning import CpuPartition
from harness.errors import PerfFailure, UsageError
from harness.report_schema import REQUIRED_METRICS
from harness.suite import SuiteContext
from harness.synthetic import SCENARIO_NAMES

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


def measured(value: object) -> dict[str, object]:
    return {"status": "measured", "value": value}


def sample_metrics(
    rps: float = 1000.0,
    *,
    scenario: str = "WCP full-corpus keep-alive replay",
) -> dict[str, object]:
    latency = {
        "mean": 1.0,
        "p50": 0.9,
        "p95": 1.5,
        "p99": 2.0,
    }
    return {
        "detection": {
            **measured(0.75),
            "scope": "full",
            "basis": "conservative",
        },
        "false_positive_rate": {
            **measured(0.01),
            "scope": "full",
            "basis": "conservative",
        },
        "accuracy": {
            **measured(0.95),
            "scope": "full",
            "basis": "conservative",
        },
        "rps": {**measured(rps), "scenario": scenario},
        "latency_ms": {**measured(latency), "scenario": scenario},
        "rss_kib": {
            **measured(1024.0),
            "containers": ["waf-test"],
        },
    }


def sample_scenario_result(status: str = "200") -> dict[str, object]:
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


def make_corpus(tmp: Path) -> dict[str, matrix.DatasetInput]:
    blaze_dir = tmp / "blazehttp" / "testcases"
    sample_dir = blaze_dir / "aa" / "bb"
    sample_dir.mkdir(parents=True)
    (sample_dir / "sample.black").write_bytes(
        b"GET /?id=1%20OR%201=1 HTTP/1.1\r\nHost: test\r\n\r\n"
    )
    (sample_dir / "sample.white").write_bytes(
        b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"
    )
    blaze_meta = matrix._blazehttp_metadata(blaze_dir, env={})
    inputs: dict[str, matrix.DatasetInput] = {
        "blazehttp": matrix.DatasetInput(
            "blazehttp", blaze_dir, "blazehttp", blaze_meta
        )
    }
    for dataset_id, name, digest in (
        ("wcp", "WCP", "1" * 64),
        ("secvec", "SecVec wild payload", "2" * 64),
        ("gotestwaf", "GoTestWAF", "3" * 64),
    ):
        metadata = {
            "id": dataset_id,
            "name": name,
            "version": "test-v1",
            "source": "https://example.invalid/dataset",
            "revision": "test",
            "sha256": digest,
            "samples": 2,
            "black": 1,
            "white": 1,
            "projection": None,
        }
        inputs[dataset_id] = matrix.DatasetInput(
            dataset_id,
            tmp / f"{dataset_id}.wbcorpus",
            "wbcorpus",
            metadata,
        )
    return inputs


def make_resolution(
    runner_id: str,
    *,
    digest: str = "sha256:" + "d" * 64,
) -> dict[str, object]:
    site_id = matrix.RUNNER_TO_SITE[runner_id]
    resolution: dict[str, object] = {
        "name": runner_id,
        "site_target": site_id,
        "product": matrix.TARGET_PRODUCTS[runner_id],
        "version": "1.0.0-test",
        "digest": digest,
        "digest_kind": "repo_digest",
        "source": {
            "kind": "test",
            "reference": f"example.invalid/{runner_id}:test",
        },
        "image": {
            "ref": f"example.invalid/{runner_id}:test",
            "digest": digest,
        },
        "images": [
            {
                "ref": f"example.invalid/{runner_id}:test",
                "digest": digest,
            }
        ],
        "resident": {"name": runner_id, "version": "1.0.0-test"},
        "rules": {},
        "version_evidence": ["test"],
        "missing_evidence": [],
    }
    if runner_id == "0waf":
        resolution["rules"] = {
            "source": "test rules",
            "version": f"sha256:{SHA_B}",
            "sha256": SHA_B,
            "count": 1,
        }
    if runner_id == "secvec":
        resolution["process"] = {
            "model": "single-go-process",
            "runtime": "go",
            "gomaxprocs": 12,
        }
        resolution["detection"] = {
            "limits": {
                "max_regions": 8192,
                "max_payload_bytes": 128 << 10,
                "max_decode_bytes": 128 << 10,
                "min_k": 2,
                "max_k": 32,
            },
            "oversized_field_behavior": "omitted and marked Review/Incomplete",
            "scenarios": {
                "body_1m_allow": {
                    "inspection": "incomplete",
                    "reason": "payload_limit",
                    "note": "1 MiB field exceeds the 128 KiB default budget",
                }
            },
            "notes": [
                "SecVec v0.4.2 admits at most 128 KiB of field payload by default."
            ],
        }
    return resolution


def make_target_results(
    out_dir: Path,
    *,
    scenario: str = "WCP full-corpus keep-alive replay",
) -> dict[str, dict[str, object]]:
    results: dict[str, dict[str, object]] = {}
    for index, (runner_id, site_id, _) in enumerate(matrix.MATRIX_TARGETS):
        datasets: dict[str, dict[str, object]] = {}
        for dataset_index, dataset_id in enumerate(matrix.REPLAY_DATASETS):
            raw_path = out_dir / "raw" / f"{site_id}-{dataset_id}.json"
            raw_path.parent.mkdir(parents=True, exist_ok=True)
            raw_bytes = json.dumps(
                {"target": site_id, "dataset": dataset_id}
            ).encode("utf-8")
            raw_path.write_bytes(raw_bytes)
            corpus = {
                "total": 2,
                "selected": 2,
                "selected_black": 1,
                "selected_white": 1,
                "selection": "all",
                "format": (
                    "raw-files"
                    if dataset_id == "blazehttp"
                    else "wbcorpus"
                ),
            }
            datasets[dataset_id] = {
                "metrics": sample_metrics(
                    1000.0 + index * 10 + dataset_index,
                    scenario=scenario,
                ),
                "raw_summary": {"corpus": corpus},
                "raw_sha256": matrix.sha256_bytes(raw_bytes),
                "raw_path": raw_path,
                "corpus": corpus,
                "effective_exclusions": (),
                "reused": False,
            }
        synthetic_path = out_dir / "raw" / f"{site_id}-synthetic.json"
        synthetic_bytes = json.dumps({"target": site_id}).encode("utf-8")
        synthetic_path.write_bytes(synthetic_bytes)
        synthetic = {
            "scenarios": {
                name: sample_scenario_result() for name in SCENARIO_NAMES
            },
            "peak_rss_kib": 1024.0,
            "raw_sha256": matrix.sha256_bytes(synthetic_bytes),
            "raw_path": synthetic_path,
            "reused": False,
        }
        if runner_id != "secvec":
            synthetic["worker_processes"] = 12
        results[runner_id] = {
            "runner_id": runner_id,
            "site_id": site_id,
            "resolution": make_resolution(runner_id),
            "worker_processes": 12 if runner_id != "secvec" else None,
            "datasets": datasets,
            "synthetic": synthetic,
            "pin_evidence": {
                "enabled": True,
                "check_count": 1,
                "verified_phases": ["before:wcp"],
                "latest": {},
            },
            "reused": False,
            "cache_key": None,
        }
    return results


def make_settings(
    out_dir: Path,
    cache_dir: Path,
    *,
    inputs: dict[str, matrix.DatasetInput],
) -> matrix.MatrixSettings:
    targets = tuple(item[0] for item in matrix.MATRIX_TARGETS)
    return matrix.MatrixSettings(
        targets=targets,
        datasets=matrix.ALL_DATASETS,
        blazehttp_corpus=inputs["blazehttp"].path,
        corpora={
            name: inputs[name].path for name in matrix.EXTERNAL_DATASETS
        },
        output_dir=out_dir,
        run_id="matrix-test",
        pin_cores=None,
        cpu_partition=None,
        reuse_cache=True,
        cache_dir=cache_dir,
        rules_source="test rules",
        env={},
    )


class MatrixParsingTests(unittest.TestCase):
    def test_parse_all_targets_and_datasets(self) -> None:
        self.assertEqual(
            matrix._parse_targets("all"),
            (
                "0waf",
                "secvec",
                "safeline",
                "baota-aawaf",
                "nginx-modsecurity",
                "nginx",
            ),
        )
        self.assertEqual(
            matrix._parse_datasets("all"),
            ("blazehttp", "wcp", "secvec", "gotestwaf", "synthetic"),
        )

    def test_parse_target_aliases_deduplicates(self) -> None:
        self.assertEqual(
            matrix._parse_targets("aawaf,baota-aawaf,modsecurity,nginx"),
            ("baota-aawaf", "nginx-modsecurity", "nginx"),
        )
        with self.assertRaises(UsageError):
            matrix._parse_targets("0waf,unknown")
        with self.assertRaises(UsageError):
            matrix._parse_datasets("wcp,unknown")

    def test_scenario_labels_use_base_names(self) -> None:
        self.assertEqual(
            matrix._scenario_label_for("blazehttp"),
            ("BlazeHTTP", "BlazeHTTP"),
        )
        self.assertEqual(
            matrix._scenario_label_for("secvec"),
            ("SecVec wild payload", "SecVec wild payload"),
        )
        label, _ = matrix._scenario_label_for("wcp")
        self.assertNotIn("full-corpus", label)
        self.assertEqual(
            matrix._normalized_metrics(
                sample_metrics(
                    scenario=(
                        "WCP full-corpus keep-alive replay "
                        "full-corpus keep-alive replay"
                    )
                ),
                dataset_id="wcp",
                corpus={"selection": "all"},
                limit=None,
            )["rps"]["scenario"],
            "WCP full-corpus keep-alive replay",
        )


class MatrixSettingsTests(unittest.TestCase):
    def test_normalize_settings_maps_site_names_and_modsecurity_limit(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = matrix.normalize_settings(
                matrix.MatrixSettings(
                    targets=("aawaf", "modsecurity"),
                    datasets=("synthetic",),
                    output_dir=root / "out",
                    cache_dir=root / "cache",
                    pin_cores=None,
                    env={},
                )
            )
        self.assertEqual(
            settings.targets, ("baota-aawaf", "nginx-modsecurity")
        )
        self.assertEqual(settings.datasets, ("synthetic",))
        self.assertEqual(
            settings.env["WAF_BENCH_MODSECURITY_REQ_BODY_NOFILES_LIMIT"],
            "2097152",
        )

    def test_normalize_settings_requires_rules_for_0waf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(UsageError):
                matrix.normalize_settings(
                    matrix.MatrixSettings(
                        targets=("0waf",),
                        datasets=("synthetic",),
                        output_dir=root / "out",
                        cache_dir=root / "cache",
                        pin_cores=None,
                        env={},
                    )
                )

    def test_normalize_settings_allows_existing_output_only_for_resume(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "out"
            output.mkdir()
            (output / "partial").write_text("partial\n", encoding="utf-8")
            base = matrix.MatrixSettings(
                targets=("nginx",),
                datasets=("synthetic",),
                output_dir=output,
                cache_dir=root / "cache",
                pin_cores=None,
                env={},
            )
            with self.assertRaises(UsageError):
                matrix.normalize_settings(base)
            resumed = matrix.normalize_settings(
                replace(base, resume_run=True)
            )
            self.assertTrue(resumed.resume_run)


class MatrixFingerprintTests(unittest.TestCase):
    def _fixture(self) -> tuple[
        matrix.ResolvedTarget,
        matrix.MatrixSettings,
        dict[str, matrix.DatasetInput],
        SuiteContext,
        dict[str, object],
    ]:
        resolved = matrix.ResolvedTarget(
            "secvec",
            "secvec",
            {
                "name": "secvec",
                "version": "v1.0.0",
                "digest": "sha256:" + "a" * 64,
                "source": {
                    "kind": "go-module",
                    "resolved_at": "2026-01-01T00:00:00Z",
                },
            },
        )
        settings = matrix.MatrixSettings(
            targets=("secvec",),
            datasets=("wcp", "synthetic"),
            output_dir=Path("/tmp/matrix-fp"),
            pin_cores=None,
            cpu_partition=None,
            env={},
        )
        inputs = {
            "wcp": matrix.DatasetInput(
                "wcp",
                Path("/tmp/wcp.wbcorpus"),
                "wbcorpus",
                {
                    "version": "wcp-v1",
                    "sha256": SHA_A,
                    "pack_sha256": SHA_B,
                    "samples": 2,
                    "black": 1,
                    "white": 1,
                    "revision": "rev1",
                    "projection": None,
                },
            )
        }
        context = SuiteContext(
            work_dir=Path("/tmp/work"),
            raw_dir=Path("/tmp/raw"),
            replay_bin=Path("/tmp/replay"),
            upstream_bin=Path("/tmp/upstream"),
            replay_sha256="1" * 64,
            upstream_sha256="2" * 64,
        )
        environment = {
            "host": "test-host",
            "cpu": "test-cpu",
            "cpu_count": 24,
            "memory_total_kib": 1024,
            "kernel": "test-kernel",
            "docker": "test-docker",
            "architecture": "x86_64",
            "cpuset": "0-23",
        }
        return resolved, settings, inputs, context, environment

    def test_fingerprint_is_stable_and_version_sensitive(self) -> None:
        resolved, settings, inputs, context, environment = self._fixture()
        baseline = matrix.target_cache_fingerprint(
            resolved,
            settings,
            inputs=inputs,
            context=context,
            environment=environment,
        )
        same = matrix.target_cache_fingerprint(
            matrix.ResolvedTarget(
                "secvec",
                "secvec",
                {
                    "name": "secvec",
                    "version": "v1.0.0",
                    "digest": "sha256:" + "a" * 64,
                    "source": {
                        "kind": "go-module",
                        "resolved_at": "2026-12-31T00:00:00Z",
                    },
                },
            ),
            settings,
            inputs=inputs,
            context=context,
            environment=environment,
        )
        self.assertEqual(
            matrix._cache_key(baseline), matrix._cache_key(same)
        )
        upgraded = matrix.ResolvedTarget(
            "secvec",
            "secvec",
            {
                "name": "secvec",
                "version": "v1.0.1",
                "digest": "sha256:" + "b" * 64,
                "source": {
                    "kind": "go-module",
                    "resolved_at": "2026-01-01T00:00:00Z",
                },
            },
        )
        self.assertNotEqual(
            matrix._cache_key(baseline),
            matrix._cache_key(
                matrix.target_cache_fingerprint(
                    upgraded,
                    settings,
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            ),
        )

    def test_fingerprint_covers_dataset_tools_environment_and_cpus(self) -> None:
        resolved, settings, inputs, context, environment = self._fixture()
        base = matrix._cache_key(
            matrix.target_cache_fingerprint(
                resolved,
                settings,
                inputs=inputs,
                context=context,
                environment=environment,
            )
        )
        changed_inputs = dict(inputs)
        changed_inputs["wcp"] = replace(
            inputs["wcp"],
            metadata={**inputs["wcp"].metadata, "sha256": SHA_C},
        )
        self.assertNotEqual(
            base,
            matrix._cache_key(
                matrix.target_cache_fingerprint(
                    resolved,
                    settings,
                    inputs=changed_inputs,
                    context=context,
                    environment=environment,
                )
            ),
        )
        self.assertNotEqual(
            base,
            matrix._cache_key(
                matrix.target_cache_fingerprint(
                    resolved,
                    settings,
                    inputs=inputs,
                    context=replace(
                        context, replay_sha256="9" * 64
                    ),
                    environment=environment,
                )
            ),
        )
        self.assertNotEqual(
            base,
            matrix._cache_key(
                matrix.target_cache_fingerprint(
                    resolved,
                    settings,
                    inputs=inputs,
                    context=context,
                    environment={**environment, "cpu_count": 8},
                )
            ),
        )
        partition = CpuPartition(
            requested_cores=8,
            target_cpus=(0, 2, 4, 6, 8, 10, 12, 14),
            client_cpus=(16, 17, 18, 19, 20, 21, 22, 23),
            target_physical_cores=8,
            client_physical_cores=4,
            shared_physical_cores=False,
        )
        self.assertNotEqual(
            base,
            matrix._cache_key(
                matrix.target_cache_fingerprint(
                    resolved,
                    replace(settings, pin_cores=8, cpu_partition=partition),
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            ),
        )

    def test_fingerprint_scopes_target_env_by_runner(self) -> None:
        resolved, settings, inputs, context, environment = self._fixture()
        unrelated = replace(
            settings,
            env={
                "WAF_BENCH_NATIVE_NGINX_IMAGE": "nginx:1.30.9",
                "WAF_BENCH_MODSECURITY_IMAGE": "example/modsecurity:new",
                "WAF_BENCH_SAFELINE_IMAGE_TAG": "v2",
                "WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE": "cloudwaf-new.tar.gz",
            },
        )
        self.assertEqual(
            matrix._cache_key(
                matrix.target_cache_fingerprint(
                    resolved,
                    settings,
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            ),
            matrix._cache_key(
                matrix.target_cache_fingerprint(
                    resolved,
                    unrelated,
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            ),
        )
        target_env = {
            "secvec": {
                "WAF_BENCH_OFFLINE": "1",
            },
            "safeline": {
                "WAF_BENCH_SAFELINE_IMAGE_TAG": "v2",
            },
            "baota-aawaf": {
                "WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE": "cloudwaf-new.tar.gz",
            },
            "nginx-modsecurity": {
                "WAF_BENCH_MODSECURITY_IMAGE": "example/modsecurity:new",
            },
            "nginx": {
                "WAF_BENCH_NATIVE_NGINX_IMAGE": "nginx:1.30.9",
            },
        }
        for runner_id, env in target_env.items():
            target = matrix.ResolvedTarget(
                runner_id,
                matrix.RUNNER_TO_SITE[runner_id],
                make_resolution(runner_id),
            )
            baseline = matrix._cache_key(
                matrix.target_cache_fingerprint(
                    target,
                    settings,
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            )
            changed_settings = replace(settings, env=env)
            changed = matrix._cache_key(
                matrix.target_cache_fingerprint(
                    target,
                    changed_settings,
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            )
            self.assertNotEqual(baseline, changed, runner_id)


class MatrixCacheTests(unittest.TestCase):
    def _fixture(
        self,
        root: Path,
    ) -> tuple[
        matrix.ResolvedTarget,
        matrix.MatrixSettings,
        dict[str, matrix.DatasetInput],
        SuiteContext,
        dict[str, object],
    ]:
        inputs = {
            "wcp": matrix.DatasetInput(
                "wcp",
                root / "wcp.wbcorpus",
                "wbcorpus",
                {
                    "name": "WCP",
                    "version": "wcp-v1",
                    "source": "https://example.invalid/wcp",
                    "revision": "rev1",
                    "sha256": SHA_A,
                    "samples": 2,
                    "black": 1,
                    "white": 1,
                    "projection": None,
                },
            )
        }
        resolved = matrix.ResolvedTarget(
            "secvec",
            "secvec",
            make_resolution("secvec"),
        )
        settings = matrix.MatrixSettings(
            targets=("secvec",),
            datasets=("wcp", "synthetic"),
            corpora={"wcp": inputs["wcp"].path},
            output_dir=root / "out1",
            run_id="matrix-cache-test",
            pin_cores=None,
            cpu_partition=None,
            reuse_cache=True,
            cache_dir=root / "cache",
            env={},
        )
        context = SuiteContext(
            work_dir=root / "work",
            raw_dir=root / "raw",
            replay_bin=root / "replay",
            upstream_bin=root / "upstream",
            replay_sha256="1" * 64,
            upstream_sha256="2" * 64,
        )
        environment = {
            "host": "test-host",
            "cpu": "test-cpu",
            "cpu_count": 24,
            "memory_total_kib": 1024,
            "kernel": "test-kernel",
            "docker": "test-docker",
            "architecture": "x86_64",
            "cpuset": "0-23",
        }
        return resolved, settings, inputs, context, environment

    def _fake_fresh(
        self,
        resolved: matrix.ResolvedTarget,
        settings: matrix.MatrixSettings,
        inputs: dict[str, matrix.DatasetInput],
        context: SuiteContext,
        partition: CpuPartition | None,
    ) -> dict[str, object]:
        site_id = resolved.site_id
        datasets: dict[str, dict[str, object]] = {}
        raw_path = settings.output_dir / "raw" / f"{site_id}-wcp.json"
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = b'{"dataset":"wcp"}\n'
        raw_path.write_bytes(raw_bytes)
        corpus = {
            "total": 2,
            "selected": 2,
            "selected_black": 1,
            "selected_white": 1,
            "selection": "all",
            "format": "wbcorpus",
        }
        datasets["wcp"] = {
            "metrics": sample_metrics(
                scenario=(
                    "WCP full-corpus keep-alive replay "
                    "full-corpus keep-alive replay"
                )
            ),
            "raw_summary": {"corpus": corpus},
            "raw_sha256": matrix.sha256_bytes(raw_bytes),
            "raw_path": raw_path,
            "corpus": corpus,
            "effective_exclusions": (),
            "reused": False,
        }
        synthetic_path = (
            settings.output_dir / "raw" / f"{site_id}-synthetic.json"
        )
        synthetic_bytes = b'{"synthetic":true}\n'
        synthetic_path.write_bytes(synthetic_bytes)
        synthetic = {
            "scenarios": {
                name: sample_scenario_result() for name in SCENARIO_NAMES
            },
            "peak_rss_kib": 1024.0,
            "raw_sha256": matrix.sha256_bytes(synthetic_bytes),
            "raw_path": synthetic_path,
            "reused": False,
        }
        if resolved.runner_id != "secvec":
            synthetic["worker_processes"] = 12
        return {
            "runner_id": resolved.runner_id,
            "site_id": site_id,
            "resolution": resolved.resolution,
            "worker_processes": 12 if resolved.runner_id != "secvec" else None,
            "datasets": datasets,
            "synthetic": synthetic,
            "pin_evidence": {
                "enabled": True,
                "check_count": 1,
                "verified_phases": ["before:wcp"],
                "latest": {},
            },
            "reused": False,
            "cache_key": None,
        }

    def test_non_zero_waf_target_reuses_cache_and_normalizes_label(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            resolved, settings, inputs, context, environment = (
                self._fixture(root)
            )
            fake = mock.Mock(side_effect=self._fake_fresh)
            with mock.patch.object(matrix, "_run_fresh_target", fake):
                first = matrix.measure_matrix_target(
                    resolved,
                    settings,
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
                self.assertFalse(first["reused"])
                self.assertIsNotNone(first["cache_key"])
                self.assertEqual(fake.call_count, 1)
                self.assertTrue(
                    (
                        settings.cache_dir
                        / "secvec"
                        / str(first["cache_key"])
                        / "cache.json"
                    ).is_file()
                )
                second = matrix.measure_matrix_target(
                    resolved,
                    replace(settings, output_dir=root / "out2"),
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            self.assertEqual(fake.call_count, 1)
            self.assertTrue(second["reused"])
            wcp = second["datasets"]["wcp"]
            self.assertEqual(
                wcp["metrics"]["rps"]["scenario"],
                "WCP full-corpus keep-alive replay",
            )
            self.assertEqual(
                wcp["metrics"]["latency_ms"]["scenario"],
                "WCP full-corpus keep-alive replay",
            )
            self.assertTrue(
                (root / "out2" / "raw" / "secvec-wcp.json").is_file()
            )
            self.assertEqual(second["synthetic"]["reused"], True)

            entry = matrix._cache_entry_dir(
                settings, "secvec", str(first["cache_key"])
            )
            cached_path = entry / "raw" / "wcp.json"
            cached_path.write_bytes(cached_path.read_bytes() + b"tamper")
            fake.reset_mock()
            with mock.patch.object(matrix, "_run_fresh_target", fake):
                third = matrix.measure_matrix_target(
                    resolved,
                    replace(settings, output_dir=root / "out3"),
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            self.assertEqual(fake.call_count, 1)
            self.assertFalse(third["reused"])

            upgraded = replace(
                resolved,
                resolution=make_resolution(
                    "secvec", digest="sha256:" + "e" * 64
                ),
            )
            fake.reset_mock()
            with mock.patch.object(matrix, "_run_fresh_target", fake):
                upgraded_result = matrix.measure_matrix_target(
                    upgraded,
                    replace(settings, output_dir=root / "out4"),
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            self.assertEqual(fake.call_count, 1)
            self.assertFalse(upgraded_result["reused"])

    def test_zero_waf_is_never_cached_and_no_reuse_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            resolved, settings, inputs, context, environment = (
                self._fixture(root)
            )
            zero = matrix.ResolvedTarget(
                "0waf",
                "0waf",
                make_resolution("0waf"),
            )
            fake = mock.Mock(side_effect=self._fake_fresh)
            with mock.patch.object(matrix, "_run_fresh_target", fake):
                first = matrix.measure_matrix_target(
                    zero,
                    settings,
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
                second = matrix.measure_matrix_target(
                    zero,
                    replace(settings, output_dir=root / "out2"),
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            self.assertEqual(fake.call_count, 2)
            self.assertFalse(first["reused"])
            self.assertFalse(second["reused"])
            self.assertFalse((settings.cache_dir / "0waf").exists())

            no_reuse = replace(settings, reuse_cache=False)
            fake.reset_mock()
            with mock.patch.object(matrix, "_run_fresh_target", fake):
                matrix.measure_matrix_target(
                    resolved,
                    replace(no_reuse, output_dir=root / "out5"),
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            self.assertEqual(fake.call_count, 1)

    def test_load_cached_target_rejects_fingerprint_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            resolved, settings, inputs, context, environment = (
                self._fixture(root)
            )
            fingerprint = matrix.target_cache_fingerprint(
                resolved,
                settings,
                inputs=inputs,
                context=context,
                environment=environment,
            )
            cache_key = matrix._cache_key(fingerprint)
            fake = mock.Mock(side_effect=self._fake_fresh)
            with mock.patch.object(matrix, "_run_fresh_target", fake):
                result = matrix.measure_matrix_target(
                    resolved,
                    settings,
                    inputs=inputs,
                    context=context,
                    environment=environment,
                )
            self.assertEqual(result["cache_key"], cache_key)
            loaded = matrix.load_cached_target(
                settings,
                resolved,
                cache_key,
                fingerprint=fingerprint,
                required_datasets=("wcp",),
                require_synthetic=True,
            )
            self.assertIsNotNone(loaded)
            wrong = matrix.load_cached_target(
                settings,
                resolved,
                cache_key,
                fingerprint={**fingerprint, "nginx_workers": 99},
                required_datasets=("wcp",),
                require_synthetic=True,
            )
            self.assertIsNone(wrong)


class MatrixSummaryTests(unittest.TestCase):
    def test_build_validate_and_write_complete_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = make_corpus(root)
            out_dir = root / "matrix"
            results = make_target_results(out_dir)
            settings = make_settings(
                out_dir, root / "cache", inputs=inputs
            )
            environment = {
                "host": "test-host",
                "cpu": "test-cpu",
                "cpu_count": 24,
                "memory": "1 GiB",
                "memory_total_kib": 1048576,
                "kernel": "test-kernel",
                "docker": "test-docker",
                "cpuset": "0-23",
                "origin": "test-origin",
                "upstream": "test-upstream",
            }
            context = SuiteContext(
                work_dir=root / "work",
                raw_dir=out_dir / "raw",
                replay_bin=root / "replay",
                upstream_bin=root / "upstream",
                replay_sha256="1" * 64,
                upstream_sha256="2" * 64,
            )
            summary = matrix.build_matrix_summary(
                settings,
                target_results=results,
                dataset_inputs=inputs,
                context=context,
                environment=environment,
                secvec_build=None,
                command=["python3", "scripts/bench-matrix.py"],
            )
            self.assertTrue(summary["complete"])
            self.assertEqual(summary["status"], "complete")
            self.assertTrue(summary["site_importable"])
            self.assertEqual(len(summary["targets"]), 6)
            self.assertEqual(len(summary["datasets"]), 4)
            self.assertEqual(
                matrix.validate_matrix_report(summary), []
            )
            bundle = matrix.write_matrix_bundle(
                summary,
                out_dir,
                command=["python3", "scripts/bench-matrix.py"],
            )
            self.assertTrue(Path(bundle["summary_path"]).is_file())
            self.assertTrue(Path(bundle["report_md_path"]).is_file())
            self.assertTrue(Path(bundle["manifest_path"]).is_file())
            self.assertTrue(Path(bundle["site_entry_path"]).is_file())
            validated = matrix.validate_matrix_bundle(out_dir)
            self.assertEqual(validated["errors"], [])
            self.assertTrue(validated["complete"])
            site_entries = validated["site_entries"]
            self.assertIsInstance(site_entries, list)
            self.assertEqual(len(site_entries), 1)
            site_entry = site_entries[0]
            self.assertEqual(site_entry["kind"], matrix.MATRIX_KIND)
            self.assertEqual(
                [target["id"] for target in site_entry["targets"]],
                [item[1] for item in matrix.MATRIX_TARGETS],
            )
            self.assertEqual(
                [dataset["id"] for dataset in site_entry["datasets"]],
                list(matrix.REPLAY_DATASETS),
            )
            self.assertTrue(site_entry["targets"][0]["local_build"])
            summary_targets = {
                target["id"]: target for target in summary["targets"]
            }
            site_targets = {
                target["id"]: target for target in site_entry["targets"]
            }
            self.assertEqual(
                summary_targets["secvec"]["process_model"],
                "single-go-process",
            )
            self.assertNotIn(
                "worker_processes", summary_targets["secvec"]
            )
            self.assertEqual(
                site_targets["secvec"]["process_model"],
                "single-go-process",
            )
            self.assertNotIn("worker_processes", site_targets["secvec"])
            self.assertEqual(summary_targets["0waf"]["worker_processes"], 12)
            self.assertEqual(
                summary_targets["0waf"]["process_model"],
                "nginx-workers",
            )
            self.assertEqual(
                summary["synthetic"]["worker_processes"],
                {
                    "0waf": 12,
                    "safeline": 12,
                    "aawaf": 12,
                    "modsecurity": 12,
                    "nginx": 12,
                },
            )
            self.assertEqual(
                summary["synthetic"]["limitations"]["secvec"]["scenarios"][
                    "body_1m_allow"
                ]["inspection"],
                "incomplete",
            )
            zero_inspection = summary["synthetic"]["inspection"]["0waf"][
                "body_1m_allow"
            ]
            self.assertEqual(zero_inspection["status"], "complete")
            self.assertEqual(zero_inspection["mode"], "stream")
            self.assertEqual(zero_inspection["window_bytes"], 65536)
            self.assertEqual(zero_inspection["overlap_bytes"], 4096)
            self.assertEqual(zero_inspection["stream_limit_bytes"], 16777216)
            self.assertEqual(zero_inspection["body_bytes"], 1024 * 1024)
            self.assertEqual(zero_inspection["windows"], 17)
            self.assertEqual(zero_inspection["scanned_bytes"], 1114112)
            self.assertEqual(
                site_entry["synthetic"]["inspection"]["0waf"][
                    "body_1m_allow"
                ]["status"],
                "complete",
            )
            self.assertEqual(
                site_entry["synthetic"]["limitations"]["secvec"][
                    "detection_limits"
                ]["max_payload_bytes"],
                128 << 10,
            )
            self.assertEqual(
                site_entry["reportPath"],
                "reports/matrix-test/summary.json",
            )
            self.assertEqual(matrix.validate_matrix_site_index([site_entry]), [])
            report = Path(bundle["report_md_path"]).read_text(
                encoding="utf-8"
            )
            for needle in (
                "BlazeHTTP",
                "WCP",
                "SecVec wild payload",
                "GoTestWAF",
                "Synthetic requests",
                "single Go process",
                "Synthetic inspection limits",
                "Synthetic inspection coverage",
                "0waf",
                "nginx",
            ):
                self.assertIn(needle, report)

    def test_partial_bundle_does_not_write_site_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = make_corpus(root)
            out_dir = root / "partial"
            results = make_target_results(out_dir)
            settings = replace(
                make_settings(out_dir, root / "cache", inputs=inputs),
                targets=("0waf", "nginx"),
                datasets=("wcp", "synthetic"),
            )
            environment = {
                "host": "test-host",
                "cpu": "test-cpu",
                "cpu_count": 24,
                "memory": "1 GiB",
                "memory_total_kib": 1048576,
                "kernel": "test-kernel",
                "docker": "test-docker",
                "cpuset": "0-23",
                "origin": "test-origin",
                "upstream": "test-upstream",
            }
            context = SuiteContext(
                work_dir=root / "work",
                raw_dir=out_dir / "raw",
                replay_bin=root / "replay",
                upstream_bin=root / "upstream",
                replay_sha256="1" * 64,
                upstream_sha256="2" * 64,
            )
            summary = matrix.build_matrix_summary(
                settings,
                target_results={
                    runner: results[runner]
                    for runner in ("0waf", "nginx")
                },
                dataset_inputs=inputs,
                context=context,
                environment=environment,
                secvec_build=None,
                command=None,
            )
            bundle = matrix.write_matrix_bundle(summary, out_dir)
            self.assertIsNone(bundle["site_entry_path"])
            self.assertFalse((out_dir / "site-entry.json").exists())
            validated = matrix.validate_matrix_bundle(out_dir)
            self.assertEqual(validated["errors"], [])
            self.assertFalse(validated["complete"])

    def test_validate_rejects_incomplete_or_missing_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = make_corpus(root)
            out_dir = root / "matrix"
            results = make_target_results(out_dir)
            settings = make_settings(
                out_dir, root / "cache", inputs=inputs
            )
            environment = {
                "host": "test-host",
                "cpu": "test-cpu",
                "cpu_count": 24,
                "memory": "1 GiB",
                "memory_total_kib": 1048576,
                "kernel": "test-kernel",
                "docker": "test-docker",
                "cpuset": "0-23",
                "origin": "test-origin",
                "upstream": "test-upstream",
            }
            context = SuiteContext(
                work_dir=root / "work",
                raw_dir=out_dir / "raw",
                replay_bin=root / "replay",
                upstream_bin=root / "upstream",
                replay_sha256="1" * 64,
                upstream_sha256="2" * 64,
            )
            summary = matrix.build_matrix_summary(
                settings,
                target_results=results,
                dataset_inputs=inputs,
                context=context,
                environment=environment,
                secvec_build=None,
                command=None,
            )
            broken = json.loads(json.dumps(summary))
            broken["datasets"][0]["results"]["0waf"]["metrics"].pop(
                "rps"
            )
            errors = matrix.validate_matrix_report(broken)
            self.assertTrue(
                any("metrics.rps is not measured" in error for error in errors)
            )
            missing_target = json.loads(json.dumps(summary))
            missing_target["targets"] = missing_target["targets"][:-1]
            missing_target["datasets"][0]["results"].pop("nginx")
            errors = matrix.validate_matrix_report(missing_target)
            self.assertTrue(
                any("all six targets" in error for error in errors)
            )
            missing_result = json.loads(json.dumps(summary))
            missing_result["datasets"][0]["results"].pop("0waf")
            errors = matrix.validate_matrix_report(missing_result)
            self.assertTrue(
                any(
                    "results.0waf is missing" in error for error in errors
                )
            )
            bad_secvec_workers = json.loads(json.dumps(summary))
            bad_secvec = next(
                target
                for target in bad_secvec_workers["targets"]
                if target["id"] == "secvec"
            )
            bad_secvec["worker_processes"] = 12
            errors = matrix.validate_matrix_report(bad_secvec_workers)
            self.assertTrue(
                any(
                    "worker_processes must be omitted for SecVec" in error
                    for error in errors
                )
            )
            bad_synthetic_workers = json.loads(json.dumps(summary))
            bad_synthetic_workers["synthetic"]["worker_processes"][
                "secvec"
            ] = 12
            errors = matrix.validate_matrix_report(bad_synthetic_workers)
            self.assertTrue(
                any(
                    "synthetic.worker_processes.secvec must be omitted"
                    in error
                    for error in errors
                )
            )

    def test_partial_matrix_is_not_site_importable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = make_corpus(root)
            out_dir = root / "partial"
            results = make_target_results(out_dir)
            settings = make_settings(
                out_dir, root / "cache", inputs=inputs
            )
            settings = replace(
                settings,
                targets=("0waf", "nginx"),
                datasets=("wcp", "synthetic"),
            )
            environment = {
                "host": "test-host",
                "cpu": "test-cpu",
                "cpu_count": 24,
                "memory": "1 GiB",
                "memory_total_kib": 1048576,
                "kernel": "test-kernel",
                "docker": "test-docker",
                "cpuset": "0-23",
                "origin": "test-origin",
                "upstream": "test-upstream",
            }
            context = SuiteContext(
                work_dir=root / "work",
                raw_dir=out_dir / "raw",
                replay_bin=root / "replay",
                upstream_bin=root / "upstream",
                replay_sha256="1" * 64,
                upstream_sha256="2" * 64,
            )
            summary = matrix.build_matrix_summary(
                settings,
                target_results={
                    runner: results[runner]
                    for runner in ("0waf", "nginx")
                },
                dataset_inputs=inputs,
                context=context,
                environment=environment,
                secvec_build=None,
                command=None,
            )
            self.assertFalse(summary["complete"])
            self.assertEqual(summary["status"], "partial")
            self.assertFalse(summary["site_importable"])
            self.assertEqual(
                matrix.validate_matrix_report(summary), []
            )


class MatrixResumeTests(unittest.TestCase):
    class FakeRunning:
        def __init__(self) -> None:
            self.resolution = {
                "name": "secvec",
                "version": "v0.4.2",
                "digest": "sha256:" + "a" * 64,
            }
            self.worker_processes = None
            self.target_port = 18080
            self.rss_containers: list[str] = []
            self.rss_pids: list[int] = []
            self.base_url = "http://127.0.0.1:18080"

        def __enter__(self) -> "MatrixResumeTests.FakeRunning":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def verify_cpu_pinning(self) -> dict[str, object]:
            return {"target": {"observed_cpus": ["0"]}}

    def _context(self, root: Path) -> SuiteContext:
        return SuiteContext(
            work_dir=root / "work",
            raw_dir=root / "raw",
            replay_bin=root / "replay",
            upstream_bin=root / "upstream",
            replay_sha256="1" * 64,
            upstream_sha256="2" * 64,
        )

    def _resolved(self) -> matrix.ResolvedTarget:
        return matrix.ResolvedTarget(
            "secvec",
            "secvec",
            {
                "name": "secvec",
                "version": "v0.4.2",
                "digest": "sha256:" + "a" * 64,
            },
        )

    def _settings(
        self,
        root: Path,
        datasets: tuple[str, ...],
    ) -> matrix.MatrixSettings:
        return matrix.MatrixSettings(
            targets=("secvec",),
            datasets=datasets,
            output_dir=root / "out",
            run_id="matrix-resume-test",
            pin_cores=None,
            cpu_partition=None,
            resume_run=True,
            env={},
        )

    def test_resume_skips_completed_target_and_returns_saved_results(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = self._settings(root, ("wcp",))
            context = self._context(root)
            resume_state = matrix._load_resume_state(settings)
            resume_target = matrix._new_resume_target("resume-key")
            resume_state["targets"]["secvec"] = resume_target
            start_calls = 0
            replay_calls = 0
            raw_bytes = b'{"dataset":"wcp"}\n'

            def fake_replay(runner_id: str, **kwargs: object) -> tuple:
                nonlocal replay_calls
                replay_calls += 1
                raw_path = kwargs["raw_path"]
                assert isinstance(raw_path, Path)
                raw_path.parent.mkdir(parents=True, exist_ok=True)
                raw_path.write_bytes(raw_bytes)
                return (
                    sample_metrics(),
                    {"corpus": {"total": 1}},
                    matrix.sha256_bytes(raw_bytes),
                )

            def fake_start(*args: object, **kwargs: object) -> object:
                nonlocal start_calls
                start_calls += 1
                return self.FakeRunning()

            with (
                mock.patch.object(
                    matrix, "_start_target", side_effect=fake_start
                ),
                mock.patch.object(
                    matrix, "_replay_corpus", side_effect=fake_replay
                ),
            ):
                first = matrix._run_fresh_target(
                    self._resolved(),
                    settings,
                    {},
                    context,
                    None,
                    resume_state=resume_state,
                    resume_target=resume_target,
                )
                reloaded = matrix._load_resume_state(settings)
                saved = reloaded["targets"]["secvec"]
                second = matrix._run_fresh_target(
                    self._resolved(),
                    settings,
                    {},
                    context,
                    None,
                    resume_state=reloaded,
                    resume_target=saved,
                )
            self.assertEqual(start_calls, 1)
            self.assertEqual(replay_calls, 1)
            self.assertFalse(first["resumed"])
            self.assertTrue(second["resumed"])
            self.assertEqual(
                second["datasets"]["wcp"]["metrics"]["rps"]["value"],
                1000.0,
            )
            self.assertEqual(second["resumed_datasets"], ["wcp"])

    def test_resume_runs_only_missing_synthetic_workload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = self._settings(root, ("wcp", "synthetic"))
            context = self._context(root)
            raw_path = settings.output_dir / "raw" / "secvec-wcp.json"
            raw_path.parent.mkdir(parents=True, exist_ok=True)
            raw_bytes = b'{"dataset":"wcp"}\n'
            raw_path.write_bytes(raw_bytes)
            resume_state = matrix._load_resume_state(settings)
            resume_target = matrix._new_resume_target("resume-key")
            resume_target["resolution"] = self._resolved().resolution
            resume_target["datasets"]["wcp"] = {
                "metrics": sample_metrics(),
                "raw_summary": {"corpus": {"total": 1}},
                "raw_sha256": matrix.sha256_bytes(raw_bytes),
                "raw_file": "raw/secvec-wcp.json",
                "corpus": {"total": 1},
                "effective_exclusions": [],
            }
            resume_state["targets"]["secvec"] = resume_target
            start_calls = 0
            replay_calls = 0
            synthetic_calls = 0
            synthetic_bytes = b'{"synthetic":true}\n'

            def fake_synthetic(
                runner_id: str,
                site_id: str,
                running: object,
                current_settings: matrix.MatrixSettings,
                current_context: SuiteContext,
            ) -> dict[str, object]:
                nonlocal synthetic_calls
                synthetic_calls += 1
                synthetic_path = (
                    current_settings.output_dir
                    / "raw"
                    / "secvec-synthetic.json"
                )
                synthetic_path.write_bytes(synthetic_bytes)
                return {
                    "scenarios": {
                        name: sample_scenario_result()
                        for name in SCENARIO_NAMES
                    },
                    "peak_rss_kib": 1024.0,
                    "raw_sha256": matrix.sha256_bytes(synthetic_bytes),
                    "raw_path": synthetic_path,
                }

            def fake_start(*args: object, **kwargs: object) -> object:
                nonlocal start_calls
                start_calls += 1
                return self.FakeRunning()

            def fail_replay(*args: object, **kwargs: object) -> tuple:
                nonlocal replay_calls
                replay_calls += 1
                raise AssertionError("completed wcp must not be replayed")

            with (
                mock.patch.object(
                    matrix, "_start_target", side_effect=fake_start
                ),
                mock.patch.object(
                    matrix,
                    "_run_synthetic",
                    side_effect=fake_synthetic,
                ),
                mock.patch.object(
                    matrix, "_replay_corpus", side_effect=fail_replay
                ),
            ):
                result = matrix._run_fresh_target(
                    self._resolved(),
                    settings,
                    {},
                    context,
                    None,
                    resume_state=resume_state,
                    resume_target=resume_target,
                )
            self.assertEqual(start_calls, 1)
            self.assertEqual(replay_calls, 0)
            self.assertEqual(synthetic_calls, 1)
            self.assertTrue(result["resumed"])
            self.assertEqual(result["resumed_datasets"], ["wcp"])
            self.assertIn("wcp", result["datasets"])
            self.assertIsNotNone(result["synthetic"])

    def test_resume_rejects_mismatched_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            resolved = self._resolved()
            settings = matrix.MatrixSettings(
                targets=("secvec",),
                datasets=("wcp",),
                output_dir=root / "out",
                run_id="matrix-resume-test",
                pin_cores=None,
                cpu_partition=None,
                resume_run=True,
                reuse_cache=False,
                env={},
            )
            inputs = {
                "wcp": matrix.DatasetInput(
                    "wcp",
                    root / "wcp.wbcorpus",
                    "wbcorpus",
                    {
                        "version": "wcp-v1",
                        "sha256": SHA_A,
                        "pack_sha256": SHA_B,
                        "samples": 2,
                        "black": 1,
                        "white": 1,
                        "revision": "rev1",
                        "projection": None,
                    },
                )
            }
            context = self._context(root)
            environment = {
                "host": "test-host",
                "cpu": "test-cpu",
                "cpu_count": 24,
                "memory_total_kib": 1024,
                "kernel": "test-kernel",
                "docker": "test-docker",
                "architecture": "x86_64",
                "cpuset": "0-23",
            }
            with mock.patch.object(
                matrix,
                "_load_resume_state",
                return_value={
                    "schema_version": 1,
                    "run_id": settings.run_id,
                    "targets": {
                        "secvec": matrix._new_resume_target("wrong-key")
                    },
                },
            ):
                with self.assertRaises(PerfFailure):
                    matrix.measure_matrix_target(
                        resolved,
                        settings,
                        inputs=inputs,
                        context=context,
                        environment=environment,
                    )


class MatrixUpstreamCheckTests(unittest.TestCase):
    def test_update_check_stops_before_creating_output_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "matrix-out"
            settings = matrix.MatrixSettings(
                targets=("nginx",),
                datasets=("synthetic",),
                output_dir=output,
                run_id="matrix-update-check",
                pin_cores=None,
                cache_dir=root / "cache",
                check_upstreams=True,
                env={},
            )
            result = {
                "schema_version": 1,
                "status": "updates_available",
                "updates_available": ["nginx"],
                "incomplete": [],
                "targets": {"nginx": {"status": "update_available"}},
            }
            with (
                mock.patch.object(
                    matrix.harness, "docker_available", return_value=(True, "")
                ),
                mock.patch.object(
                    matrix, "run_upstream_checks", return_value=result
                ),
            ):
                with self.assertRaises(PerfFailure):
                    matrix.run_matrix(settings)
            self.assertFalse(output.exists())
            self.assertTrue(
                (root / "matrix-update-check.upstream-check.json").is_file()
            )


if __name__ == "__main__":
    unittest.main()
