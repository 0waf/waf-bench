"""Tests for external test-set runner settings, assembly, and validation."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import test_set_runner as runner
from harness.adapters import TARGET_ORDER
from harness.corpus_pack import CorpusPackWriter, read_corpus_pack_header
from harness.cpu_pinning import CpuPartition
from harness.errors import PerfFailure, UsageError
from harness.secvec_target import SECVEC_REVISION, SECVEC_VERSION, SecVecBuild
from harness.test_set_runner import (
    DEFAULT_CONCURRENCY,
    SUPPORTED_TARGET_ORDER,
    TestSetRunSettings,
    normalize_settings,
    run_test_sets,
    validate_test_set_report,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SHA_A = "a" * 64
SHA_B = "b" * 64


def load_script(name: str):
    path = REPO_ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location("waf_bench_script", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_pack(path: Path, *, dataset_id: str = "wcp", name: str = "Demo WCP") -> Path:
    with CorpusPackWriter(
        path,
        dataset_id=dataset_id,
        name=name,
        version="v1",
        source="https://example.invalid/demo",
        revision="abc123",
        license_text="MIT",
        projection="test-http-v1",
    ) as writer:
        writer.add(
            "demo/1",
            "black",
            b"GET /block HTTP/1.1\r\nHost: waf-bench.invalid\r\n\r\n",
        )
        writer.add(
            "demo/2",
            "white",
            b"GET /allow HTTP/1.1\r\nHost: waf-bench.invalid\r\n\r\n",
        )
    return path


def measured(value: object) -> dict[str, object]:
    return {"status": "measured", "value": value}


def target_metrics(detection: float = 0.9) -> dict[str, object]:
    return {
        "detection": measured(detection),
        "false_positive_rate": measured(0.0),
        "accuracy": measured(0.95),
        "rps": measured(1234.0),
        "latency_ms": measured(
            {"mean": 1.0, "p50": 0.9, "p95": 1.4, "p99": 1.8}
        ),
        "rss_kib": measured(2048.0),
    }


class RunnerSettingsTests(unittest.TestCase):
    def test_normalize_requires_rules_for_0waf_and_safe_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pack = make_pack(root / "wcp.wbcorpus")
            rules = root / "rules.json"
            rules.write_text("{}", encoding="utf-8")
            output = root / "out"
            with self.assertRaises(UsageError):
                normalize_settings(
                    TestSetRunSettings(
                        corpora=(("wcp", pack),),
                        targets=("0waf",),
                        output_dir=output,
                    )
                )
            normalized = normalize_settings(
                TestSetRunSettings(
                    corpora=(("wcp", pack),),
                    targets=("0waf",),
                    rules_path=rules,
                    output_dir=output,
                    run_id="test-run",
                )
            )
            self.assertEqual(normalized.corpora, (("wcp", pack.resolve()),))
            self.assertEqual(normalized.raw_dir, (output / "raw").resolve())
            self.assertEqual(normalized.timeout, "30s")

            with self.assertRaises(UsageError):
                normalize_settings(
                    TestSetRunSettings(
                        corpora=(("wcp", pack),),
                        targets=("safeline",),
                        output_dir=output,
                        raw_dir=root / "elsewhere",
                        run_id="test-run-2",
                    )
                )
            with self.assertRaises(UsageError):
                normalize_settings(
                    TestSetRunSettings(
                        corpora=(("wrong-id", pack),),
                        targets=("safeline",),
                        output_dir=output,
                        run_id="test-run-3",
                    )
                )

    def test_validation_rejects_missing_results_and_local_paths(self) -> None:
        summary = {
            "schema_version": 1,
            "kind": "waf-bench-test-sets-report",
            "formal_report": False,
            "site_importable": False,
            "targets": [{"name": "0waf"}],
            "datasets": [
                {
                    "name": "Demo",
                    "version": "v1",
                    "source": "https://example.invalid",
                    "sha256": SHA_A,
                    "samples": 2,
                    "black": 1,
                    "white": 1,
                    "results": {
                        "0waf": {
                            "metrics": target_metrics(),
                        }
                    },
                }
            ],
            "hashes": {"datasets": [{"name": "Demo", "sha256": SHA_A}]},
        }
        self.assertEqual(validate_test_set_report(summary), [])
        broken = json.loads(json.dumps(summary))
        del broken["datasets"][0]["results"]["0waf"]["metrics"]["detection"]
        errors = validate_test_set_report(broken)
        self.assertTrue(any("detection is not measured" in item for item in errors))
        broken = json.loads(json.dumps(summary))
        broken["provenance"] = {"command": "/" + "home/" + "admin/secret"}
        errors = validate_test_set_report(broken)
        self.assertTrue(any("local absolute path" in item for item in errors))

    def test_cli_help(self) -> None:
        script = REPO_ROOT / "scripts" / "bench-test-sets.py"
        result = subprocess.run(
            [sys.executable, str(script), "--help"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--dataset", result.stdout)
        self.assertIn("--targets", result.stdout)
        self.assertIn("--limit", result.stdout)
        self.assertIn("--pin-cores", result.stdout)
        self.assertIn("--no-pin-cores", result.stdout)
        self.assertIn("--secvec-block-mode", result.stdout)
        self.assertIn("--secvec-max-request-bytes", result.stdout)

    def test_cli_default_pin_cores_is_twelve(self) -> None:
        module = load_script("bench-test-sets.py")
        parser = module.build_parser()
        self.assertEqual(parser.parse_args([]).pin_cores, "12")
        self.assertEqual(
            parser.parse_args(["--pin-cores", "8"]).pin_cores,
            "8",
        )
        self.assertIsNone(parser.parse_args(["--no-pin-cores"]).pin_cores)

    def test_cli_parse_corpora_supports_all(self) -> None:
        module = load_script("bench-test-sets.py")
        corpora = module._parse_corpora(["all"], [])
        self.assertEqual(
            [name for name, _ in corpora],
            ["wcp", "secvec", "gotestwaf"],
        )
        default_corpora = module._parse_corpora([], [])
        self.assertEqual(
            [name for name, _ in default_corpora],
            ["wcp", "gotestwaf"],
        )
        deduped = module._parse_corpora(["wcp,all"], [])
        self.assertEqual(
            [name for name, _ in deduped],
            ["wcp", "secvec", "gotestwaf"],
        )

    def test_default_concurrency_and_targets_include_secvec(self) -> None:
        self.assertEqual(DEFAULT_CONCURRENCY, 12)
        self.assertEqual(
            TARGET_ORDER,
            ("0waf", "safeline", "baota-aawaf", "nginx-modsecurity"),
        )
        self.assertNotIn("secvec", TARGET_ORDER)
        self.assertIn("secvec", SUPPORTED_TARGET_ORDER)
        module = load_script("bench-test-sets.py")
        self.assertEqual(tuple(module._parse_targets("all")), SUPPORTED_TARGET_ORDER)
        self.assertEqual(module._parse_targets("secvec"), ("secvec",))
        self.assertEqual(
            module._parse_targets("0waf,secvec"),
            ("0waf", "secvec"),
        )
        with self.assertRaises(UsageError):
            module._parse_targets("unknown")

    def test_normalize_accepts_secvec_without_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pack = make_pack(root / "wcp.wbcorpus")
            normalized = normalize_settings(
                TestSetRunSettings(
                    corpora=(("wcp", pack),),
                    targets=("secvec",),
                    output_dir=root / "out",
                    run_id="secvec-only",
                    secvec_block_mode="alert",
                    secvec_max_request_bytes=1 << 20,
                )
            )
            self.assertEqual(normalized.targets, ("secvec",))
            self.assertEqual(normalized.concurrency, 12)
            self.assertEqual(normalized.nginx_workers, 12)
            with self.assertRaises(UsageError):
                normalize_settings(
                    TestSetRunSettings(
                        corpora=(("wcp", pack),),
                        targets=("secvec",),
                        output_dir=root / "out2",
                        run_id="secvec-bad-mode",
                        secvec_block_mode="review",
                    )
                )
            with self.assertRaises(UsageError):
                normalize_settings(
                    TestSetRunSettings(
                        corpora=(("wcp", pack),),
                        targets=("secvec",),
                        output_dir=root / "out3",
                        run_id="secvec-bad-limit",
                        secvec_max_request_bytes=512,
                    )
                )

    def test_sanitized_command_records_fairness_and_secvec_options(self) -> None:
        command = runner._sanitized_command(
            TestSetRunSettings(
                corpora=(("wcp", Path("wcp.wbcorpus")),),
                targets=("0waf", "secvec"),
                concurrency=8,
                nginx_workers=8,
                secvec_block_mode="would_block",
                secvec_max_request_bytes=2 << 20,
            )
        )
        self.assertEqual(command[command.index("--concurrency") + 1], "8")
        self.assertEqual(command[command.index("--nginx-workers") + 1], "8")
        self.assertEqual(
            command[command.index("--secvec-block-mode") + 1], "would_block"
        )
        self.assertEqual(
            command[command.index("--secvec-max-request-bytes") + 1],
            str(2 << 20),
        )
        self.assertIn("--no-pin-cores", command)

    def test_normalize_cpu_pinning_and_command(self) -> None:
        partition = CpuPartition(
            requested_cores=12,
            target_cpus=(0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22),
            client_cpus=(1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23),
            target_physical_cores=12,
            client_physical_cores=12,
            shared_physical_cores=True,
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pack = make_pack(root / "wcp.wbcorpus")
            with mock.patch.object(
                runner, "plan_cpu_partition", return_value=partition
            ):
                normalized = normalize_settings(
                    TestSetRunSettings(
                        corpora=(("wcp", pack),),
                        targets=("secvec",),
                        output_dir=root / "out",
                        run_id="pin-test",
                        pin_cores=12,
                    )
                )
        self.assertEqual(normalized.cpu_partition, partition)
        command = runner._sanitized_command(normalized)
        self.assertEqual(command[command.index("--pin-cores") + 1], "12")

    def test_run_rejects_corrupt_pack_before_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pack = make_pack(root / "wcp.wbcorpus")
            data = bytearray(pack.read_bytes())
            data[int(read_corpus_pack_header(pack)["data_offset"])] ^= 0x01
            pack.write_bytes(bytes(data))
            rules = root / "rules.json"
            rules.write_text("{}", encoding="utf-8")
            with self.assertRaises(PerfFailure):
                run_test_sets(
                    TestSetRunSettings(
                        corpora=(("wcp", pack),),
                        targets=("0waf",),
                        rules_path=rules,
                        output_dir=root / "out",
                        run_id="corrupt-pack",
                    )
                )


class RunnerExecutionTests(unittest.TestCase):
    def test_run_test_sets_verifies_strict_cpu_pinning(self) -> None:
        partition = CpuPartition(
            requested_cores=12,
            target_cpus=(0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22),
            client_cpus=(1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23),
            target_physical_cores=12,
            client_physical_cores=12,
            shared_physical_cores=True,
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pack = make_pack(root / "wcp.wbcorpus")
            rules = root / "rules.json"
            rules.write_text("{}", encoding="utf-8")
            output = root / "out"
            pin_checks: list[str] = []
            observed_settings: list[dict[str, object]] = []

            def fake_build(tmp_dir, package, name, **kwargs):
                path = Path(tmp_dir) / name
                path.write_bytes(b"binary-" + name.encode("ascii"))
                return path

            class FakeRunningTarget:
                def __init__(self, target_id, settings, context):
                    self.target_id = target_id
                    self.target_port = 18080
                    self.rss_containers = ["waf-test"]
                    self.worker_processes = 12
                    self.resolution = {
                        "name": target_id,
                        "site_target": target_id,
                        "product": "Test",
                        "version": "1.0.0-test",
                        "digest": SHA_A,
                        "source": {
                            "kind": "test",
                            "reference": "test",
                            "resolved_at": "2026-01-01T00:00:00Z",
                        },
                        "rules": {
                            "source": "test rules",
                            "version": "r1",
                            "sha256": SHA_B,
                            "count": 1,
                        },
                    }

                def __enter__(self):
                    return self

                def __exit__(self, exc_type, exc, tb):
                    return None

                def verify_cpu_pinning(self):
                    pin_checks.append("check")
                    return {
                        "target": {
                            "container_count": 1,
                            "containers": {
                                "waf-test": {
                                    "configured_cpus": "0,2",
                                    "pids": 1,
                                    "verified_threads": 8,
                                    "observed_cpus": ["0,2"],
                                }
                            },
                        },
                        "upstream": {
                            "pid": 123,
                            "verified_threads": 3,
                            "observed_cpus": ["1,3"],
                        },
                    }

            def fake_replay(target_id, **kwargs):
                observed_settings.append(
                    {
                        "target_cpus": kwargs["settings"].target_cpus,
                        "client_cpus": kwargs["settings"].client_cpus,
                    }
                )
                raw_path = kwargs["raw_path"]
                payload = b"{}"
                raw_path.parent.mkdir(parents=True, exist_ok=True)
                raw_path.write_bytes(payload)
                raw_summary = {
                    "corpus": {
                        "total": 2,
                        "selected": 2,
                        "selected_black": 1,
                        "selected_white": 1,
                        "selection": "all",
                        "format": "waf-bench-corpus-v1",
                    }
                }
                return target_metrics(), raw_summary, hashlib.sha256(payload).hexdigest()

            with mock.patch.object(
                runner.harness, "docker_available", return_value=(True, "ok")
            ), mock.patch.object(
                runner.harness, "require_tools"
            ), mock.patch.object(
                runner.harness, "build_go_binary", side_effect=fake_build
            ), mock.patch.object(
                runner, "RunningTarget", FakeRunningTarget
            ), mock.patch.object(
                runner, "_replay_corpus", side_effect=fake_replay
            ), mock.patch.object(
                runner,
                "collect_environment",
                return_value={
                    "host": "test-host",
                    "cpu": "test-cpu",
                    "memory": "8 GiB",
                    "kernel": "test-kernel",
                    "docker": "test-docker",
                    "cpuset": "0-23",
                    "origin": "test-origin",
                    "upstream": "test-upstream",
                },
            ):
                bundle = run_test_sets(
                    TestSetRunSettings(
                        corpora=(("wcp", pack),),
                        targets=("0waf",),
                        rules_path=rules,
                        output_dir=output,
                        run_id="strict-pin-run",
                        pin_cores=12,
                        cpu_partition=partition,
                    )
                )
            summary = bundle["summary"]
            scenario = summary["provenance"]["scenario"]
            cpu_pinning = scenario["cpu_pinning"]
            self.assertTrue(cpu_pinning["enabled"])
            self.assertEqual(cpu_pinning["target_cpus"], list(partition.target_cpus))
            self.assertEqual(cpu_pinning["client_cpus"], list(partition.client_cpus))
            self.assertEqual(cpu_pinning["targets"]["0waf"]["check_count"], 2)
            self.assertEqual(pin_checks, ["check", "check"])
            self.assertEqual(
                observed_settings,
                [
                    {
                        "target_cpus": partition.target_cpus,
                        "client_cpus": partition.client_cpus,
                    }
                ],
            )
            self.assertIn(
                "--pin-cores 12",
                " ".join(summary["provenance"]["command"]),
            )
            report = (output / "report.md").read_text(encoding="utf-8")
            self.assertIn("CPU pinning", report)
            self.assertIn("strict CPU affinity", report)

    def test_run_test_sets_assembles_report_with_mocked_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pack = make_pack(root / "wcp.wbcorpus")
            rules = root / "rules.json"
            rules.write_text("{}", encoding="utf-8")
            output = root / "out"
            scenario_labels: list[str] = []

            def fake_build(tmp_dir, package, name, **kwargs):
                path = Path(tmp_dir) / name
                path.write_bytes(b"binary-" + name.encode("ascii"))
                return path

            class FakeRunningTarget:
                def __init__(self, target_id, settings, context):
                    self.target_id = target_id
                    self.target_port = 18080
                    self.rss_containers = ["waf-test"]
                    self.worker_processes = 12
                    self.resolution = {
                        "name": target_id,
                        "site_target": target_id,
                        "product": "Test",
                        "version": "1.0.0-test",
                        "digest": SHA_A,
                        "source": {
                            "kind": "test",
                            "reference": "test",
                            "resolved_at": "2026-01-01T00:00:00Z",
                        },
                        "rules": {
                            "source": "test rules",
                            "version": "r1",
                            "sha256": SHA_B,
                            "count": 1,
                        },
                    }

                def __enter__(self):
                    return self

                def __exit__(self, exc_type, exc, tb):
                    return None

            def fake_replay(
                target_id,
                *,
                corpus_path,
                raw_path,
                settings,
                context,
                target_port,
                rss_containers,
                corpus_label,
                scenario_name,
                limit=None,
            ):
                scenario_labels.append(scenario_name)
                payload = json.dumps({"target": target_id, "corpus": str(corpus_path)}).encode()
                raw_path.parent.mkdir(parents=True, exist_ok=True)
                raw_path.write_bytes(payload)
                raw_summary = {
                    "corpus": {
                        "total": 2,
                        "selected": 2,
                        "selected_black": 1,
                        "selected_white": 1,
                        "selection": "all",
                        "format": "waf-bench-corpus-v1",
                    }
                }
                return target_metrics(), raw_summary, hashlib.sha256(payload).hexdigest()

            with mock.patch.object(
                runner.harness, "docker_available", return_value=(True, "ok")
            ), mock.patch.object(
                runner.harness, "require_tools"
            ), mock.patch.object(
                runner.harness, "build_go_binary", side_effect=fake_build
            ), mock.patch.object(
                runner, "RunningTarget", FakeRunningTarget
            ), mock.patch.object(
                runner, "_replay_corpus", side_effect=fake_replay
            ), mock.patch.object(
                runner,
                "collect_environment",
                return_value={
                    "host": "test-host",
                    "cpu": "test-cpu",
                    "memory": "8 GiB",
                    "kernel": "test-kernel",
                    "docker": "test-docker",
                    "cpuset": "0-7",
                    "origin": "test-origin",
                    "upstream": "test-upstream",
                },
            ):
                bundle = run_test_sets(
                    TestSetRunSettings(
                        corpora=(("wcp", pack),),
                        targets=("0waf",),
                        rules_path=rules,
                        output_dir=output,
                        run_id="mock-run",
                        limit=10,
                    )
                )
            summary_path = output / "summary.json"
            report_path = output / "report.md"
            manifest_path = output / "manifest.json"
            self.assertTrue(summary_path.is_file())
            self.assertTrue(report_path.is_file())
            self.assertTrue(manifest_path.is_file())
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["kind"], "waf-bench-test-sets-report")
            self.assertFalse(summary["formal_report"])
            self.assertFalse(summary["site_importable"])
            self.assertEqual(summary["sampling"], {"limit": 10})
            self.assertEqual(
                scenario_labels,
                ["wcp"],
            )
            self.assertEqual(summary["datasets"][0]["id"], "wcp")
            self.assertIn("0waf", summary["datasets"][0]["results"])
            self.assertIn("raw/0waf-wcp.json", report_path.read_text(encoding="utf-8"))
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            summary_bytes = summary_path.read_bytes()
            self.assertEqual(
                manifest["files"]["summary"]["sha256"],
                hashlib.sha256(summary_bytes).hexdigest(),
            )
            self.assertEqual(bundle["summary_path"], str(summary_path))

    def test_run_test_sets_with_secvec_target_assembles_fair_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pack = make_pack(root / "wcp.wbcorpus")
            output = root / "out"
            secvec_resolution = {
                "name": "secvec",
                "site_target": "secvec",
                "product": "SecVec HTTP detector",
                "version": SECVEC_VERSION,
                "digest": "sha256:" + "a" * 64,
                "digest_kind": "binary_sha256",
                "source": {
                    "kind": "go-module",
                    "reference": "github.com/yaklang/secvec@v0.4.2",
                    "url": "https://github.com/yaklang/secvec",
                    "revision": SECVEC_REVISION,
                    "override": None,
                    "latest": False,
                    "resolved_at": "2026-01-01T00:00:00Z",
                },
                "process": {
                    "model": "single-go-process",
                    "runtime": "go",
                    "gomaxprocs": 12,
                    "plan_version": 1,
                    "model_sha256": {
                        "ranker": "1" * 64,
                        "request": "2" * 64,
                        "value": "3" * 64,
                        "review": "4" * 64,
                    },
                    "observed": True,
                },
                "detection": {
                    "limits": {
                        "max_regions": 8192,
                        "max_payload_bytes": 128 << 10,
                        "max_decode_bytes": 128 << 10,
                        "min_k": 2,
                        "max_k": 32,
                    },
                    "notes": [
                        "SecVec v0.4.2 admits at most 128 KiB of field payload by default."
                    ],
                },
                "missing_evidence": [],
            }

            def fake_build(tmp_dir, package, name, **kwargs):
                path = Path(tmp_dir) / name
                path.write_bytes(b"binary-" + name.encode("ascii"))
                return path

            class FakeSecVecBuildTarget:
                def __init__(self, build, **kwargs):
                    self.rss_pids = [4321]
                    self.rss_containers = []
                    self.target_port = 18080
                    self.resolution = secvec_resolution

                def __enter__(self):
                    return self

                def __exit__(self, exc_type, exc, tb):
                    return None

            fake_build_info = SecVecBuild(
                binary=root / "secvec-http-server",
                binary_sha256="c" * 64,
                module={
                    "path": "github.com/yaklang/secvec",
                    "version": SECVEC_VERSION,
                },
                metadata={
                    "representation": "HTTPWire1",
                    "gomaxprocs": 12,
                    "model_sha256": secvec_resolution["process"]["model_sha256"],
                },
                resolution=secvec_resolution,
            )

            def fake_replay(
                target_id,
                *,
                corpus_path,
                raw_path,
                settings,
                context,
                target_port,
                rss_containers,
                rss_pids=None,
                corpus_label,
                scenario_name,
                limit=None,
            ):
                payload = json.dumps(
                    {"target": target_id, "corpus": str(corpus_path)}
                ).encode("utf-8")
                raw_path.parent.mkdir(parents=True, exist_ok=True)
                raw_path.write_bytes(payload)
                raw_summary = {
                    "corpus": {
                        "total": 2,
                        "selected": 2,
                        "selected_black": 1,
                        "selected_white": 1,
                        "selection": "all",
                        "format": "waf-bench-corpus-v1",
                    }
                }
                metrics = target_metrics()
                metrics["rss_kib"] = target_metrics()["rss_kib"] | {
                    "containers": [],
                    "processes": list(rss_pids or []),
                    "method": "peak VmRSS sum sampled from /proc/<pid>/status during the replay",
                }
                return (
                    metrics,
                    raw_summary,
                    hashlib.sha256(payload).hexdigest(),
                )

            with mock.patch.object(
                runner.harness,
                "docker_available",
                side_effect=AssertionError("docker should not be required"),
            ), mock.patch.object(
                runner.harness, "require_tools"
            ), mock.patch.object(
                runner.harness, "build_go_binary", side_effect=fake_build
            ), mock.patch.object(
                runner,
                "build_secvec_server",
                return_value=fake_build_info,
            ), mock.patch.object(
                runner, "RunningSecVecTarget", FakeSecVecBuildTarget
            ), mock.patch.object(
                runner, "_replay_corpus", side_effect=fake_replay
            ), mock.patch.object(
                runner,
                "collect_environment",
                return_value={
                    "host": "test-host",
                    "cpu": "test-cpu",
                    "memory": "8 GiB",
                    "kernel": "test-kernel",
                    "docker": "test-docker",
                    "cpuset": "0-7",
                    "origin": "test-origin",
                    "upstream": "test-upstream",
                },
            ):
                bundle = run_test_sets(
                    TestSetRunSettings(
                        corpora=(("wcp", pack),),
                        targets=("secvec",),
                        output_dir=output,
                        run_id="secvec-mock-run",
                        concurrency=8,
                        nginx_workers=8,
                    )
                )
            summary = bundle["summary"]
            self.assertEqual([item["name"] for item in summary["targets"]], ["secvec"])
            scenario = summary["provenance"]["scenario"]
            self.assertEqual(scenario["client_concurrency"], 8)
            self.assertNotIn("nginx_workers", scenario)
            self.assertNotIn("target_workers", scenario)
            self.assertNotIn("secvec_workers", scenario)
            self.assertEqual(
                scenario["secvec_process_model"], "single-go-process"
            )
            self.assertEqual(scenario["secvec_gomaxprocs"], 12)
            self.assertIn("fairness", scenario)
            self.assertTrue(
                any(
                    item.get("name") == "waf-bench SecVec HTTP target server"
                    and item.get("sha256") == "c" * 64
                    for item in summary["provenance"]["inputs"]
                )
            )
            self.assertEqual(
                summary["datasets"][0]["results"]["secvec"]["metrics"][
                    "rss_kib"
                ]["processes"],
                [4321],
            )
            self.assertEqual(validate_test_set_report(summary), [])
            report = (output / "report.md").read_text(encoding="utf-8")
            self.assertIn(
                "Fairness: client concurrency 8; SecVec single Go process",
                report,
            )
            self.assertIn("The SecVec target is a real TCP HTTP/1.1 reverse proxy", report)
            self.assertIn("128 KiB", report)


if __name__ == "__main__":
    unittest.main()
