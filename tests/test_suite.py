"""Unit tests for the live four-target suite and its target helpers."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import aes128, suite
from harness.corpus_pack import CorpusPackWriter
from harness.report import render_markdown_report
from harness.adapters.aawaf import configure_benchmark_vhost
from harness.adapters.safeline import (
    encrypt_login_password,
    parse_reset_password,
)
from harness.errors import PerfFailure

REPO_ROOT = Path(__file__).resolve().parents[1]


class AesTests(unittest.TestCase):
    def test_aes128_cbc_pkcs7_known_vector(self) -> None:
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        encrypted = aes128.encrypt_cbc_pkcs7(key, iv, plaintext)
        self.assertEqual(
            encrypted.hex(),
            "7649abac8119b246cee98e9b12e9197d"
            "8964e0b149c10b7b682e6e39aaeb731c",
        )

    def test_aes128_rejects_bad_sizes(self) -> None:
        with self.assertRaises(ValueError):
            aes128.encrypt_cbc_pkcs7(b"short", b"0" * 16, b"x")
        with self.assertRaises(ValueError):
            aes128.encrypt_cbc_pkcs7(b"0" * 16, b"short", b"x")


class SafeLineBootstrapTests(unittest.TestCase):
    def test_parse_reset_password_strips_ansi(self) -> None:
        output = "\x1b[92m[INFO] Initial username：admin\x1b[0m\n" \
            "\x1b[92m[INFO] Initial password：pa55word!\x1b[0m\n"
        self.assertEqual(parse_reset_password(output), "pa55word!")
        self.assertEqual(
            parse_reset_password("[INFO] Initial password: abc123"),
            "abc123",
        )
        self.assertIsNone(parse_reset_password("no password here"))

    def test_encrypt_login_password_envelope(self) -> None:
        key = "0123456789abcdef"
        password = "s3cret"
        encoded = encrypt_login_password(password, key)
        raw = base64.b64decode(encoded)
        self.assertGreaterEqual(len(raw), 32)
        iv_text = raw[:16]
        self.assertEqual(len(iv_text), 16)
        int(iv_text, 16)
        expected = aes128.encrypt_cbc_pkcs7(
            key.encode(),
            iv_text,
            password.encode(),
        )
        self.assertEqual(raw[16:], expected)
        with self.assertRaises(PerfFailure):
            encrypt_login_password(password, "short-key")


class AaWafVhostTests(unittest.TestCase):
    def test_configure_benchmark_vhost_disables_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / "program"
            vhost = program / "nginx" / "conf.d" / "vhost"
            vhost.mkdir(parents=True)
            (vhost / "0.default.conf").write_text("listen 80;\n", encoding="utf-8")
            (vhost / "0.0default.conf").write_text(
                "listen 443 ssl;\n", encoding="utf-8"
            )
            result = configure_benchmark_vhost(
                program,
                site_port=18083,
                upstream_url="http://192.0.2.10:18084/",
            )
            self.assertEqual(result.name, "99-waf-bench.conf")
            self.assertTrue(result.is_file())
            content = result.read_text(encoding="utf-8")
            self.assertIn("listen 127.0.0.1:18083;", content)
            self.assertNotIn("listen 18083;", content)
            self.assertIn("server 192.0.2.10:18084;", content)
            self.assertIn("keepalive 128;", content)
            self.assertIn("proxy_pass http://waf_bench_upstream;", content)
            self.assertIn('proxy_set_header Connection "";', content)
            remaining = sorted(path.name for path in vhost.glob("*.conf"))
            self.assertEqual(remaining, ["99-waf-bench.conf"])
            backup = program.parent / "vhost-defaults-backup"
            self.assertTrue((backup / "0.default.conf").is_file())
            self.assertTrue((backup / "0.0default.conf").is_file())


class SuiteHelperTests(unittest.TestCase):
    def test_go_build_env_disables_vcs_stamping(self) -> None:
        env = suite.go_build_env({"GOFLAGS": "-mod=mod", "EXISTING": "1"})
        self.assertEqual(env["GOWORK"], "off")
        self.assertEqual(
            env["GOFLAGS"], "-mod=readonly -buildvcs=false"
        )
        self.assertEqual(env["EXISTING"], "1")

    def test_pick_free_subnet_prefix(self) -> None:
        self.assertEqual(suite.pick_free_subnet_prefix([]), "172.30.200")
        used = ["172.30.200.0/24", "172.30.201.0/24"]
        self.assertEqual(suite.pick_free_subnet_prefix(used), "172.30.202")
        overlapping = [f"172.30.{index}.0/24" for index in range(200, 255)]
        self.assertEqual(suite.pick_free_subnet_prefix(overlapping), "172.31.200")

    def test_parse_memory_kib(self) -> None:
        self.assertEqual(suite.parse_memory_kib("12.5MiB"), 12800.0)
        self.assertEqual(suite.parse_memory_kib("1.5GiB"), 1572864.0)
        self.assertEqual(suite.parse_memory_kib("512KiB"), 512.0)
        self.assertEqual(suite.parse_memory_kib("0B"), 0.0)
        self.assertIsNone(suite.parse_memory_kib("weird"))
        self.assertIsNone(suite.parse_memory_kib("1XB"))

    def test_allocate_port_defaults_to_loopback(self) -> None:
        with mock.patch.object(
            suite, "net_allocate_ports", return_value=[23456]
        ) as allocate:
            self.assertEqual(suite.allocate_port(), 23456)
        self.assertEqual(allocate.call_args.kwargs["bind"], "127.0.0.1")

    def test_metrics_from_replay_uses_full_conservative_medians(self) -> None:
        def run(rps: float, detection: float, fp: float, accuracy: float):
            return {
                "requests_per_sec": rps,
                "latency_ms": {
                    "mean": 2.0,
                    "p50": 1.0,
                    "p95": 3.0,
                    "p99": 4.0,
                },
                "metrics": {
                    "full": {
                        "conservative": {
                            "detection_rate": detection,
                            "fp_rate": fp,
                            "accuracy": accuracy,
                        }
                    }
                },
            }

        summary = {
            "runs": [
                run(100.0, 0.5, 0.01, 0.9),
                run(140.0, 0.7, 0.03, 0.95),
            ]
        }
        metrics = suite.metrics_from_replay(
            summary,
            rss_kib=2048.0,
            rss_containers=["demo"],
        )
        self.assertAlmostEqual(metrics["detection"]["value"], 0.6)
        self.assertAlmostEqual(metrics["false_positive_rate"]["value"], 0.02)
        self.assertAlmostEqual(metrics["accuracy"]["value"], 0.925)
        self.assertAlmostEqual(metrics["rps"]["value"], 120.0)
        self.assertAlmostEqual(metrics["latency_ms"]["value"]["mean"], 2.0)
        self.assertEqual(metrics["rss_kib"]["value"], 2048.0)
        self.assertEqual(metrics["rss_kib"]["containers"], ["demo"])
        with self.assertRaises(PerfFailure):
            suite.metrics_from_replay({"runs": []}, rss_kib=1.0, rss_containers=["a"])
        with self.assertRaises(PerfFailure):
            suite.metrics_from_replay(
                {"runs": [run(100.0, 0.5, 0.01, 0.9)]},
                rss_kib=0.0,
                rss_containers=["a"],
            )

        labeled = suite.metrics_from_replay(
            {"runs": [run(100.0, 0.5, 0.01, 0.9)]},
            rss_kib=1024.0,
            rss_containers=["demo"],
            scenario_label="WCP full-corpus keep-alive replay",
        )
        self.assertEqual(
            labeled["rps"]["scenario"], "WCP full-corpus keep-alive replay"
        )
        self.assertEqual(
            labeled["latency_ms"]["scenario"],
            "WCP full-corpus keep-alive replay",
        )

    def test_rss_sampler_parses_docker_stats(self) -> None:
        output = subprocess.CompletedProcess(
            ["docker"],
            0,
            "waf-a\t100.5MiB / 1GiB\nwaf-b\t1GiB / 2GiB\n",
            "",
        )
        sampler = suite.RssSampler(["waf-a", "waf-b"])
        with mock.patch.object(suite, "run_command", return_value=output):
            sampler.sample_once()
        self.assertEqual(len(sampler.samples), 1)
        self.assertAlmostEqual(sampler.peak_kib, 100.5 * 1024 + 1024 * 1024)

    def test_rss_sampler_reads_process_vmrss(self) -> None:
        sampler = suite.RssSampler([], pids=[4242, 4243])
        with mock.patch.object(
            suite, "read_process_rss_kib", side_effect=[512.0, 768.0]
        ):
            sampler.sample_once()
        self.assertEqual(len(sampler.samples), 1)
        self.assertEqual(sampler.peak_kib, 1280.0)

    def test_parse_proc_status_vmrss(self) -> None:
        status = (
            "Name:\tsecvec-http-server\n"
            "VmPeak:\t 100000 kB\n"
            "VmRSS:\t  61204 kB\n"
            "Threads:\t8\n"
        )
        self.assertEqual(suite.parse_proc_status_rss_kib(status), 61204.0)
        self.assertIsNone(suite.parse_proc_status_rss_kib("Name:\tmissing\n"))

    def test_metrics_from_replay_records_process_rss(self) -> None:
        def run(rps: float) -> dict[str, object]:
            return {
                "requests_per_sec": rps,
                "latency_ms": {
                    "mean": 1.0,
                    "p50": 1.0,
                    "p95": 2.0,
                    "p99": 3.0,
                },
                "metrics": {
                    "full": {
                        "conservative": {
                            "detection_rate": 0.5,
                            "fp_rate": 0.01,
                            "accuracy": 0.75,
                        }
                    }
                },
            }

        metrics = suite.metrics_from_replay(
            {"runs": [run(100.0)]},
            rss_kib=2048.0,
            rss_containers=[],
            rss_pids=[4242],
        )
        self.assertEqual(metrics["rss_kib"]["containers"], [])
        self.assertEqual(metrics["rss_kib"]["processes"], [4242])
        self.assertIn("VmRSS", metrics["rss_kib"]["method"])

    def test_count_worker_processes_from_top(self) -> None:
        output = "\n".join(
            [
                "nginx: master process nginx -g daemon off;",
                "nginx: worker process",
                "nginx: worker process",
                "nginx: worker process is shutting down",
                "nginx: worker process",
                "tcd service",
            ]
        )
        self.assertEqual(suite.count_worker_processes_from_top(output), 3)

    def test_sanitized_command_records_nginx_workers(self) -> None:
        settings = suite.SuiteSettings(
            corpus_dir=Path("."),
            rules_path=Path("."),
            rules_source="test",
            output_dir=Path("."),
            nginx_workers=24,
            extra_limit=500,
        )
        command = suite._sanitized_command(settings)
        self.assertIn("--nginx-workers", command)
        index = command.index("--nginx-workers")
        self.assertEqual(command[index + 1], "24")
        extra_index = command.index("--extra-limit")
        self.assertEqual(command[extra_index + 1], "500")

    def test_target_options_apply_nginx_workers_to_every_target(self) -> None:
        settings = suite.SuiteSettings(
            corpus_dir=Path("."),
            rules_path=Path("."),
            rules_source="test",
            output_dir=Path("."),
            nginx_workers=8,
            env={"WAF_BENCH_SAFELINE_SUBNET_PREFIX": "172.30.200"},
        )
        for target_id in suite.TARGET_ORDER:
            options = suite._target_options(
                target_id,
                settings,
                target_port=18081,
            )
            self.assertEqual(options.extra.get("nginx_workers"), 8)

    def test_cli_help_and_validation(self) -> None:
        script = Path(__file__).resolve().parents[1] / "scripts" / "bench-four-targets.py"
        result = subprocess.run(
            [sys.executable, str(script), "--help"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--rules", result.stdout)
        self.assertIn("--output-dir", result.stdout)
        self.assertIn("--safeline-compose-sha256", result.stdout)
        self.assertIn("--safeline-trust-compose", result.stdout)
        self.assertIn("--extra-corpus", result.stdout)
        self.assertIn("--extra-limit", result.stdout)
        missing = subprocess.run(
            [sys.executable, str(script)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(missing.returncode, 2)
        self.assertIn("external rules catalog is required", missing.stderr)


class ExtraCorpusSuiteTests(unittest.TestCase):
    def _pack(self, path: Path, *, dataset_id: str = "wcp", name: str = "Demo WCP") -> Path:
        with CorpusPackWriter(
            path,
            dataset_id=dataset_id,
            name=name,
            version="v1",
            source="https://example.invalid/demo",
            revision="abc123",
            projection="test-http-v1",
        ) as writer:
            writer.add(
                "demo/1",
                "black",
                b"GET /block HTTP/1.1\r\nHost: x\r\n\r\n",
            )
            writer.add(
                "demo/2",
                "white",
                b"GET /allow HTTP/1.1\r\nHost: x\r\n\r\n",
            )
        return path

    def test_parse_extra_corpus_specs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pack = self._pack(root / "wcp.wbcorpus")
            parsed = suite.parse_extra_corpus_specs([f"wcp={pack}"])
            self.assertEqual(parsed, (("wcp", pack.resolve()),))
            with self.assertRaises(suite.UsageError):
                suite.parse_extra_corpus_specs(["wcp"])
            with self.assertRaises(suite.UsageError):
                suite.parse_extra_corpus_specs([f"wrong={pack}"])
            with self.assertRaises(suite.UsageError):
                suite.parse_extra_corpus_specs([f"wcp={pack}", f"wcp={pack}"])
            blaze = self._pack(
                root / "blazehttp.wbcorpus",
                dataset_id="blazehttp",
                name="BlazeHTTP copy",
            )
            with self.assertRaises(suite.UsageError):
                suite.parse_extra_corpus_specs([f"blazehttp={blaze}"])
            synthetic = self._pack(
                root / "synthetic.wbcorpus",
                dataset_id="synthetic",
                name="Synthetic Demo",
            )
            with self.assertRaises(suite.UsageError):
                suite.parse_extra_corpus_specs([f"synthetic={synthetic}"])

    def test_scenario_label_uses_limit_qualifier(self) -> None:
        self.assertEqual(
            suite._scenario_label("wcp", full=True),
            "wcp full-corpus keep-alive replay",
        )
        self.assertEqual(
            suite._scenario_label("wcp", full=False),
            "wcp sampled keep-alive replay",
        )

    def test_replay_corpus_labels_selection_from_replay_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corpus = root / "wcp.wbcorpus"
            corpus.write_bytes(b"corpus")
            rules = root / "rules.json"
            rules.write_text("{}", encoding="utf-8")
            settings = suite.SuiteSettings(
                corpus_dir=corpus,
                rules_path=rules,
                rules_source="test",
                output_dir=root / "out",
                extra_limit=10,
                synthetic=False,
            )
            context = suite.SuiteContext(
                work_dir=root / "work",
                raw_dir=root / "raw",
                replay_bin=root / "replay",
                upstream_bin=root / "upstream",
                replay_sha256="1" * 64,
                upstream_sha256="2" * 64,
            )

            class FakeSampler:
                peak_kib = 1024.0

                def __init__(self, containers):
                    self.containers = containers

                def sample_once(self):
                    return None

                def start(self):
                    return None

                def stop(self):
                    return None

            for selection, expected in (
                ("all", "wcp full-corpus keep-alive replay"),
                ("proportional_by_label", "wcp sampled keep-alive replay"),
            ):
                raw_path = root / "raw" / f"0waf-{selection}.json"

                def fake_run(command, timeout, raw_path=raw_path, selection=selection):
                    output = Path(command[command.index("--out") + 1])
                    output.parent.mkdir(parents=True, exist_ok=True)
                    output.write_text(
                        json.dumps(
                            {
                                "corpus": {"selection": selection},
                                "runs": [
                                    {
                                        "metrics": {
                                            "full": {
                                                "conservative": {
                                                    "detection_rate": 0.5,
                                                    "fp_rate": 0.0,
                                                    "accuracy": 0.75,
                                                }
                                            }
                                        },
                                        "requests_per_sec": 100.0,
                                        "latency_ms": {
                                            "mean": 1.0,
                                            "p50": 1.0,
                                            "p95": 2.0,
                                            "p99": 3.0,
                                        },
                                    }
                                ],
                            }
                        ),
                        encoding="utf-8",
                    )
                    return subprocess.CompletedProcess(command, 0, "", "")

                with mock.patch.object(suite, "RssSampler", FakeSampler), mock.patch.object(
                    suite, "run_command", side_effect=fake_run
                ):
                    metrics, raw_summary, digest = suite._replay_corpus(
                        "0waf",
                        corpus_path=corpus,
                        raw_path=raw_path,
                        settings=settings,
                        context=context,
                        target_port=18080,
                        rss_containers=["waf"],
                        corpus_label="external test set wcp",
                        scenario_name="wcp",
                        limit=10,
                    )
                self.assertEqual(metrics["rps"]["scenario"], expected)
                self.assertEqual(raw_summary["corpus"]["selection"], selection)
                self.assertEqual(len(digest), 64)

    def test_replay_corpus_rejects_nonpositive_limit_before_sampling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = suite.SuiteSettings(
                corpus_dir=root,
                rules_path=root / "rules.json",
                rules_source="test",
                output_dir=root / "out",
                synthetic=False,
            )
            context = suite.SuiteContext(
                work_dir=root / "work",
                raw_dir=root / "raw",
                replay_bin=root / "replay",
                upstream_bin=root / "upstream",
                replay_sha256="1" * 64,
                upstream_sha256="2" * 64,
            )
            with mock.patch.object(
                suite, "RssSampler", side_effect=AssertionError("sampler started")
            ):
                with self.assertRaises(PerfFailure):
                    suite._replay_corpus(
                        "0waf",
                        corpus_path=root / "corpus.wbcorpus",
                        raw_path=root / "raw" / "0waf.json",
                        settings=settings,
                        context=context,
                        target_port=18080,
                        rss_containers=["waf"],
                        corpus_label="test",
                        scenario_name="test",
                        limit=0,
                    )

    def test_build_summary_input_records_extra_corpus_results(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corpus = root / "blazehttp"
            corpus.mkdir()
            (corpus / "1.black").write_bytes(
                b"GET /block HTTP/1.1\r\nHost: x\r\n\r\n"
            )
            (corpus / "1.white").write_bytes(
                b"GET /allow HTTP/1.1\r\nHost: x\r\n\r\n"
            )
            (corpus / ".commit").write_text("deadbeef\n", encoding="utf-8")
            pack = self._pack(root / "wcp.wbcorpus")
            rules = root / "rules.json"
            rules.write_text("{}", encoding="utf-8")
            settings = suite.SuiteSettings(
                corpus_dir=corpus,
                rules_path=rules,
                rules_source="test rules",
                output_dir=root / "out",
                extra_corpora=(("wcp", pack),),
                extra_limit=250,
                synthetic=False,
            )
            context = suite.SuiteContext(
                work_dir=root / "work",
                raw_dir=root / "raw",
                replay_bin=root / "replay",
                upstream_bin=root / "upstream",
                replay_sha256="1" * 64,
                upstream_sha256="2" * 64,
            )
            metrics = {
                "detection": {"status": "measured", "value": 0.5},
                "false_positive_rate": {"status": "measured", "value": 0.01},
                "accuracy": {"status": "measured", "value": 0.75},
                "rps": {"status": "measured", "value": 100.0},
                "latency_ms": {
                    "status": "measured",
                    "value": {"mean": 1.0, "p50": 1.0, "p95": 2.0, "p99": 3.0},
                },
                "rss_kib": {"status": "measured", "value": 1024.0},
            }
            raw_summary = {
                "corpus": {
                    "total": 2,
                    "selected": 2,
                    "format": "waf-bench-corpus-v1",
                    "effective_exclusions": {"exclusions": []},
                }
            }
            measurements = {}
            for target_id in suite.TARGET_ORDER:
                resolution: dict[str, object] = {"name": target_id}
                if target_id == "0waf":
                    resolution["rules"] = {
                        "source": "test rules",
                        "version": "rules-v1",
                        "sha256": "c" * 64,
                        "count": 2,
                    }
                measurements[target_id] = suite.TargetMeasurement(
                    target_id=target_id,
                    resolution=resolution,
                    metrics=metrics,
                    raw_summary=raw_summary,
                    raw_sha256="d" * 64,
                    rss_containers=[],
                    worker_processes=8,
                    extra_measurements={
                        "wcp": suite.ExtraMeasurement(
                            name="wcp",
                            metrics=metrics,
                            raw_summary=raw_summary,
                            raw_sha256="e" * 64,
                        )
                    },
                )
            environment = {
                "host": "test-host",
                "cpu": "test-cpu",
                "memory": "8 GiB",
                "kernel": "test-kernel",
                "docker": "test-docker",
                "cpuset": "0-7",
                "origin": "test-origin",
                "upstream": "test-upstream",
            }
            with mock.patch.object(
                suite, "collect_environment", return_value=environment
            ):
                summary = suite.build_summary_input(
                    settings,
                    context,
                    measurements,
                    date="2026-01-02",
                    run_id="test-extra-corpus",
                )
            self.assertEqual(
                [item["id"] for item in summary["datasets"]],
                ["blazehttp", "wcp"],
            )
            extra = summary["datasets"][1]
            self.assertEqual(extra["sampling"], {"limit": 250})
            self.assertEqual(
                extra["selected"],
                {target_id: 2 for target_id in suite.TARGET_ORDER},
            )
            self.assertEqual(set(extra["results"]), set(suite.TARGET_ORDER))
            for target_id in suite.TARGET_ORDER:
                self.assertEqual(
                    extra["results"][target_id]["detection"]["value"], 0.5
                )
            dataset_hashes = {
                item["name"]: item["sha256"]
                for item in summary["hashes"]["datasets"]
            }
            self.assertEqual(dataset_hashes["Demo WCP"], extra["sha256"])
            raw_paths = {
                item["path"] for item in summary["hashes"]["raw_results"]
            }
            self.assertIn("raw-results/0waf-wcp.json", raw_paths)
            self.assertTrue(
                any(
                    item.get("name") == "Demo WCP"
                    and item.get("reference") == "wcp.wbcorpus"
                    for item in summary["provenance"]["inputs"]
                )
            )
            extra_provenance = summary["provenance"]["scenario"][
                "extra_datasets"
            ]
            self.assertEqual(extra_provenance[0]["name"], "wcp")

    def test_markdown_renders_external_dataset_results(self) -> None:
        summary = {
            "run_id": "demo-run",
            "status": "partial",
            "complete": False,
            "date": "2026-01-02",
            "environment": {},
            "targets": [],
            "ruleset": {},
            "datasets": [
                {
                    "name": "Demo WCP",
                    "version": "v1",
                    "source": "https://example.invalid/wcp",
                    "projection": "test-http-v1",
                    "samples": 2,
                    "black": 1,
                    "white": 1,
                    "results": {
                        "0waf": {
                            "detection": {"status": "measured", "value": 0.9},
                            "false_positive_rate": {
                                "status": "measured",
                                "value": 0.0,
                            },
                            "accuracy": {"status": "measured", "value": 0.95},
                            "rps": {"status": "measured", "value": 1000.0},
                            "latency_ms": {
                                "status": "measured",
                                "value": {
                                    "mean": 1.0,
                                    "p50": 0.9,
                                    "p95": 1.4,
                                    "p99": 1.8,
                                },
                            },
                            "rss_kib": {
                                "status": "measured",
                                "value": 1024.0,
                            },
                        }
                    },
                }
            ],
            "metrics": {},
            "provenance": {},
            "hashes": {},
        }
        markdown = render_markdown_report(summary)
        self.assertIn("## External test sets", markdown)
        self.assertIn("### Demo WCP (v1)", markdown)
        self.assertIn("90.00%", markdown)


class BenchReleaseForwardingTests(unittest.TestCase):
    def test_dry_run_forwards_extra_corpora_without_shadowing_primary_corpus(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corpus = root / "blazehttp"
            corpus.mkdir()
            rules = root / "rules.json"
            rules.write_text("{}", encoding="utf-8")
            compose = root / "compose.yaml"
            compose.write_text("services: {}\n", encoding="utf-8")
            pack = root / "wcp.wbcorpus"
            pack.write_bytes(b"placeholder")
            result = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "bench-release.py"),
                    "--0waf-image",
                    "0waf/0waf:v0.1.10",
                    "--rules",
                    str(rules),
                    "--corpus",
                    str(corpus),
                    "--extra-corpus",
                    f"wcp={pack}",
                    "--extra-limit",
                    "50",
                    "--safeline-compose-path",
                    str(compose),
                    "--output-dir",
                    str(root / "report"),
                    "--raw-dir",
                    str(root / "raw"),
                    "--native-raw-dir",
                    str(root / "native-raw"),
                    "--dry-run",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = result.stdout.splitlines()
            four_target = next(
                line for line in lines if "scripts/bench-four-targets.py" in line
            )
            native = next(
                line for line in lines if "scripts/bench-native-nginx.py" in line
            )
            self.assertIn(f"--extra-corpus wcp={pack}", four_target)
            self.assertIn("--extra-limit 50", four_target)
            self.assertIn(f"--corpus {corpus}", native)
            self.assertNotIn(f"wcp={pack}", native)


if __name__ == "__main__":
    unittest.main()
