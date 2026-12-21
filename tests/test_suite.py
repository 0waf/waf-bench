"""Unit tests for the live four-target suite and its target helpers."""

from __future__ import annotations

import base64
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import aes128, suite
from harness.adapters.aawaf import configure_benchmark_vhost
from harness.adapters.safeline import (
    encrypt_login_password,
    parse_reset_password,
)
from harness.errors import PerfFailure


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
        )
        command = suite._sanitized_command(settings)
        self.assertIn("--nginx-workers", command)
        index = command.index("--nginx-workers")
        self.assertEqual(command[index + 1], "24")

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
        missing = subprocess.run(
            [sys.executable, str(script)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(missing.returncode, 2)
        self.assertIn("external rules catalog is required", missing.stderr)


if __name__ == "__main__":
    unittest.main()
