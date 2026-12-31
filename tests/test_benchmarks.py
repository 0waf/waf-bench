"""Pure unit tests for the containerized performance benchmark harness."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import bench_blazehttp, bench_performance, runtime, targets
from harness.errors import PerfFailure, UsageError

REPO_ROOT = Path(__file__).resolve().parents[1]


class DurationTests(unittest.TestCase):
    def test_parse_duration_seconds(self) -> None:
        self.assertEqual(runtime.parse_duration_seconds("3"), 3.0)
        self.assertEqual(runtime.parse_duration_seconds("3s"), 3.0)
        self.assertEqual(runtime.parse_duration_seconds("1m30s"), 90.0)
        self.assertEqual(runtime.parse_duration_seconds("500ms"), 0.5)
        self.assertEqual(runtime.parse_duration_seconds("0"), 0.0)
        self.assertEqual(runtime.parse_duration_seconds("0s"), 0.0)
        self.assertEqual(runtime.parse_duration_seconds("0ms"), 0.0)
        for invalid in ("", "abc", "-1", "1x", "1.2.3s", "s"):
            self.assertIsNone(runtime.parse_duration_seconds(invalid), invalid)

    def test_normalize_duration(self) -> None:
        self.assertEqual(runtime.normalize_duration("3"), "3s")
        self.assertEqual(runtime.normalize_duration("500ms"), "500ms")


class SettingsTests(unittest.TestCase):
    def test_performance_defaults_and_overrides(self) -> None:
        defaults = bench_performance.parse_settings({})
        self.assertEqual(defaults.duration, "3s")
        self.assertEqual(defaults.concurrency, 8)
        self.assertEqual(defaults.nginx_workers, 12)
        self.assertEqual(defaults.timeout, "60s")
        self.assertEqual(defaults.pack_load_runs, 3)
        self.assertEqual(defaults.body_16m_requests, 1)
        self.assertEqual(defaults.body_16m_concurrency, 1)
        self.assertEqual(defaults.cc_duration, "3s")
        self.assertEqual(defaults.observe_duration, "3s")
        self.assertIs(defaults.ban_only, False)

        custom = bench_performance.parse_settings(
            {
                "DURATION": "500ms",
                "CONCURRENCY": "4",
                "NGINX_WORKERS": "2",
                "TIMEOUT": "30",
                "PACK_LOAD_RUNS": "1",
                "BODY_16M_REQUESTS": "0",
                "BODY_16M_CONCURRENCY": "2",
                "CC_DURATION": "0",
                "OBSERVE_DURATION": "0s",
                "BAN_ONLY": "1",
            }
        )
        self.assertEqual(custom.duration, "500ms")
        self.assertEqual(custom.nginx_workers, 2)
        self.assertEqual(custom.timeout, "30s")
        self.assertEqual(custom.body_16m_requests, 0)
        self.assertEqual(custom.cc_duration, "")
        self.assertEqual(custom.observe_duration, "")
        self.assertIs(custom.ban_only, True)

    def test_performance_rejects_invalid_settings(self) -> None:
        invalid = [
            {"DURATION": "0"},
            {"DURATION": "abc"},
            {"CONCURRENCY": "0"},
            {"NGINX_WORKERS": "0"},
            {"PACK_LOAD_RUNS": "-1"},
            {"BODY_16M_REQUESTS": "-1"},
            {"CC_DURATION": "abc"},
            {"OBSERVE_DURATION": "1x"},
            {"TIMEOUT": "0"},
            {"BAN_ONLY": "maybe"},
        ]
        for env in invalid:
            with self.subTest(env=env), self.assertRaises(UsageError):
                bench_performance.parse_settings(env)

    def test_blazehttp_defaults_and_overrides(self) -> None:
        defaults = bench_blazehttp.parse_settings({})
        self.assertIsNone(defaults.corpus_dir)
        self.assertEqual(defaults.nginx_workers, 12)
        self.assertEqual(defaults.client_concurrency, 64)
        self.assertEqual(defaults.runs, 2)
        self.assertEqual(defaults.warmup_runs, 1)
        self.assertEqual(defaults.block_level, "low")
        self.assertIsNone(defaults.limit)
        self.assertEqual(defaults.timeout, "60s")
        self.assertEqual(defaults.rps_duration, "10s")

        custom = bench_blazehttp.parse_settings(
            {
                "WAF_CORPUS_DIR": "/tmp/corpus",
                "WAF_BENCH_RULES": "/tmp/rules.json",
                "NGINX_WORKERS": "2",
                "CLIENT_CONCURRENCY": "8",
                "RUNS": "1",
                "WARMUP_RUNS": "0",
                "BLOCK_LEVEL": "high",
                "LIMIT": "200",
                "TIMEOUT": "30s",
                "RPS_DURATION": "3s",
            }
        )
        self.assertEqual(custom.corpus_dir, Path("/tmp/corpus"))
        self.assertEqual(custom.rules_path, Path("/tmp/rules.json"))
        self.assertEqual(custom.nginx_workers, 2)
        self.assertEqual(custom.limit, 200)
        self.assertEqual(custom.rps_duration, "3s")

        disabled = bench_blazehttp.parse_settings({"RPS_DURATION": "0"})
        self.assertEqual(disabled.rps_duration, "")

    def test_blazehttp_rejects_invalid_settings(self) -> None:
        invalid = [
            {"NGINX_WORKERS": "0"},
            {"CLIENT_CONCURRENCY": "x"},
            {"RUNS": "0"},
            {"WARMUP_RUNS": "-1"},
            {"BLOCK_LEVEL": "extreme"},
            {"LIMIT": "0"},
            {"TIMEOUT": "0"},
            {"RPS_DURATION": "abc"},
        ]
        for env in invalid:
            with self.subTest(env=env), self.assertRaises(UsageError):
                bench_blazehttp.parse_settings(env)


class ConfigRenderingTests(unittest.TestCase):
    def test_performance_configs_use_container_paths(self) -> None:
        http_conf, nginx_conf = bench_performance.render_configs(
            nginx_port=18001,
            upstream_port=18002,
            nginx_workers=8,
        )
        self.assertIn("waf_pack /test/perf.pack;", http_conf)
        self.assertIn("waf_config_file /test/http.conf;", http_conf)
        self.assertIn("waf_ban_zone waf_ban 16m;", http_conf)
        self.assertIn("waf_ban_sock /tmp/waf-perf/ban.sock;", http_conf)
        self.assertIn("waf_ban_event_interval 60;", http_conf)
        self.assertIn("listen 127.0.0.1:18001;", http_conf)
        self.assertIn("upstream waf_perf_upstream {", http_conf)
        self.assertIn("server 127.0.0.1:18002;", http_conf)
        self.assertIn("keepalive 128;", http_conf)
        self.assertIn("proxy_pass http://waf_perf_upstream;", http_conf)
        self.assertIn("client_body_buffer_size 20m;", http_conf)
        self.assertNotIn("proxy_pass http://127.0.0.1:", http_conf)
        self.assertIn(
            "client_body_temp_path /tmp/waf-perf/client_body_temp;",
            http_conf,
        )
        self.assertIn("location = /body/header_only_allow {", http_conf)
        self.assertIn("location = /body/stream_allow {", http_conf)
        self.assertIn("location = /body/stream_block {", http_conf)
        self.assertIn("location = /body/stream_16k_allow {", http_conf)
        self.assertIn("location = /body/stream_256k_allow {", http_conf)
        self.assertIn("location = /body/stream_limit256k_allow {", http_conf)
        self.assertIn("location = /body/buffer_allow {", http_conf)
        self.assertIn("location = /body/buffer_block {", http_conf)
        self.assertIn("location = /body/buffer_limit256k_allow {", http_conf)
        self.assertIn("location = /body/buffer_limit1m_allow {", http_conf)
        self.assertIn("waf_body_mode buffer;", http_conf)
        self.assertIn("waf_body_window 16k;", http_conf)
        self.assertIn("waf_body_overlap 2k;", http_conf)
        self.assertIn("waf_body_window 256k;", http_conf)
        self.assertIn("waf_body_overlap 16k;", http_conf)
        self.assertIn("waf_body_stream_limit 256k;", http_conf)
        self.assertIn("waf_body_stream_limit 1m;", http_conf)
        self.assertIn("proxy_request_buffering on;", http_conf)
        self.assertNotIn(str(REPO_ROOT), http_conf)
        self.assertIn(
            "load_module /usr/local/nginx/modules/ngx_http_waf_module.so;",
            nginx_conf,
        )
        self.assertIn("worker_processes 8;", nginx_conf)
        self.assertIn("daemon off;", nginx_conf)
        self.assertIn("include /test/http.conf;", nginx_conf)

    def test_ban_scenarios_cover_manual_auto_and_scopes(self) -> None:
        scenarios = bench_performance._ban_scenarios(
            "http://127.0.0.1:18000",
            bench_performance.parse_settings({}),
        )
        by_name = {scenario.name: scenario for scenario in scenarios}
        expected = {
            "header_waf_ban_disabled": 200,
            "header_waf_manual_1k_miss": 200,
            "header_waf_manual_4k_miss": 200,
            "header_waf_manual_4k_hit": 403,
            "header_waf_manual_4k_global_hit": 403,
            "header_waf_auto_on_allow": 200,
            "header_waf_auto_hit": 403,
            "header_waf_auto_global_hit": 403,
            "header_waf_auto_offense": 403,
        }
        self.assertEqual(set(by_name), set(expected))
        for name, status in expected.items():
            self.assertEqual(by_name[name].expected_status, status, name)
            self.assertIsNotNone(by_name[name].ban_state, name)
        self.assertEqual(
            by_name["header_waf_manual_4k_hit"].ban_state.manual_count,
            4096,
        )
        self.assertTrue(
            by_name["header_waf_manual_4k_hit"].ban_state.manual_match
        )
        self.assertEqual(
            by_name["header_waf_manual_4k_global_hit"].ban_state.manual_scope,
            "global",
        )
        self.assertEqual(
            by_name["header_waf_auto_global_hit"].ban_state.auto_hit,
            "global",
        )
        self.assertEqual(
            by_name["header_waf_auto_offense"].ban_state.policy_threshold,
            100_000,
        )

    def test_blazehttp_configs_render_workers_and_paths(self) -> None:
        http_conf, nginx_conf = bench_blazehttp.render_configs(
            nginx_port=18101,
            upstream_port=18102,
            nginx_workers=8,
            worker_connections=1024,
        )
        self.assertIn("waf_config_file /test/http.conf;", http_conf)
        self.assertIn("waf_pack /test/site_waf.pack;", http_conf)
        self.assertIn("waf_site site_waf;", http_conf)
        self.assertIn("upstream waf_blazehttp_upstream {", http_conf)
        self.assertIn("keepalive 128;", http_conf)
        self.assertIn("server 127.0.0.1:18102;", http_conf)
        self.assertIn("listen 127.0.0.1:18101;", http_conf)
        self.assertIn("client_body_buffer_size 20m;", http_conf)
        self.assertIn("worker_processes 8;", nginx_conf)
        self.assertIn("worker_connections 1024;", nginx_conf)
        self.assertIn("daemon off;", nginx_conf)


class PathValidationTests(unittest.TestCase):
    def test_keep_output_must_be_outside_repo_and_directory(self) -> None:
        self.assertIsNone(bench_blazehttp.parse_keep_output(""))
        for path in (REPO_ROOT, REPO_ROOT / "perf-out"):
            with self.subTest(path=path), self.assertRaises(UsageError):
                bench_blazehttp.parse_keep_output(str(path))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            self.assertEqual(
                bench_blazehttp.parse_keep_output(str(tmp_path / "out")),
                (tmp_path / "out").resolve(),
            )
            file_path = tmp_path / "file"
            file_path.write_text("x", encoding="utf-8")
            with self.assertRaises(UsageError):
                bench_blazehttp.parse_keep_output(str(file_path))

    def test_performance_output_path_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            self.assertEqual(
                bench_performance.parse_output_path(str(tmp_path / "summary.md")),
                tmp_path / "summary.md",
            )
            with self.assertRaises(UsageError):
                bench_performance.parse_output_path(str(tmp_path))
            with self.assertRaises(UsageError):
                bench_performance.parse_output_path(
                    str(tmp_path / "missing" / "summary.md")
                )


class HarnessTests(unittest.TestCase):
    def test_allocate_ports(self) -> None:
        ports = runtime.allocate_ports(4)
        self.assertEqual(len(ports), 4)
        self.assertEqual(len(set(ports)), 4)
        for forbidden in runtime.DEFAULT_FORBIDDEN_PORTS:
            self.assertNotIn(forbidden, ports)

    def test_missing_pid_is_dead(self) -> None:
        self.assertFalse(runtime.pid_alive(999_999_999))
        self.assertTrue(runtime.wait_pids_gone([999_999_999], timeout=0.1))

    def test_perf_session_cleans_workspace_and_image(self) -> None:
        image = targets.ApplianceImage(
            image="waf-perf-unit:latest",
            image_id="sha256:abc",
            owned=True,
            digest="sha256:def",
        )
        with mock.patch.object(
            runtime, "resolve_appliance_image", return_value=image
        ) as resolve, mock.patch.object(runtime, "remove_image") as remove:
            with runtime.PerfSession("waf-perf-unit-") as session:
                tmp = session.tmp
                self.assertTrue(tmp.is_dir())
                self.assertTrue(session.workdir.is_dir())
                self.assertEqual(session.image, image)
                resolved = json.loads((tmp / "image.json").read_text(encoding="utf-8"))
                self.assertEqual(resolved["image_id"], "sha256:abc")
                self.assertEqual(resolved["digest"], "sha256:def")
                resolve.assert_called_once()
            self.assertFalse(tmp.exists())
            remove.assert_called_once_with(image)

    def test_perf_session_dumps_diagnostics_on_failure(self) -> None:
        image = targets.ApplianceImage(
            image="waf-perf-unit:latest",
            image_id="sha256:abc",
            owned=True,
        )
        with mock.patch.object(
            runtime, "resolve_appliance_image", return_value=image
        ), mock.patch.object(runtime, "dump_diagnostics") as dump, mock.patch.object(
            runtime, "remove_image"
        ):
            with self.assertRaises(RuntimeError):
                with runtime.PerfSession(
                    "waf-perf-unit-",
                    diagnostic_files=(("extra log", "extra.log", 10),),
                ) as session:
                    tmp = session.tmp
                    raise RuntimeError("boom")
            dump.assert_called_once()
            self.assertEqual(
                dump.call_args.kwargs["extra_files"],
                (("extra log", tmp / "extra.log", 10),),
            )
            self.assertFalse(tmp.exists())

    def test_fetch_status_writes_body_and_rejects_non_200(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "status.json"
            with mock.patch.object(
                runtime,
                "http_request",
                return_value=(200, b'{"ok":true}'),
            ):
                runtime.fetch_status(
                    "http://127.0.0.1:1/__waf/status",
                    destination,
                )
            self.assertEqual(destination.read_bytes(), b'{"ok":true}')

            with mock.patch.object(
                runtime,
                "http_request",
                return_value=(500, b""),
            ):
                with self.assertRaises(runtime.PerfFailure):
                    runtime.fetch_status(
                        "http://127.0.0.1:1/__waf/status",
                        destination,
                    )

    def test_go_version_parses_and_falls_back(self) -> None:
        success = subprocess.CompletedProcess(
            ["go", "version"],
            0,
            "go version go1.25.0 linux/amd64\n",
            "",
        )
        failure = subprocess.CompletedProcess(["go", "version"], 1, "", "err")
        with mock.patch.object(runtime, "run_command", return_value=success):
            self.assertEqual(runtime.go_version(), "go1.25.0")
        with mock.patch.object(runtime, "run_command", return_value=failure):
            self.assertEqual(runtime.go_version(), "unknown")

    def test_runtime_dir_is_private_and_symlinks_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runtime_dir = runtime.prepare_runtime_dir(root / "run")
            self.assertEqual(runtime_dir.stat().st_mode & 0o777, 0o700)
            for name in runtime.RUNTIME_DIR_NAMES:
                self.assertEqual(
                    (runtime_dir / name).stat().st_mode & 0o777,
                    0o700,
                )
            link_root = root / "run-link"
            link_root.symlink_to(runtime_dir)
            with self.assertRaises(PerfFailure):
                runtime.prepare_runtime_dir(link_root)
            bad_root = root / "bad-run"
            bad_root.mkdir()
            victim = root / "victim"
            victim.mkdir()
            (bad_root / "client_body_temp").symlink_to(victim)
            with self.assertRaises(PerfFailure):
                runtime.prepare_runtime_dir(bad_root)

    def test_host_log_reads_and_writes_do_not_follow_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_text = "HOST-SECRET-DO-NOT-LEAK"
            victim = root / "host-secret.txt"
            victim.write_text(secret_text, encoding="utf-8")
            run_dir = runtime.prepare_runtime_dir(root / "nginx-run")
            error_link = run_dir / "error.log"
            error_link.symlink_to(victim)
            with self.assertRaises(PerfFailure):
                runtime.read_regular_file_bytes(error_link)
            stderr = io.StringIO()
            with mock.patch.object(sys, "stderr", stderr):
                self.assertFalse(runtime.dump_file("NGINX error log", error_link))
            self.assertNotIn(secret_text, stderr.getvalue())

            host_log = run_dir / "container.log"
            host_log.symlink_to(victim)
            host_logs = runtime.prepare_host_log_dir(root / "nginx-run-logs")
            (host_logs / "container.log").write_text(
                "diagnostic container log", encoding="utf-8"
            )
            stderr = io.StringIO()
            with mock.patch.object(sys, "stderr", stderr):
                runtime.dump_diagnostics(root, None)
            self.assertIn("diagnostic container log", stderr.getvalue())
            self.assertNotIn(secret_text, stderr.getvalue())
            self.assertEqual(victim.read_text(encoding="utf-8"), secret_text)
            self.assertTrue(host_log.is_symlink())

            runtime.safe_write_text(host_log, "safe container log")
            self.assertEqual(victim.read_text(encoding="utf-8"), secret_text)
            self.assertTrue(runtime.regular_file_exists(host_log))
            self.assertEqual(host_log.read_text(encoding="utf-8"), "safe container log")

            source = root / "bantool"
            source.write_bytes(b"tool-bytes")
            copy_dest = run_dir / "bantool"
            copy_dest.symlink_to(victim)
            runtime.safe_copy_file(source, copy_dest, mode=0o755)
            self.assertEqual(victim.read_text(encoding="utf-8"), secret_text)
            self.assertEqual(copy_dest.read_bytes(), b"tool-bytes")
            self.assertEqual(copy_dest.stat().st_mode & 0o777, 0o755)

    def test_nginx_failure_logs_isolated_from_container_mount(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            victim = root / "victim.txt"
            victim.write_text("original-host-content", encoding="utf-8")

            def fake_run_command(args, *, timeout=None, **kwargs):
                values = [str(item) for item in args]
                if values[:2] == ["docker", "run"]:
                    return subprocess.CompletedProcess(values, 0, "container-id\n", "")
                if values[:2] == ["docker", "logs"]:
                    return subprocess.CompletedProcess(
                        values, 0, "container log line\n", ""
                    )
                if values[:2] == ["docker", "inspect"]:
                    return subprocess.CompletedProcess(values, 1, "", "no such")
                return subprocess.CompletedProcess(values, 0, "", "")

            with mock.patch.object(
                runtime, "run_command", side_effect=fake_run_command
            ), mock.patch.object(
                runtime,
                "wait_for_http",
                side_effect=PerfFailure("not ready"),
            ):
                container = runtime.NginxContainer(
                    "waf-perf-unit:latest",
                    workdir=root / "work",
                    conf_name="nginx.conf",
                    ready_url="http://127.0.0.1:1/",
                    runtime_dir=root / "nginx-run",
                )
                container_mount_log = container.runtime_dir / "container.log"
                container_mount_log.symlink_to(victim)
                with self.assertRaises(PerfFailure):
                    container.__enter__()

            self.assertEqual(victim.read_text(encoding="utf-8"), "original-host-content")
            self.assertTrue(container_mount_log.is_symlink())
            persisted = container.logs_dir / "container.log"
            self.assertTrue(persisted.is_file())
            self.assertIn("container log line", persisted.read_text(encoding="utf-8"))
            self.assertNotEqual(persisted.parent, container.runtime_dir)

    def test_keep_output_skips_symlinked_container_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tmp_dir = root / "tmp"
            (tmp_dir / "results").mkdir(parents=True)
            (tmp_dir / "results" / "summary.json").write_text(
                "{}", encoding="utf-8"
            )
            victim = root / "host-secret.txt"
            victim.write_text("HOST-SECRET", encoding="utf-8")
            run_dir = tmp_dir / "nginx-run"
            run_dir.mkdir()
            (run_dir / "error.log").symlink_to(victim)
            keep = root / "keep"
            bench_blazehttp._copy_keep_output(tmp_dir, keep)
            self.assertTrue((keep / "summary.json").is_file())
            self.assertFalse((keep / "error.log").exists())
            self.assertEqual(victim.read_text(encoding="utf-8"), "HOST-SECRET")


class CliTests(unittest.TestCase):
    def _run_script(
        self,
        script: str,
        *args: str,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / script), *args],
            cwd=str(REPO_ROOT),
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )

    def test_help(self) -> None:
        for script in ("bench-performance.py", "bench-blazehttp.py"):
            with self.subTest(script=script):
                result = self._run_script(script, "--help")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("--require", result.stdout)
                self.assertNotIn("NGINX_SRC", result.stdout)

    def test_missing_docker_skip_and_require(self) -> None:
        with tempfile.TemporaryDirectory() as empty_path:
            env = {
                "PATH": empty_path,
                "HOME": os.environ.get("HOME", ""),
            }
            for script in ("bench-performance.py", "bench-blazehttp.py"):
                with self.subTest(script=script):
                    skipped = self._run_script(script, env=env)
                    self.assertEqual(skipped.returncode, 0, skipped.stderr)
                    self.assertIn("SKIP: Docker is unavailable", skipped.stdout)

                    required = self._run_script(script, "--require", env=env)
                    self.assertEqual(required.returncode, 1)
                    self.assertIn("FAIL: --require was set", required.stderr)


if __name__ == "__main__":
    unittest.main()
