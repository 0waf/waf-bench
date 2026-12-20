"""Mock-only tests for the native Nginx performance baseline helpers."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from harness import native_nginx
from harness.adapters import docker as docker_utils
from harness.errors import PerfFailure

SHA_1 = "sha256:" + "1" * 64
SHA_2 = "sha256:" + "2" * 64


class NativeNginxConfigTests(unittest.TestCase):
    def test_parse_nginx_version(self) -> None:
        self.assertEqual(
            native_nginx.parse_nginx_version(
                "nginx version: nginx/1.30.6\n"
            ),
            "1.30.6",
        )
        self.assertEqual(
            native_nginx.parse_nginx_version("nginx version: nginx/1.29.2"),
            "1.29.2",
        )
        self.assertIsNone(native_nginx.parse_nginx_version("unknown"))

    def test_render_config_pins_workers_and_proxy_keepalive(self) -> None:
        config = native_nginx.render_config(
            listen_port=18081,
            upstream_port=18082,
            nginx_workers=8,
        )
        self.assertIn("worker_processes 8;", config)
        self.assertIn("listen 127.0.0.1:18081;", config)
        self.assertIn("server 127.0.0.1:18082;", config)
        self.assertIn("keepalive 128;", config)
        self.assertIn("client_body_buffer_size 20m;", config)
        self.assertIn('proxy_set_header Connection "";', config)
        self.assertNotIn("waf_", config)
        with self.assertRaises(PerfFailure):
            native_nginx.render_config(
                listen_port=1,
                upstream_port=2,
                nginx_workers=0,
            )

    def test_resolve_image_records_version_and_digest(self) -> None:
        image = docker_utils.DockerImage(
            ref="nginx:1.30.6",
            image_id=SHA_1,
            digest=SHA_2,
            repo_digests=("nginx@" + SHA_2,),
            repo_tags=("nginx:1.30.6",),
            env=("NGINX_VERSION=1.30.6",),
        )
        with mock.patch.object(
            docker_utils, "ensure_image", return_value=image
        ), mock.patch.object(
            docker_utils,
            "probe_image",
            return_value="nginx version: nginx/1.30.6\n",
        ):
            resolution = native_nginx.resolve_image("nginx:1.30.6")
        self.assertEqual(resolution["version"], "1.30.6")
        self.assertEqual(resolution["digest"], SHA_2)
        self.assertEqual(resolution["digest_kind"], "repo_digest")
        self.assertIn(
            "probe:nginx -v=nginx/1.30.6",
            resolution["version_evidence"],
        )

    def test_cli_help(self) -> None:
        script = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "bench-native-nginx.py"
        )
        result = subprocess.run(
            [sys.executable, str(script), "--help"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--report-dir", result.stdout)
        self.assertIn("--nginx-workers", result.stdout)


if __name__ == "__main__":
    unittest.main()
