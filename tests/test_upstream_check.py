"""Tests for non-0waf upstream freshness checks."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import upstream_check


class UpstreamCheckTests(unittest.TestCase):
    def test_secvec_compares_semver_tags(self) -> None:
        with mock.patch.object(
            upstream_check,
            "_git_ls_remote_tags",
            return_value=["v0.4.0", "v0.4.2", "v0.4.10"],
        ):
            result = upstream_check.check_secvec()
        self.assertEqual(result["latest"], "v0.4.10")
        self.assertEqual(result["status"], "update_available")
        with mock.patch.object(
            upstream_check,
            "_git_ls_remote_tags",
            return_value=["v0.4.0", "v0.4.2"],
        ):
            result = upstream_check.check_secvec()
        self.assertEqual(result["status"], "up_to_date")

    def test_safeline_compares_compose_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            compose = Path(tmp) / "compose.yaml"
            compose.write_bytes(b"services: {}\n")
            expected = upstream_check._sha256_bytes(compose.read_bytes())
            with mock.patch.object(
                upstream_check,
                "_http_get",
                return_value=compose.read_bytes(),
            ):
                result = upstream_check.check_safeline(
                    {"WAF_BENCH_SAFELINE_COMPOSE": str(compose)}
                )
            self.assertEqual(result["status"], "up_to_date")
            with mock.patch.object(
                upstream_check, "_http_get", return_value=b"updated\n"
            ):
                result = upstream_check.check_safeline(
                    {
                        "WAF_BENCH_SAFELINE_COMPOSE": str(compose),
                        "WAF_BENCH_SAFELINE_COMPOSE_SHA256": expected,
                    }
                )
            self.assertEqual(result["status"], "update_available")

    def test_aawaf_compares_remote_size_and_last_modified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "package.tar.gz"
            local.write_bytes(b"abc")
            result = upstream_check._compare_aawaf_package(
                local,
                {
                    "content-length": "3",
                    "last-modified": "Wed, 25 Nov 2020 08:21:01 GMT",
                },
            )
            self.assertEqual(result["status"], "up_to_date")
            result = upstream_check._compare_aawaf_package(
                local,
                {
                    "content-length": "4",
                    "last-modified": "Wed, 25 Nov 2020 08:21:01 GMT",
                },
            )
            self.assertEqual(result["status"], "update_available")
            self.assertEqual(result["reason"], "size_changed")
            result = upstream_check._compare_aawaf_package(
                local,
                {
                    "content-length": "3",
                    "last-modified": "Wed, 25 Nov 2030 08:21:01 GMT",
                },
            )
            self.assertEqual(result["status"], "update_available")
            self.assertEqual(result["reason"], "last_modified_newer")

    def test_nginx_stable_tag_ignores_mainline_minor(self) -> None:
        latest = upstream_check._latest_stable_nginx_tag(
            ["1.30.8", "1.30.9", "1.31.11", "1.31.9"],
            current_minor=30,
        )
        self.assertEqual(latest, "1.30.9")

    def test_modsecurity_and_nginx_compare_reference_digests(self) -> None:
        reference = {
            "targets": [
                {
                    "id": "modsecurity",
                    "version": "4.32.0",
                    "digest": "sha256:" + "a" * 64,
                },
                {
                    "id": "nginx",
                    "version": "1.30.9",
                    "digest": "sha256:" + "b" * 64,
                },
            ]
        }
        with mock.patch.object(
            upstream_check,
            "_docker_hub_json",
            return_value={"digest": "sha256:" + "a" * 64},
        ):
            result = upstream_check.check_modsecurity({}, reference)
        self.assertEqual(result["status"], "up_to_date")
        with (
            mock.patch.object(
                upstream_check,
                "_docker_hub_tag_names",
                return_value=["1.30.9"],
            ),
            mock.patch.object(
                upstream_check,
                "_docker_hub_json",
                return_value={"digest": "sha256:" + "b" * 64},
            ),
        ):
            result = upstream_check.check_nginx({}, reference)
        self.assertEqual(result["status"], "up_to_date")
        with (
            mock.patch.object(
                upstream_check,
                "_docker_hub_tag_names",
                return_value=["1.30.9", "1.30.10"],
            ),
            mock.patch.object(
                upstream_check,
                "_docker_hub_json",
                return_value={"digest": "sha256:" + "b" * 64},
            ),
        ):
            result = upstream_check.check_nginx({}, reference)
        self.assertEqual(result["status"], "update_available")
        self.assertEqual(result["latest_stable"], "1.30.10")

    def test_run_checks_aggregates_updates_and_errors(self) -> None:
        def fake_secvec() -> dict[str, object]:
            return {"status": "up_to_date"}

        def fake_safeline(env: dict[str, str]) -> dict[str, object]:
            return {"status": "update_available"}

        def fake_aawaf(env: dict[str, str]) -> dict[str, object]:
            return {"status": "up_to_date"}

        def fake_modsecurity(
            env: dict[str, str], reference: dict[str, object] | None
        ) -> dict[str, object]:
            raise RuntimeError("network down")

        def fake_nginx(
            env: dict[str, str], reference: dict[str, object] | None
        ) -> dict[str, object]:
            return {"status": "up_to_date"}

        with (
            mock.patch.object(upstream_check, "check_secvec", fake_secvec),
            mock.patch.object(upstream_check, "check_safeline", fake_safeline),
            mock.patch.object(upstream_check, "check_aawaf", fake_aawaf),
            mock.patch.object(
                upstream_check, "check_modsecurity", fake_modsecurity
            ),
            mock.patch.object(upstream_check, "check_nginx", fake_nginx),
        ):
            result = upstream_check.run_upstream_checks({})
        self.assertEqual(result["status"], "updates_available")
        self.assertEqual(result["updates_available"], ["safeline"])
        self.assertIn("modsecurity", result["incomplete"])
        json.dumps(result)


if __name__ == "__main__":
    unittest.main()
