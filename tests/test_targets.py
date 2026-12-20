"""Unit tests for target images, external rules, Pack building, and policies."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from harness import (
    POLICY_FIXTURE,
    bench_blazehttp,
    bench_performance,
    policy,
    runtime,
    targets,
)
from harness.errors import PerfFailure, PerfSkip


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(["docker"], returncode, stdout, stderr)


def inspect_json(
    image_id="sha256:abc",
    repo_digests=("0waf/0waf@sha256:digest",),
):
    return json.dumps(
        [{"Id": image_id, "RepoDigests": list(repo_digests)}]
    )


class ImageInspectionTests(unittest.TestCase):
    def test_inspect_records_image_id_and_digest(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return completed(0, inspect_json())

        with mock.patch.object(targets, "run_command", side_effect=fake_run):
            info = targets.inspect_docker_image("0waf/0waf:v0.1.0")

        self.assertEqual(info.image, "0waf/0waf:v0.1.0")
        self.assertEqual(info.image_id, "sha256:abc")
        self.assertEqual(info.digest, "sha256:digest")
        self.assertFalse(info.owned)
        self.assertEqual(
            calls,
            [["docker", "image", "inspect", "0waf/0waf:v0.1.0"]],
        )
        self.assertEqual(info.to_dict()["digest"], "sha256:digest")

    def test_inspect_uses_ref_digest_and_rejects_bad_output(self):
        with mock.patch.object(
            targets,
            "run_command",
            return_value=completed(0, inspect_json(repo_digests=())),
        ):
            info = targets.inspect_docker_image(
                "0waf/0waf@sha256:pinned"
            )
        self.assertEqual(info.digest, "sha256:pinned")

        with mock.patch.object(
            targets,
            "run_command",
            return_value=completed(1, "", "No such image"),
        ):
            with self.assertRaises(PerfFailure) as raised:
                targets.inspect_docker_image("0waf/0waf:v0.1.0")
        self.assertIn("docker image inspect failed", str(raised.exception))

        with mock.patch.object(
            targets,
            "run_command",
            return_value=completed(0, "not-json"),
        ):
            with self.assertRaises(PerfFailure):
                targets.inspect_docker_image("0waf/0waf:v0.1.0")

    def test_resolve_appliance_image_defaults_and_env_override(self):
        info = targets.ApplianceImage(
            image="0waf/0waf:v0.1.0",
            image_id="sha256:abc",
        )
        with mock.patch.object(
            targets, "ensure_local_image", return_value=info
        ) as ensure:
            self.assertEqual(targets.resolve_appliance_image(env={}), info)
            ensure.assert_called_once_with("0waf/0waf:latest", refresh=True)

            ensure.reset_mock()
            custom = targets.ApplianceImage(
                image="local/0waf:dev",
                image_id="sha256:def",
            )
            ensure.return_value = custom
            self.assertEqual(
                targets.resolve_appliance_image(
                    env={"WAF_BENCH_0WAF_IMAGE": "local/0waf:dev"}
                ),
                custom,
            )
            ensure.assert_called_once_with("local/0waf:dev", refresh=False)

            ensure.reset_mock()
            ensure.return_value = info
            self.assertEqual(
                targets.resolve_appliance_image(env={"WAF_BENCH_OFFLINE": "1"}),
                info,
            )
            ensure.assert_called_once_with("0waf/0waf:latest", refresh=False)

    def test_resolve_never_calls_docker_build(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append(args)
            return completed(0, inspect_json())

        with mock.patch.object(targets, "run_command", side_effect=fake_run):
            info = targets.resolve_appliance_image(env={})
        self.assertEqual(info.image, "0waf/0waf:latest")
        self.assertIn(["docker", "pull", "0waf/0waf:latest"], calls)
        self.assertIn(
            ["docker", "image", "inspect", "0waf/0waf:latest"], calls
        )
        for args in calls:
            self.assertNotIn("build", args)

    def test_ensure_local_image_pulls_when_missing(self):
        info = targets.ApplianceImage(
            image="0waf/0waf:v0.1.0",
            image_id="sha256:abc",
        )
        with mock.patch.object(
            targets,
            "inspect_docker_image",
            side_effect=[PerfFailure("missing"), info],
        ), mock.patch.object(
            targets, "pull_docker_image", return_value=completed(0)
        ) as pull:
            self.assertEqual(
                targets.ensure_local_image("0waf/0waf:v0.1.0"),
                info,
            )
        pull.assert_called_once_with("0waf/0waf:v0.1.0")

        with mock.patch.object(
            targets,
            "inspect_docker_image",
            side_effect=PerfFailure("missing"),
        ), mock.patch.object(
            targets,
            "pull_docker_image",
            return_value=completed(1, "", "network down"),
        ):
            with self.assertRaises(PerfFailure) as raised:
                targets.ensure_local_image("0waf/0waf:v0.1.0")
        self.assertIn("pull failed", str(raised.exception))
        self.assertIn("WAF_BENCH_0WAF_IMAGE", str(raised.exception))

    def test_shared_images_are_not_removed(self):
        info = targets.ApplianceImage(
            image="0waf/0waf:v0.1.0",
            image_id="sha256:abc",
            owned=False,
        )
        with mock.patch.object(runtime, "run_command") as run:
            runtime.remove_image(info)
        run.assert_not_called()


class RulesResolutionTests(unittest.TestCase):
    def test_rules_from_env_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "rules.json"
            rules.write_text('{"rules": []}\n', encoding="utf-8")
            self.assertEqual(
                targets.resolve_rules_file(
                    env={"WAF_BENCH_RULES": str(rules)}
                ),
                rules.resolve(),
            )
            self.assertEqual(
                targets.resolve_rules_file(rules, env={}),
                rules.resolve(),
            )
            self.assertEqual(
                bench_blazehttp.parse_settings(
                    {"WAF_BENCH_RULES": str(rules)}
                ).rules_path,
                rules,
            )
            self.assertEqual(
                bench_performance.parse_settings(
                    {"WAF_BENCH_RULES": str(rules)}
                ).rules_path,
                rules,
            )

    def test_missing_rules_produce_skip_hint(self):
        with self.assertRaises(PerfSkip) as raised:
            targets.resolve_rules_file(env={})
        message = str(raised.exception)
        self.assertIn("WAF_BENCH_RULES", message)
        self.assertIn("--rules", message)

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            with self.assertRaises(PerfSkip) as raised:
                targets.resolve_rules_file(missing, env={})
        self.assertIn(str(missing), str(raised.exception))

    def test_blazehttp_prerequisites_require_rules_and_go(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            corpus.mkdir()
            (corpus / "sample.white").write_text("GET / HTTP/1.1\r\n\r\n", encoding="utf-8")
            settings = bench_blazehttp.parse_settings(
                {"WAF_CORPUS_DIR": str(corpus)}
            )
            with mock.patch.object(
                runtime, "docker_available", return_value=(True, "")
            ):
                with self.assertRaises(PerfSkip) as raised:
                    bench_blazehttp._check_prerequisites(settings)
            self.assertIn("WAF_BENCH_RULES", str(raised.exception))

            rules = Path(tmp) / "rules.json"
            rules.write_text("{}\n", encoding="utf-8")
            settings = bench_blazehttp.parse_settings(
                {
                    "WAF_CORPUS_DIR": str(corpus),
                    "WAF_BENCH_RULES": str(rules),
                }
            )
            with mock.patch.object(
                runtime, "docker_available", return_value=(True, "")
            ), mock.patch.object(runtime, "require_tools") as require_tools, (
                mock.patch.object(runtime, "require_proc")
            ):
                bench_blazehttp._check_prerequisites(settings)
            require_tools.assert_called_once_with(
                ["go", runtime.c_compiler()]
            )
            self.assertNotIn("make", require_tools.call_args.args[0])

    def test_performance_main_skips_without_rules(self):
        env = {"PATH": os.environ.get("PATH", "")}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            runtime, "docker_available", return_value=(True, "")
        ), redirect_stdout(io.StringIO()) as stdout, redirect_stderr(
            io.StringIO()
        ):
            code = bench_performance.main([])
        self.assertEqual(code, 0)
        self.assertIn("SKIP:", stdout.getvalue())
        self.assertIn("WAF_BENCH_RULES", stdout.getvalue())


class PackCheckToolTests(unittest.TestCase):
    def test_resolve_from_binary_and_tools_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "waf-pack-check"
            binary.write_text("#!/bin/sh\n", encoding="utf-8")
            binary.chmod(0o755)
            self.assertEqual(
                targets.resolve_pack_check(
                    Path(tmp),
                    env={"WAF_PACK_CHECK_BIN": str(binary)},
                ),
                binary.resolve(),
            )
            self.assertEqual(
                targets.resolve_pack_check(
                    Path(tmp),
                    env={"LIBWAF_TOOLS_DIR": tmp},
                ),
                binary.resolve(),
            )

            binary.chmod(0o644)
            with self.assertRaises(PerfFailure):
                targets.resolve_pack_check(
                    Path(tmp),
                    env={"WAF_PACK_CHECK_BIN": str(binary)},
                )
            with self.assertRaises(PerfFailure):
                targets.resolve_pack_check(
                    Path(tmp),
                    env={"LIBWAF_TOOLS_DIR": tmp},
                )

    def test_extract_from_tools_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            calls = []

            def fake_run(args, **kwargs):
                calls.append(args)
                if args[:3] == ["docker", "image", "inspect"]:
                    return completed(0, inspect_json("sha256:tools"))
                if args[:2] == ["docker", "create"]:
                    return completed(0, "container-123\n")
                if args[:2] == ["docker", "cp"]:
                    Path(args[-1]).write_text("#!/bin/sh\n", encoding="utf-8")
                    return completed(0)
                if args[:2] == ["docker", "rm"]:
                    return completed(0)
                raise AssertionError(args)

            with mock.patch.object(targets, "run_command", side_effect=fake_run):
                path = targets.resolve_pack_check(tmp_dir, env={})

            self.assertEqual(path, tmp_dir / "waf-pack-check")
            self.assertTrue(path.is_file())
            self.assertTrue(os.access(path, os.X_OK))
            self.assertTrue((tmp_dir / "tools-image.json").is_file())
            cp_call = next(
                args for args in calls if args[:2] == ["docker", "cp"]
            )
            self.assertEqual(
                cp_call[2],
                "container-123:/usr/local/bin/waf-pack-check",
            )

    def test_extract_failure_is_reported_as_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                targets,
                "run_command",
                return_value=completed(1, "", "image not found"),
            ):
                with self.assertRaises(PerfSkip) as raised:
                    targets.resolve_pack_check(Path(tmp), env={})
        message = str(raised.exception)
        self.assertIn("waf-pack-check is unavailable", message)
        self.assertIn("WAF_PACK_CHECK_BIN", message)
        self.assertIn("0waf/libwaf-tools:v0.1.0", message)


class PackBuildTests(unittest.TestCase):
    def test_build_pack_in_image_mounts_temp_and_uses_wafd(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            policy_path = tmp_dir / "policy.json"
            rules_path = tmp_dir / "external-rules.json"
            out_path = tmp_dir / "out" / "site.pack"
            policy_path.write_text('{"sites": []}\n', encoding="utf-8")
            rules_path.write_text('{"rules": []}\n', encoding="utf-8")
            calls = []

            def fake_run(args, **kwargs):
                calls.append(args)
                volume = args[args.index("-v") + 1]
                host, container = volume.split(":", 1)
                self.assertEqual(container, "/work")
                (Path(host) / "pack.out").write_bytes(b"pack-bytes")
                return completed(0, '{"format_version": 2}\n')

            with mock.patch.object(targets, "run_command", side_effect=fake_run):
                result = targets.build_pack_in_image(
                    "0waf/0waf:v0.1.0",
                    policy_path=policy_path,
                    rules_path=rules_path,
                    out_path=out_path,
                    tmp_dir=tmp_dir,
                )

            self.assertEqual(result.returncode, 0)
            self.assertEqual(out_path.read_bytes(), b"pack-bytes")
            args = calls[0]
            self.assertEqual(args[:2], ["docker", "run"])
            self.assertIn("--rm", args)
            self.assertIn("--network", args)
            self.assertEqual(args[args.index("--network") + 1], "none")
            self.assertEqual(args[args.index("--entrypoint") + 1], "/usr/local/bin/wafd")
            self.assertIn("0waf/0waf:v0.1.0", args)
            self.assertIn("pack", args)
            self.assertIn("--policy", args)
            self.assertIn("--rules", args)
            self.assertIn("--out", args)
            self.assertIn("/work/policy.json", args)
            self.assertIn("/work/rules.json", args)
            self.assertIn("/work/pack.out", args)
            self.assertNotIn(str(rules_path), args)

    def test_build_pack_failure_and_missing_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            policy_path = tmp_dir / "policy.json"
            rules_path = tmp_dir / "rules.json"
            policy_path.write_text("{}\n", encoding="utf-8")
            rules_path.write_text("{}\n", encoding="utf-8")
            out_path = tmp_dir / "site.pack"
            with mock.patch.object(
                targets,
                "run_command",
                return_value=completed(1, "", "pack failed"),
            ):
                result = targets.build_pack_in_image(
                    "0waf/0waf:v0.1.0",
                    policy_path=policy_path,
                    rules_path=rules_path,
                    out_path=out_path,
                    tmp_dir=tmp_dir,
                )
            self.assertEqual(result.returncode, 1)
            self.assertFalse(out_path.exists())

            with self.assertRaises(PerfFailure):
                targets.build_pack_in_image(
                    "0waf/0waf:v0.1.0",
                    policy_path=policy_path,
                    rules_path=tmp_dir / "missing-rules.json",
                    out_path=out_path,
                    tmp_dir=tmp_dir,
                )

    def test_bench_performance_build_pack_uses_policy_and_external_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            workdir = tmp_dir / "work"
            workdir.mkdir()
            rules = tmp_dir / "rules.json"
            rules.write_text('{"rules": []}\n', encoding="utf-8")

            def fake_build(image, *, policy_path, rules_path, out_path, tmp_dir):
                self.assertEqual(image, "0waf/0waf:v0.1.0")
                self.assertEqual(rules_path, rules)
                policy_doc = json.loads(policy_path.read_text(encoding="utf-8"))
                self.assertEqual(len(policy_doc["sites"]), 4)
                out_path.write_bytes(b"perf-pack")
                return completed(
                    0,
                    json.dumps(
                        {
                            "format_version": 2,
                            "vuln_rules": 12,
                            "size_bytes": len(b"perf-pack"),
                            "pack_sha256": "sha256:file",
                            "payload_sha256": "sha256:payload",
                            "build_id": "build-1",
                        }
                    ),
                )

            with mock.patch.object(
                targets, "build_pack_in_image", side_effect=fake_build
            ), mock.patch.object(
                runtime,
                "perf_tool",
                return_value=completed(0, "sha256:payload\n"),
            ):
                pack_path, payload_sha, vuln_rules = (
                    bench_performance._build_pack(
                        tmp_dir,
                        "0waf/0waf:v0.1.0",
                        rules,
                        workdir,
                    )
                )
            self.assertEqual(pack_path, workdir / "perf.pack")
            self.assertEqual(payload_sha, "sha256:payload")
            self.assertEqual(vuln_rules, 12)

    def test_bench_blazehttp_build_pack_uses_policy_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            workdir = tmp_dir / "work"
            workdir.mkdir()
            rules = tmp_dir / "rules.json"
            rules.write_text('{"rules": []}\n', encoding="utf-8")
            pack_check = tmp_dir / "waf-pack-check"
            pack_check.write_text("#!/bin/sh\n", encoding="utf-8")
            pack_check.chmod(0o755)
            perf_calls = []

            def fake_build(image, *, policy_path, rules_path, out_path, tmp_dir):
                self.assertEqual(image, "0waf/0waf:v0.1.0")
                self.assertEqual(rules_path, rules)
                out_path.write_bytes(b"site-pack")
                return completed(
                    0,
                    json.dumps(
                        {
                            "format_version": 2,
                            "vuln_rules": 9,
                            "size_bytes": len(b"site-pack"),
                            "pack_sha256": "sha256:file",
                            "payload_sha256": "sha256:payload",
                            "build_id": "build-1",
                        }
                    ),
                )

            def fake_perf_tool(name, *args, check=True):
                perf_calls.append((name, args))
                if name == "pack_verify.py" and args[0] == "build-meta":
                    Path(args[2]).write_text(
                        json.dumps({"payload_sha256": "sha256:payload"}),
                        encoding="utf-8",
                    )
                    return completed(0)
                if name == "pack_verify.py" and args[0] == "meta-payload":
                    return completed(0, "sha256:payload\n")
                return completed(0)

            with mock.patch.object(
                targets, "build_pack_in_image", side_effect=fake_build
            ), mock.patch.object(
                runtime, "perf_tool", side_effect=fake_perf_tool
            ), mock.patch.object(
                runtime, "run_command", return_value=completed(0, "ok\n")
            ):
                payload_sha = bench_blazehttp._build_pack(
                    tmp_dir,
                    image="0waf/0waf:v0.1.0",
                    rules_path=rules,
                    pack_check=pack_check,
                    workdir=workdir,
                    block_level="high",
                )
            self.assertEqual(payload_sha, "sha256:payload")
            prepare = next(call for call in perf_calls if call[0] == "prepare_policy.py")
            self.assertEqual(prepare[1][0], POLICY_FIXTURE)


class PolicyFixtureTests(unittest.TestCase):
    def test_public_policy_fixture_is_self_contained(self):
        self.assertTrue(POLICY_FIXTURE.is_file())
        document = json.loads(POLICY_FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual([site["id"] for site in document["sites"]], ["site_waf"])
        site = document["sites"][0]
        self.assertEqual(site["mode"], "enforce")
        self.assertIs(site["policy"]["waf"]["common"]["enabled"], True)
        self.assertIs(site["policy"]["waf"]["vuln"]["enabled"], True)
        self.assertEqual(site["policy"]["waf"]["body"]["mode"], "stream")

    def test_bench_policy_generation_is_self_contained(self):
        document = policy.bench_policy("allow-token", "block-token", "observe-token")
        sites = {site["id"]: site for site in document["sites"]}
        self.assertEqual(
            set(sites),
            {
                "site_perf_allow",
                "site_perf_block",
                "site_perf_observe",
                "site_perf_cc",
            },
        )
        self.assertEqual(
            sites["site_perf_allow"]["rules"][0]["literal"],
            "allow-token",
        )
        self.assertEqual(
            sites["site_perf_block"]["rules"][0]["literal"],
            "block-token",
        )
        self.assertEqual(sites["site_perf_observe"]["mode"], "observe")
        self.assertEqual(
            sites["site_perf_observe"]["rules"][0]["literal"],
            "observe-token",
        )
        cc_policy = sites["site_perf_cc"]["policy"]
        self.assertIs(cc_policy["cc"]["enabled"], True)
        self.assertEqual(cc_policy["cc"]["rules"][0]["id"], "perf.cc.ip")
        for site in sites.values():
            body = site["policy"]["waf"]["body"]
            self.assertEqual(body["window_bytes"], 65536)
            self.assertEqual(body["overlap_bytes"], 4096)
            self.assertEqual(body["stream_limit"], 16777216)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bench-policy.json"
            policy.write_bench_policy(path, "a", "b", "c")
            written = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(written["sites"]), 4)


class EntrypointHelpTests(unittest.TestCase):
    def test_help_lists_external_inputs_without_legacy_build_flags(self):
        repo_root = Path(__file__).resolve().parents[1]
        for script in ("bench-blazehttp.py", "bench-performance.py"):
            result = subprocess.run(
                [sys.executable, str(repo_root / "scripts" / script), "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for expected in (
                "WAF_BENCH_0WAF_IMAGE",
                "WAF_BENCH_OFFLINE",
                "WAF_BENCH_RULES",
                "WAF_PACK_CHECK_BIN",
                "LIBWAF_TOOLS_DIR",
                "0waf/0waf:latest",
            ):
                self.assertIn(expected, result.stdout)
            self.assertNotIn("instead of building", result.stdout)


if __name__ == "__main__":
    unittest.main()
