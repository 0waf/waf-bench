"""Tests for the supplementary SecVec full-HTTP target."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import secvec_target, suite as suite_module
from harness import test_sets
from harness.errors import PerfFailure, UsageError
from harness.secvec_target import (
    SECVEC_DETECTION_LIMITS,
    SECVEC_MODULE,
    SECVEC_MODULE_GOMOD_SUM,
    SECVEC_MODULE_SUM,
    SECVEC_REVISION,
    SECVEC_VERSION,
    RunningSecVecTarget,
    SecVecBuild,
    build_secvec_server,
    parse_json_output,
    secvec_build_env,
    validate_secvec_options,
    verify_module_download,
    verify_secvec_metadata,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
GOMAXPROCS = 8
MAX_REQUEST_BYTES = 16 << 20


def valid_metadata(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "tool": "waf-bench-secvec-http",
        "server_version": "1",
        "secvec_version": SECVEC_VERSION,
        "revision": SECVEC_REVISION,
        "module": SECVEC_MODULE,
        "representation": "HTTPWire1",
        "plan_version": 1,
        "block_mode": "alert",
        "gomaxprocs": GOMAXPROCS,
        "max_request_bytes": MAX_REQUEST_BYTES,
        "max_request_line_bytes": 64 << 10,
        "max_header_line_bytes": 64 << 10,
        "max_header_bytes": 4 * (64 << 10),
        "idle_timeout": "5m0s",
        "upstream_timeout": "30s",
        "detection_limits": dict(SECVEC_DETECTION_LIMITS),
        "model_sha256": {
            "ranker": "1" * 64,
            "request": "2" * 64,
            "value": "3" * 64,
            "review": "4" * 64,
        },
    }
    payload.update(overrides)
    return payload


def fake_build(root: Path) -> SecVecBuild:
    metadata = valid_metadata()
    resolution: dict[str, object] = {
        "name": "secvec",
        "site_target": "secvec",
        "product": "SecVec HTTP detector",
        "version": SECVEC_VERSION,
        "digest": "sha256:" + "a" * 64,
        "digest_kind": "binary_sha256",
        "source": {
            "kind": "go-module",
            "reference": f"{SECVEC_MODULE}@{SECVEC_VERSION}",
            "url": secvec_target.SECVEC_REPO,
            "revision": SECVEC_REVISION,
            "override": None,
            "latest": False,
            "resolved_at": "2026-01-01T00:00:00Z",
        },
        "process": {
            "model": "single-go-process",
            "runtime": "go",
            "gomaxprocs": GOMAXPROCS,
            "plan_version": 1,
            "model_sha256": metadata["model_sha256"],
        },
        "detection": {
            "limits": dict(SECVEC_DETECTION_LIMITS),
            "scenarios": {
                "body_1m_allow": {
                    "inspection": "incomplete",
                    "reason": "payload_limit",
                }
            },
        },
        "missing_evidence": [],
    }
    binary = root / "secvec-http-server"
    binary.write_bytes(b"fake-secvec-binary")
    return SecVecBuild(
        binary=binary,
        binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        module={"path": SECVEC_MODULE, "version": SECVEC_VERSION},
        metadata=metadata,
        resolution=resolution,
    )


class SecVecPinsTests(unittest.TestCase):
    def test_pins_match_test_sets_module(self) -> None:
        self.assertEqual(SECVEC_VERSION, test_sets.SECVEC_VERSION)
        self.assertEqual(SECVEC_REVISION, test_sets.SECVEC_REVISION)
        self.assertEqual(SECVEC_MODULE, "github.com/yaklang/secvec")

    def test_build_env_is_pure_go_and_readonly(self) -> None:
        env = secvec_build_env(
            {
                "PATH": "/usr/bin",
                "CGO_ENABLED": "1",
                "GOFLAGS": "-mod=mod",
            }
        )
        self.assertEqual(env["CGO_ENABLED"], "0")
        self.assertEqual(env["GOWORK"], "off")
        self.assertEqual(env["GOFLAGS"], "-mod=readonly")
        self.assertEqual(env["GOTOOLCHAIN"], "local")
        self.assertEqual(env["PATH"], "/usr/bin")

    def test_validate_options(self) -> None:
        validate_secvec_options(
            block_mode="alert",
            max_request_bytes=MAX_REQUEST_BYTES,
        )
        with self.assertRaises(UsageError):
            validate_secvec_options(
                block_mode="review",
                max_request_bytes=MAX_REQUEST_BYTES,
            )
        with self.assertRaises(UsageError):
            validate_secvec_options(
                block_mode="alert", max_request_bytes=512
            )

    def test_module_download_checksum_verification(self) -> None:
        payload = {
            "Path": SECVEC_MODULE,
            "Version": SECVEC_VERSION,
            "Sum": SECVEC_MODULE_SUM,
            "GoModSum": SECVEC_MODULE_GOMOD_SUM,
            "Dir": "/" + "home/" + "someone/go/pkg/mod",
        }
        module = verify_module_download(payload)
        self.assertEqual(module["version"], SECVEC_VERSION)
        self.assertEqual(module["sum"], SECVEC_MODULE_SUM)
        self.assertNotIn("Dir", module)
        bad = dict(payload)
        bad["Sum"] = "h1:wrong"
        with self.assertRaises(PerfFailure):
            verify_module_download(bad)

    def test_metadata_verification_rejects_workers_and_bad_limits(self) -> None:
        verify_secvec_metadata(
            valid_metadata(),
            block_mode="alert",
            max_request_bytes=MAX_REQUEST_BYTES,
        )
        bad_workers = valid_metadata(workers=8)
        with self.assertRaises(PerfFailure):
            verify_secvec_metadata(
                bad_workers,
                block_mode="alert",
                max_request_bytes=MAX_REQUEST_BYTES,
            )
        bad_gomaxprocs = valid_metadata(gomaxprocs=0)
        with self.assertRaises(PerfFailure):
            verify_secvec_metadata(
                bad_gomaxprocs,
                block_mode="alert",
                max_request_bytes=MAX_REQUEST_BYTES,
            )
        bad_models = valid_metadata()
        bad_models["model_sha256"] = {"ranker": "x"}
        with self.assertRaises(PerfFailure):
            verify_secvec_metadata(
                bad_models,
                block_mode="alert",
                max_request_bytes=MAX_REQUEST_BYTES,
            )
        bad_limits = valid_metadata(
            detection_limits={
                **SECVEC_DETECTION_LIMITS,
                "max_payload_bytes": 10 << 20,
            }
        )
        with self.assertRaises(PerfFailure):
            verify_secvec_metadata(
                bad_limits,
                block_mode="alert",
                max_request_bytes=MAX_REQUEST_BYTES,
            )

    def test_parse_json_output(self) -> None:
        self.assertEqual(parse_json_output('{"a": 1}', label="test"), {"a": 1})
        with self.assertRaises(PerfFailure):
            parse_json_output("not json", label="test")
        with self.assertRaises(PerfFailure):
            parse_json_output("[]", label="test")


class SecVecBuildTests(unittest.TestCase):
    def test_build_resolution_is_sanitized_and_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            download_payload = {
                "Path": SECVEC_MODULE,
                "Version": SECVEC_VERSION,
                "Sum": SECVEC_MODULE_SUM,
                "GoModSum": SECVEC_MODULE_GOMOD_SUM,
                "Dir": str(root / "module-cache"),
            }
            metadata = valid_metadata()

            def fake_run_logged(label, args, **kwargs):
                if args[:3] == ["go", "mod", "download"]:
                    return subprocess.CompletedProcess(
                        args, 0, json.dumps(download_payload) + "\n", ""
                    )
                if args[:2] == ["go", "build"]:
                    output = Path(args[args.index("-o") + 1])
                    output.write_bytes(b"compiled-secvec-server")
                    return subprocess.CompletedProcess(args, 0, "", "")
                raise AssertionError(args)

            def fake_run_command(args, **kwargs):
                if args[:2] == ["go", "version"]:
                    return subprocess.CompletedProcess(
                        args, 0, "go version go1.26.4 linux/amd64\n", ""
                    )
                return subprocess.CompletedProcess(
                    args, 0, json.dumps(metadata) + "\n", ""
                )

            with mock.patch.object(
                secvec_target.harness,
                "run_logged",
                side_effect=fake_run_logged,
            ), mock.patch.object(
                secvec_target.harness,
                "run_command",
                side_effect=fake_run_command,
            ):
                build = build_secvec_server(
                    root / "build",
                    block_mode="alert",
                    max_request_bytes=MAX_REQUEST_BYTES,
                    env={"PATH": "/usr/bin"},
                )
            self.assertEqual(
                build.binary_sha256,
                hashlib.sha256(b"compiled-secvec-server").hexdigest(),
            )
            self.assertEqual(build.resolution["version"], SECVEC_VERSION)
            self.assertNotIn("worker", build.resolution)
            self.assertEqual(
                build.resolution["process"]["model"], "single-go-process"
            )
            self.assertEqual(
                build.resolution["process"]["gomaxprocs"], GOMAXPROCS
            )
            self.assertNotIn("workers", build.metadata)
            self.assertEqual(
                build.resolution["detection"]["limits"]["max_payload_bytes"],
                128 << 10,
            )
            self.assertEqual(
                build.resolution["detection"]["scenarios"]["body_1m_allow"][
                    "inspection"
                ],
                "incomplete",
            )
            self.assertTrue(
                build.resolution["transport"]["inspection_input"].startswith(
                    "complete raw request"
                )
            )
            serialized = json.dumps(build.resolution)
            self.assertNotIn(str(root), serialized)
            self.assertNotIn("/home/", serialized)


class FakeProcess:
    instances: list["FakeProcess"] = []

    def __init__(self, args, *, stdout_path=None, stderr_path=None):
        self.args = [str(item) for item in args]
        self.stdout_path = stdout_path
        self.stderr_path = stderr_path
        self.pid = 1000 + len(self.instances)
        self.stopped = False
        self.instances.append(self)

    def start(self):
        if self.args[0].endswith("secvec-http-server"):
            ready = Path(self.args[self.args.index("-ready-file") + 1])
            ready.write_text(json.dumps(valid_metadata()), encoding="utf-8")
        return self

    def poll(self):
        return None

    def is_running(self):
        return not self.stopped

    def stop(self, *, timeout=5.0):
        self.stopped = True
        return True


class RunningSecVecTargetTests(unittest.TestCase):
    def setUp(self) -> None:
        FakeProcess.instances.clear()

    def test_start_validates_ready_metadata_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = fake_build(root)
            with mock.patch.object(
                secvec_target.harness,
                "BackgroundProcess",
                FakeProcess,
            ), mock.patch.object(
                secvec_target.harness,
                "wait_for_http",
            ), mock.patch.object(
                suite_module,
                "wait_for_target_smoke",
            ):
                with RunningSecVecTarget(
                    build,
                    upstream_bin=root / "upstream",
                    work_dir=root / "run",
                    block_mode="alert",
                    max_request_bytes=MAX_REQUEST_BYTES,
                    target_port=18081,
                    upstream_port=18082,
                ) as running:
                    self.assertFalse(hasattr(running, "worker_processes"))
                    self.assertEqual(
                        running.process_model, "single-go-process"
                    )
                    self.assertEqual(running.rss_pids, [FakeProcess.instances[1].pid])
                    self.assertTrue(running.resolution["process"]["observed"])
                    self.assertEqual(
                        running.resolution["process"]["gomaxprocs"], GOMAXPROCS
                    )
            self.assertTrue(all(item.stopped for item in FakeProcess.instances))
            self.assertEqual(len(FakeProcess.instances), 2)

    def test_invalid_ready_metadata_fails_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = fake_build(root)

            class BadProcess(FakeProcess):
                def start(self):
                    if self.args[0].endswith("secvec-http-server"):
                        ready = Path(self.args[self.args.index("-ready-file") + 1])
                        ready.write_text(
                            json.dumps(
                                valid_metadata(workers=7, gomaxprocs=7)
                            ),
                            encoding="utf-8",
                        )
                    return self

            with mock.patch.object(
                secvec_target.harness,
                "BackgroundProcess",
                BadProcess,
            ), mock.patch.object(
                secvec_target.harness,
                "wait_for_http",
            ), mock.patch.object(
                suite_module,
                "wait_for_target_smoke",
            ):
                with self.assertRaises(PerfFailure):
                    with RunningSecVecTarget(
                        build,
                        upstream_bin=root / "upstream",
                        work_dir=root / "run",
                        block_mode="alert",
                        max_request_bytes=MAX_REQUEST_BYTES,
                        target_port=18081,
                        upstream_port=18082,
                    ):
                        pass
            self.assertTrue(all(item.stopped for item in FakeProcess.instances))


def read_http_response(stream, method: str = "GET"):
    status_line = stream.readline()
    headers: dict[str, str] = {}
    while True:
        line = stream.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        name, value = line.decode("latin-1").split(":", 1)
        headers[name.strip().lower()] = value.strip()
    length = int(headers.get("content-length", "0"))
    body = b"" if method == "HEAD" else (stream.read(length) if length else b"")
    return status_line.decode("latin-1").strip(), headers, body


@unittest.skipUnless(
    os.environ.get("WAF_BENCH_SECVEC_E2E") == "1",
    "set WAF_BENCH_SECVEC_E2E=1 to build and exercise the real SecVec HTTP server",
)
class SecVecHttpEndToEndTests(unittest.TestCase):
    def test_real_tcp_http_allow_block_chunked_head_and_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = build_secvec_server(
                root / "build",
                block_mode="alert",
                max_request_bytes=MAX_REQUEST_BYTES,
            )
            go_env = dict(os.environ)
            go_env.update({"GOWORK": "off", "GOFLAGS": "-mod=readonly"})
            upstream_bin = root / "upstream"
            subprocess.run(
                [
                    "go",
                    "build",
                    "-o",
                    str(upstream_bin),
                    "./upstream",
                ],
                cwd=REPO_ROOT,
                env=go_env,
                check=True,
            )
            with RunningSecVecTarget(
                build,
                upstream_bin=upstream_bin,
                work_dir=root / "run",
                block_mode="alert",
                max_request_bytes=MAX_REQUEST_BYTES,
            ) as running:
                self.assertNotIn("workers", running.observed_metadata)
                self.assertGreater(
                    running.observed_metadata["gomaxprocs"], 0
                )
                with socket.create_connection(
                    ("127.0.0.1", running.target_port), timeout=5
                ) as conn:
                    stream = conn.makefile("rb")
                    conn.sendall(
                        b"GET / HTTP/1.1\r\nHost: waf-bench.invalid\r\n\r\n"
                    )
                    status, _, body = read_http_response(stream)
                    self.assertEqual(status, "HTTP/1.1 200 OK")
                    self.assertIn(b"upstream-ok", body)

                    conn.sendall(
                        b"GET /?id=1%27%20or%201=1-- HTTP/1.1\r\n"
                        b"Host: waf-bench.invalid\r\n\r\n"
                    )
                    status, _, body = read_http_response(stream)
                    self.assertEqual(status, "HTTP/1.1 403 Forbidden")
                    self.assertIn(b"secvec-block", body)

                    conn.sendall(
                        b"HEAD / HTTP/1.1\r\nHost: waf-bench.invalid\r\n\r\n"
                    )
                    status, _, body = read_http_response(stream, "HEAD")
                    self.assertEqual(status, "HTTP/1.1 200 OK")
                    self.assertEqual(body, b"")

                    conn.sendall(
                        b"GET /after-head HTTP/1.1\r\n"
                        b"Host: waf-bench.invalid\r\n\r\n"
                    )
                    status, _, body = read_http_response(stream)
                    self.assertEqual(status, "HTTP/1.1 200 OK")
                    self.assertIn(b"upstream-ok", body)

                    payload = b"input=1%27%20or%20%271%27%3D%271"
                    chunked = (
                        b"POST / HTTP/1.1\r\nHost: waf-bench.invalid\r\n"
                        b"Content-Type: application/x-www-form-urlencoded\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                        + f"{len(payload):x}\r\n".encode("ascii")
                        + payload
                        + b"\r\n0\r\n\r\n"
                    )
                    conn.sendall(chunked)
                    status, _, _ = read_http_response(stream, "POST")
                    self.assertEqual(status, "HTTP/1.1 403 Forbidden")
                    stream.close()

                with socket.create_connection(
                    ("127.0.0.1", running.target_port), timeout=5
                ) as conn:
                    stream = conn.makefile("rb")
                    conn.sendall(
                        b"POST / HTTP/1.1\r\nHost: waf-bench.invalid\r\n"
                        b"Content-Length: 20000000\r\n\r\n"
                    )
                    status, headers, _ = read_http_response(stream, "POST")
                    self.assertEqual(
                        status, "HTTP/1.1 413 Request Entity Too Large"
                    )
                    self.assertEqual(headers.get("connection"), "close")
                    stream.close()

                with socket.create_connection(
                    ("127.0.0.1", running.target_port), timeout=5
                ) as conn:
                    stream = conn.makefile("rb")
                    long_target = "/" + ("a" * 20000)
                    conn.sendall(
                        f"GET {long_target} HTTP/1.1\r\n"
                        "Host: waf-bench.invalid\r\n\r\n".encode("ascii")
                    )
                    status, _, body = read_http_response(stream)
                    self.assertEqual(status, "HTTP/1.1 200 OK")
                    self.assertIn(b"upstream-ok", body)
                    stream.close()

                with socket.create_connection(
                    ("127.0.0.1", running.target_port), timeout=5
                ) as conn:
                    stream = conn.makefile("rb")
                    too_long_target = "/" + ("a" * (64 << 10))
                    conn.sendall(
                        f"GET {too_long_target} HTTP/1.1\r\n"
                        "Host: waf-bench.invalid\r\n\r\n".encode("ascii")
                    )
                    status, _, _ = read_http_response(stream)
                    self.assertEqual(
                        status, "HTTP/1.1 414 Request URI Too Long"
                    )
                    stream.close()

                with socket.create_connection(
                    ("127.0.0.1", running.target_port), timeout=5
                ) as conn:
                    stream = conn.makefile("rb")
                    conn.sendall(
                        b"GET /privacy=%%7Bvalue%7D HTTP/1.1\r\n"
                        b"Host: waf-bench.invalid\r\n\r\n"
                    )
                    status, _, _ = read_http_response(stream)
                    self.assertEqual(
                        status, "HTTP/1.1 400 Bad Request"
                    )
                    stream.close()


if __name__ == "__main__":
    unittest.main()
