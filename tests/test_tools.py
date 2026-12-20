#!/usr/bin/env python3
"""Unit tests for the standalone benchmark helper tools under tools/."""

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tools import pack_verify, proc_workers, status_check

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"


def run_tool(module, *args, cwd=None):
    return subprocess.run(
        [sys.executable, str(TOOLS_DIR / module), *[str(a) for a in args]],
        capture_output=True,
        text=True,
        cwd=cwd,
        check=False,
    )


def write_json(path, payload):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def make_pack_build(
    tmp_path,
    *,
    build_id="build-123",
    include_build_id=True,
    vuln_rules=7,
):
    pack_bytes = b"fake-pack-bytes"
    pack_path = Path(tmp_path) / "site.pack"
    pack_path.write_bytes(pack_bytes)
    build = {
        "format_version": 2,
        "vuln_rules": vuln_rules,
        "size_bytes": len(pack_bytes),
        "pack_sha256": "sha256:" + sha256_hex(pack_bytes),
        "payload_sha256": "sha256:payload-abc",
        "vuln_sites": 1,
        "vuln_overrides": 2,
    }
    if include_build_id:
        build["build_id"] = build_id
    build_path = Path(tmp_path) / "pack-build.json"
    write_json(build_path, build)
    return build_path, pack_path, build


def make_pack_check_script(tmp_path, stdout, *, returncode=0, stderr=""):
    path = Path(tmp_path) / "waf-pack-check"
    path.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"sys.stdout.write({stdout!r} + '\\n')\n"
        f"sys.stderr.write({stderr!r})\n"
        f"raise SystemExit({returncode})\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


class BenchCommonTests(unittest.TestCase):
    def test_sha256_and_abspath(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            target = tmp_path / "data.bin"
            target.write_bytes(b"hello world")
            digest = run_tool("bench_common.py", "sha256-file", target)
            self.assertEqual(digest.returncode, 0, digest.stderr)
            self.assertEqual(digest.stdout, sha256_hex(b"hello world") + "\n")

            resolved = run_tool(
                "bench_common.py", "abspath", "relative/path", cwd=tmp_path
            )
            self.assertEqual(resolved.returncode, 0, resolved.stderr)
            self.assertEqual(
                resolved.stdout, str(tmp_path / "relative" / "path") + "\n"
            )

    def test_usage_error(self):
        result = run_tool("bench_common.py")
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage error", result.stderr)


class PreparePolicyTests(unittest.TestCase):
    def test_prepare_policy(self):
        source = REPO_ROOT / "targets" / "0waf" / "fixtures" / "policy.json"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dest = tmp_path / "policy.json"
            meta_path = tmp_path / "policy-meta.json"
            result = run_tool("prepare_policy.py", source, dest, meta_path, "high")
            self.assertEqual(result.returncode, 0, result.stderr)

            policy = json.loads(dest.read_text(encoding="utf-8"))
            site = policy["sites"][0]
            self.assertEqual(site["block_level"], "high")
            self.assertEqual(site["policy"]["waf"]["common"]["block_level"], "high")

            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            source_bytes = source.read_bytes()
            dest_bytes = dest.read_bytes()
            self.assertEqual(meta["source_policy"], str(source))
            self.assertEqual(
                meta["source_policy_sha256"], "sha256:" + sha256_hex(source_bytes)
            )
            self.assertEqual(
                meta["generated_policy_sha256"], "sha256:" + sha256_hex(dest_bytes)
            )
            self.assertEqual(meta["site_id"], "site_waf")
            self.assertEqual(meta["mode"], "enforce")
            self.assertEqual(meta["fail_mode"], "open")
            self.assertEqual(meta["block_level"], "high")
            self.assertIs(meta["common_enabled"], True)
            self.assertEqual(meta["common_block_level"], "high")
            self.assertIs(meta["vuln_enabled"], True)
            self.assertEqual(meta["body"]["mode"], "stream")
            self.assertIs(meta["allowlist_enabled"], False)
            self.assertIs(meta["http_limits_enabled"], False)
            self.assertIs(meta["exceptions_enabled"], False)
            self.assertIs(meta["geo_enabled"], False)
            self.assertIs(meta["cc_enabled"], False)

    def test_prepare_policy_rejects_missing_site(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            source = tmp_path / "policy.json"
            write_json(
                source,
                {
                    "sites": [
                        {
                            "id": "other",
                            "policy": {"waf": {"common": {}}},
                        }
                    ]
                },
            )
            result = run_tool(
                "prepare_policy.py",
                source,
                tmp_path / "out.json",
                tmp_path / "meta.json",
                "low",
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("site_waf is missing", result.stderr)


class PackVerifyTests(unittest.TestCase):
    def test_build_meta_payload_and_meta_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            build_path, pack_path, _ = make_pack_build(tmp_path)
            meta_path = tmp_path / "pack-meta.json"
            result = run_tool("pack_verify.py", "build-meta", build_path, pack_path, meta_path)
            self.assertEqual(result.returncode, 0, result.stderr)
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.assertEqual(
                list(meta.keys()),
                [
                    "format_version",
                    "size_bytes",
                    "pack_sha256",
                    "payload_sha256",
                    "build_id",
                    "vuln_rules",
                    "vuln_sites",
                    "vuln_overrides",
                ],
            )
            self.assertEqual(meta["format_version"], 2)
            self.assertEqual(meta["vuln_rules"], 7)
            self.assertEqual(meta["payload_sha256"], "sha256:payload-abc")
            self.assertEqual(meta["build_id"], "build-123")

            printed = run_tool("pack_verify.py", "meta-payload", meta_path)
            self.assertEqual(printed.returncode, 0, printed.stderr)
            self.assertEqual(printed.stdout, "sha256:payload-abc\n")

            payload = run_tool("pack_verify.py", "build-payload", build_path, pack_path)
            self.assertEqual(payload.returncode, 0, payload.stderr)
            self.assertEqual(payload.stdout, "sha256:payload-abc\n")

    def test_build_validation_messages(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            build_path, pack_path, _ = make_pack_build(
                tmp_path, include_build_id=False
            )
            payload = run_tool("pack_verify.py", "build-payload", build_path, pack_path)
            self.assertEqual(payload.returncode, 0, payload.stderr)
            meta = run_tool(
                "pack_verify.py",
                "build-meta",
                build_path,
                pack_path,
                tmp_path / "meta.json",
            )
            self.assertNotEqual(meta.returncode, 0)
            self.assertIn("pack build_id is missing", meta.stderr)

            pack_path.write_bytes(b"short")
            for command in ("build-meta", "build-payload"):
                if command == "build-meta":
                    result = run_tool(
                        "pack_verify.py",
                        command,
                        build_path,
                        pack_path,
                        tmp_path / "meta.json",
                    )
                else:
                    result = run_tool(
                        "pack_verify.py", command, build_path, pack_path
                    )
                self.assertNotEqual(result.returncode, 0)
                expected = (
                    "pack size_bytes does not match generated file"
                    if command == "build-meta"
                    else "pack size_bytes does not match the generated file"
                )
                self.assertIn(expected, result.stderr)

    def test_parse_check_fields(self):
        tokens, fields = pack_verify.parse_check_fields(
            "ok format=2 vuln_rules=7 empty= flag=a=b"
        )
        self.assertEqual(tokens[0], "ok")
        self.assertEqual(
            fields, {"format": "2", "vuln_rules": "7", "empty": "", "flag": "a=b"}
        )

    def test_build_rejects_zero_vuln_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            build_path, pack_path, _ = make_pack_build(tmp_path, vuln_rules=0)
            for command in ("build-meta", "build-payload"):
                if command == "build-meta":
                    result = run_tool(
                        "pack_verify.py",
                        command,
                        build_path,
                        pack_path,
                        tmp_path / "meta.json",
                    )
                else:
                    result = run_tool(
                        "pack_verify.py", command, build_path, pack_path
                    )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("vuln_rules=0", result.stderr)
                self.assertIn("positive integer", result.stderr)

    def test_check_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            build_path, pack_path, build = make_pack_build(tmp_path)
            meta_path = tmp_path / "pack-meta.json"
            run_tool("pack_verify.py", "build-meta", build_path, pack_path, meta_path)
            check_path = tmp_path / "pack-check.txt"
            check_path.write_text(
                "ok format=2 vuln_rules=7 "
                f"pack_id={build['payload_sha256']} bytes={build['size_bytes']} "
                "sites=1 sections=2 vuln_sites=1 vuln_overrides=2 "
                "vectorscan=1 xs_patterns=3 "
                "build_id=build-123\n",
                encoding="utf-8",
            )
            out_path = tmp_path / "pack-check.json"
            result = run_tool(
                "pack_verify.py", "check-verify", check_path, meta_path, out_path
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            check = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(
                list(check.keys()),
                [
                    "pack_id",
                    "format",
                    "bytes",
                    "sites",
                    "sections",
                    "vuln_rules",
                    "vuln_sites",
                    "vuln_overrides",
                    "vectorscan",
                    "xs_patterns",
                    "build_id",
                ],
            )
            self.assertEqual(check["pack_id"], build["payload_sha256"])
            self.assertEqual(check["bytes"], build["size_bytes"])
            self.assertEqual(check["vectorscan"], 1)
            self.assertEqual(check["build_id"], "build-123")

            check_path.write_text("bad format=2\n", encoding="utf-8")
            bad = run_tool(
                "pack_verify.py", "check-verify", check_path, meta_path, out_path
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("waf-pack-check did not report ok", bad.stderr)

            check_path.write_text(
                "ok format=2 vuln_rules=7 "
                f"pack_id=sha256:wrong bytes={build['size_bytes']}\n",
                encoding="utf-8",
            )
            bad_pack_id = run_tool(
                "pack_verify.py", "check-verify", check_path, meta_path, out_path
            )
            self.assertNotEqual(bad_pack_id.returncode, 0)
            self.assertIn("pack_id='sha256:wrong'", bad_pack_id.stderr)

            check_path.write_text(
                "ok format=2 vuln_rules=8 "
                f"pack_id={build['payload_sha256']} bytes={build['size_bytes']}\n",
                encoding="utf-8",
            )
            bad_rules = run_tool(
                "pack_verify.py", "check-verify", check_path, meta_path, out_path
            )
            self.assertNotEqual(bad_rules.returncode, 0)
            self.assertIn("vuln_rules='8'", bad_rules.stderr)
            self.assertIn("want 7", bad_rules.stderr)

    def test_load_timing(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stdout = (
                "ok format=2 vuln_rules=7 pack_id=sha256:payload-abc "
                "bytes=10 sites=1 sections=2 vuln_sites=1 vuln_overrides=2 "
                "vectorscan=1 xs_patterns=3"
            )
            check_bin = make_pack_check_script(tmp_path, stdout)
            result = run_tool(
                "pack_verify.py",
                "load-timing",
                check_bin,
                tmp_path / "site.pack",
                "3",
                "sha256:payload-abc",
                "7",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual(data["runs"], 3)
            self.assertEqual(len(data["samples_seconds"]), 3)
            self.assertEqual(data["min_seconds"], min(data["samples_seconds"]))
            self.assertEqual(data["max_seconds"], max(data["samples_seconds"]))
            self.assertEqual(
                list(data["waf_pack_check"].keys()),
                [
                    "pack_id",
                    "format",
                    "bytes",
                    "vuln_rules",
                    "vuln_sites",
                    "vuln_overrides",
                    "vectorscan",
                    "xs_patterns",
                ],
            )
            self.assertEqual(data["waf_pack_check"]["pack_id"], "sha256:payload-abc")
            self.assertEqual(data["waf_pack_check"]["bytes"], 10)

            no_expected = run_tool(
                "pack_verify.py",
                "load-timing",
                check_bin,
                tmp_path / "site.pack",
                "1",
                "sha256:payload-abc",
            )
            self.assertEqual(no_expected.returncode, 0, no_expected.stderr)

            mismatch = run_tool(
                "pack_verify.py",
                "load-timing",
                check_bin,
                tmp_path / "site.pack",
                "1",
                "sha256:payload-abc",
                "8",
            )
            self.assertNotEqual(mismatch.returncode, 0)
            self.assertIn("vuln_rules='7'", mismatch.stderr)

            failing = make_pack_check_script(
                tmp_path, "", returncode=7, stderr="pack check exploded\n"
            )
            bad = run_tool(
                "pack_verify.py",
                "load-timing",
                failing,
                tmp_path / "site.pack",
                "1",
                "sha256:payload-abc",
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("pack check exploded", bad.stderr)
            self.assertIn("failed with status 7", bad.stderr)


class _TestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ok":
            body = b"hello"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format, *args):
        return


class NetToolsTests(unittest.TestCase):
    def test_alloc_ports(self):
        result = run_tool(
            "net_tools.py", "alloc-ports", "2", "--forbid", "8080,8443", "--attempts", "50"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        ports = [int(value) for value in result.stdout.split()]
        self.assertEqual(len(ports), 2)
        self.assertNotEqual(ports[0], ports[1])
        self.assertNotIn(8080, ports)
        self.assertNotIn(8443, ports)

        plain = run_tool("net_tools.py", "alloc-ports", "2")
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertEqual(len(plain.stdout.split()), 2)

    def test_tcp_probe(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        try:
            probe = run_tool("net_tools.py", "tcp-probe", "127.0.0.1", port)
            self.assertEqual(probe.returncode, 0, probe.stderr)
        finally:
            listener.close()
        closed = run_tool("net_tools.py", "tcp-probe", "127.0.0.1", port)
        self.assertEqual(closed.returncode, 1)

    def test_http_get(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _TestHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            with tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "response.bin"
                result = run_tool(
                    "net_tools.py",
                    "http-get",
                    f"http://127.0.0.1:{port}/ok",
                    dest,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(dest.read_bytes(), b"hello")

                missing = run_tool(
                    "net_tools.py",
                    "http-get",
                    f"http://127.0.0.1:{port}/missing",
                    dest,
                )
                self.assertNotEqual(missing.returncode, 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


class ProcWorkersTests(unittest.TestCase):
    def make_fake_proc(self, root):
        (root / "100").mkdir(parents=True)
        (root / "100" / "stat").write_text(
            "100 (nginx) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20\n",
            encoding="utf-8",
        )

        def add(pid, comm, state, ppid, rss):
            (root / str(pid)).mkdir()
            (root / str(pid) / "stat").write_text(
                f"{pid} ({comm}) {state} {ppid} " + " ".join(["0"] * 20) + "\n",
                encoding="utf-8",
            )
            (root / str(pid) / "status").write_text(
                "Name:\tnginx\n"
                f"VmRSS:\t{rss} kB\n"
                "VmHWM:\t120 kB\n"
                "RssAnon:\t40 kB\n"
                "RssFile:\t50 kB\n"
                "RssShmem:\t10 kB\n"
                "VmSize:\t1000 kB\n",
                encoding="utf-8",
            )

        (root / "100" / "status").write_text(
            "Name:\tnginx\n"
            "VmRSS:\t100 kB\n"
            "VmHWM:\t110 kB\n"
            "RssAnon:\t40 kB\n"
            "RssFile:\t50 kB\n"
            "RssShmem:\t10 kB\n"
            "VmSize:\t900 kB\n",
            encoding="utf-8",
        )
        add(200, "nginx", "S", 100, 20)
        add(201, "nginx", "S", 100, 30)
        add(202, "other", "S", 100, 40)
        add(203, "nginx", "Z", 100, 50)
        add(204, "nginx", "S", 999, 60)
        (root / "not-a-pid").mkdir()

    def test_parse_proc_stat(self):
        parsed = proc_workers.parse_proc_stat(
            42, "42 (nginx worker) S 17 2 3 4\n"
        )
        self.assertEqual(
            parsed, {"pid": 42, "comm": "nginx worker", "state": "S", "ppid": 17}
        )
        stat_fields = ["S", "17"] + ["0"] * 9 + ["25", "7"] + ["0"] * 8
        parsed_cpu = proc_workers.parse_proc_stat(
            42, "42 (nginx) " + " ".join(stat_fields) + "\n"
        )
        self.assertEqual(parsed_cpu["utime_ticks"], 25)
        self.assertEqual(parsed_cpu["stime_ticks"], 7)
        self.assertEqual(parsed_cpu["cpu_ticks"], 32)
        self.assertIsNone(proc_workers.parse_proc_stat(42, "invalid"))
        self.assertIsNone(proc_workers.parse_proc_stat(42, "42 (nginx) S\n"))

    def test_children_and_rss(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proc"
            self.make_fake_proc(root)
            live = proc_workers.children_of(100, proc_root=root, exclude_zombies=True)
            self.assertEqual([item["pid"] for item in live], [200, 201, 202])
            all_children = proc_workers.children_of(
                100, proc_root=root, exclude_zombies=False
            )
            self.assertEqual(
                [item["pid"] for item in all_children], [200, 201, 202, 203]
            )

            snapshot = proc_workers.snapshot_rss(100, proc_root=root)
            self.assertEqual(snapshot["master"]["pid"], 100)
            self.assertEqual(snapshot["master"]["vm_rss_kib"], 100)
            self.assertEqual(snapshot["master"]["vm_hwm_kib"], 110)
            self.assertEqual(
                [worker["pid"] for worker in snapshot["workers"]],
                [200, 201, 202, 203],
            )
            self.assertEqual(snapshot["total_rss_kib"], 100 + 20 + 30 + 40 + 50)
            self.assertEqual(
                snapshot["note"],
                "summing per-process RSS double-counts shared pages",
            )

    def test_check_workers_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proc"
            self.make_fake_proc(root)
            matched = proc_workers.check_workers(
                100, 2, proc_root=root, timeout=0.1
            )
            self.assertTrue(matched["master_alive"])
            self.assertEqual(matched["master_comm"], "nginx")
            self.assertEqual(matched["observed_workers"], 2)
            self.assertEqual([item["pid"] for item in matched["workers"]], [200, 201])
            self.assertEqual(matched["other_children"], [])

            mismatch = proc_workers.check_workers(
                100, 3, proc_root=root, timeout=0.1
            )
            self.assertTrue(mismatch["master_alive"])
            self.assertEqual(mismatch["observed_workers"], 2)
            self.assertEqual(
                [item["pid"] for item in mismatch["other_children"]], [202]
            )

            dest = Path(tmp) / "cleanup.json"
            result = run_tool(
                "proc_workers.py",
                "cleanup-record",
                dest,
                "100",
                "1",
                "1",
                "200",
                "0",
                "201",
                "202",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            cleanup = json.loads(dest.read_text(encoding="utf-8"))
            self.assertEqual(
                cleanup,
                {
                    "nginx_master_pid": 100,
                    "nginx_master_stopped": True,
                    "worker_pids": [201, 202],
                    "workers_stopped": True,
                    "upstream_pid": 200,
                    "upstream_stopped": False,
                    "verification": "checked via /proc/<pid>/stat",
                },
            )

    def test_pids_and_rss_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            workers_path = Path(tmp) / "workers.json"
            write_json(workers_path, {"workers": [{"pid": 11}, {"pid": 12}]})
            result = run_tool("proc_workers.py", "pids", workers_path)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "11\n12\n")

            empty_path = Path(tmp) / "empty.json"
            write_json(empty_path, {"workers": []})
            empty = run_tool("proc_workers.py", "pids", empty_path)
            self.assertEqual(empty.returncode, 0, empty.stderr)
            self.assertEqual(empty.stdout, "\n")

        if os.path.isdir("/proc/self"):
            rss = run_tool("proc_workers.py", "rss", os.getpid())
            self.assertEqual(rss.returncode, 0, rss.stderr)
            snapshot = json.loads(rss.stdout)
            self.assertEqual(snapshot["master"]["pid"], os.getpid())
            self.assertIn("total_rss_kib", snapshot)
            self.assertIn("total_cpu_ticks", snapshot)


class StatusCheckTests(unittest.TestCase):
    def make_status(self):
        return {
            "schema_version": 1,
            "pack_format": 2,
            "pack_id": "sha256:payload-abc",
            "config_sha256": "sha256:config-123",
            "mode": "enforce",
            "common_enabled": True,
            "vuln_enabled": True,
            "body_mode": "stream",
            "body_window_bytes": 65536,
            "body_overlap_bytes": 4096,
            "body_stream_limit_bytes": 16777216,
            "stream_forward": False,
            "nginx_version": "nginx/1.30.9",
            "cc_zone_configured": True,
            "geoip_configured": False,
            "event_socket_configured": False,
            "cc_zone_entries": 5,
            "cc_shm_full_total": 0,
            "ban_zone_configured": True,
            "ban_zone_name": "waf_ban",
            "ban_zone_size": "16m",
            "ban_zone_capacity": 131072,
            "ban_zone_entries": 0,
            "ban_zone_full_total": 0,
            "ban_manual_rule_count": 0,
            "ban_policy_enabled": False,
            "ban_policy_scope": "site",
        }

    def test_blazehttp_validation(self):
        status = self.make_status()
        status_check.check_blazehttp_before(status, "sha256:payload-abc", "config-123")
        status_check.check_blazehttp_after(
            status, {"payload_sha256": "sha256:payload-abc"}, "config-123"
        )

        bad_before = dict(status, mode="observe")
        with self.assertRaises(SystemExit) as raised:
            status_check.check_blazehttp_before(
                bad_before, "sha256:payload-abc", "config-123"
            )
        self.assertEqual(str(raised.exception), "mode != enforce")

        bad_after = dict(status, pack_format=3)
        with self.assertRaises(SystemExit) as raised:
            status_check.check_blazehttp_after(
                bad_after, {"payload_sha256": "sha256:payload-abc"}, "config-123"
            )
        self.assertEqual(str(raised.exception), "pack_format changed")

    def test_perf_validation(self):
        status = self.make_status()
        status_check.check_perf_before(status, "sha256:payload-abc", "config-123")
        status_check.check_perf_after(
            status, "sha256:payload-abc", "config-123", "1"
        )
        status_check.check_perf_after(
            dict(status, cc_zone_entries=0),
            "sha256:payload-abc",
            "config-123",
            "0",
        )
        with self.assertRaises(AssertionError):
            status_check.check_perf_before(
                dict(status, cc_zone_configured=False),
                "sha256:payload-abc",
                "config-123",
            )
        with self.assertRaises(AssertionError):
            status_check.check_perf_after(
                dict(status, cc_zone_entries=0),
                "sha256:payload-abc",
                "config-123",
                "1",
            )
        with self.assertRaises(AssertionError):
            status_check.check_perf_after(
                dict(status, event_socket_configured=True),
                "sha256:payload-abc",
                "config-123",
                "0",
            )
        with self.assertRaises(AssertionError):
            status_check.check_perf_before(
                dict(status, ban_zone_configured=False),
                "sha256:payload-abc",
                "config-123",
            )
        with self.assertRaises(AssertionError):
            status_check.check_perf_after(
                dict(status, ban_manual_rule_count=16),
                "sha256:payload-abc",
                "config-123",
                "0",
            )
        with self.assertRaises(AssertionError):
            status_check.check_perf_after(
                dict(status, ban_policy_enabled=True),
                "sha256:payload-abc",
                "config-123",
                "0",
            )

    def test_nginx_version_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            write_json(path, {"nginx_version": "nginx/1.30.9"})
            result = run_tool("status_check.py", "nginx-version", path)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "nginx/1.30.9\n")
            write_json(path, {})
            default = run_tool("status_check.py", "nginx-version", path)
            self.assertEqual(default.stdout, "unknown\n")


class ReplayCheckTests(unittest.TestCase):
    def test_fresh_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "full-corpus.json"
            write_json(
                path,
                {
                    "mode": "keepalive_full_corpus",
                    "measured_runs": 2,
                    "warmup_runs": 1,
                    "runs": [{"completed": 10}, {"completed": 5}],
                    "warmup": [{"completed": 8}],
                },
            )
            good = run_tool("replay_check.py", "fresh", path, "2", "1")
            self.assertEqual(good.returncode, 0, good.stderr)

            write_json(
                path,
                {
                    "mode": "keepalive_full_corpus",
                    "measured_runs": 1,
                    "warmup_runs": 0,
                    "runs": [{"completed": 0}],
                    "warmup": [],
                },
            )
            bad = run_tool("replay_check.py", "fresh", path, "1", "0")
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("completed no valid HTTP responses", bad.stderr)

            write_json(path, {"mode": "keepalive", "runs": []})
            wrong_mode = run_tool("replay_check.py", "fresh", path, "1", "0")
            self.assertNotEqual(wrong_mode.returncode, 0)
            self.assertIn("unexpected replay mode", wrong_mode.stderr)

    def test_keepalive_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "keepalive.json"
            write_json(path, {"mode": "keepalive", "runs": [{"completed": 3}]})
            good = run_tool("replay_check.py", "keepalive", path)
            self.assertEqual(good.returncode, 0, good.stderr)

            write_json(path, {"mode": "keepalive", "runs": []})
            bad = run_tool("replay_check.py", "keepalive", path)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("no valid responses", bad.stderr)


class BodyAndMetaTests(unittest.TestCase):
    def test_gen_bodies(self):
        token = "waf-perf-block-token-7c1e5a9d"
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp) / "bodies"
            outdir.mkdir()
            result = run_tool("gen_bodies.py", outdir, token)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((outdir / "64k_allow.bin").stat().st_size, 64 * 1024)
            self.assertEqual((outdir / "64k_block.bin").stat().st_size, 64 * 1024)
            self.assertEqual((outdir / "1m_allow.bin").stat().st_size, 1024 * 1024)
            self.assertEqual(
                (outdir / "16m_allow.bin").stat().st_size, 16 * 1024 * 1024
            )
            pattern = b"waf-perf-benign-body-0123456789abcdef\n"
            self.assertEqual(
                (outdir / "64k_allow.bin").read_bytes(),
                (pattern * (64 * 1024 // len(pattern) + 1))[: 64 * 1024],
            )
            block = (outdir / "64k_block.bin").read_bytes()
            marker = token.encode("ascii")
            self.assertEqual(block[32 * 1024 : 32 * 1024 + len(marker)], marker)

    def test_run_meta(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "run-meta.json"
            result = run_tool(
                "run_meta.py",
                dest,
                "1s",
                "4",
                "8",
                "60s",
                "2",
                "1",
                "2",
                "1s",
                "",
                "0",
                "nginx/1.30.9",
                "go1.26",
                "Linux 6 x86_64",
                "8",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(dest.read_text(encoding="utf-8")),
                {
                    "settings": {
                        "scenario_duration": "1s",
                        "concurrency": 4,
                        "nginx_workers": 8,
                        "request_timeout": "60s",
                        "pack_load_runs": 2,
                        "body_16m_requests": 1,
                        "body_16m_concurrency": 2,
                        "cc_duration": "1s",
                        "observe_duration": None,
                        "ban_only": False,
                    },
                    "environment": {
                        "nginx_version": "nginx/1.30.9",
                        "go_version": "go1.26",
                        "os": "Linux 6 x86_64",
                        "cpu_count": "8",
                    },
                },
            )

            disabled = Path(tmp) / "disabled.json"
            run_tool(
                "run_meta.py",
                disabled,
                "3s",
                "8",
                "8",
                "60s",
                "3",
                "0",
                "1",
                "",
                "",
                "1",
                "nginx/1.30.9",
                "go1.26",
                "Linux",
                "16",
            )
            settings = json.loads(disabled.read_text(encoding="utf-8"))["settings"]
            self.assertIsNone(settings["body_16m_requests"])
            self.assertIsNone(settings["body_16m_concurrency"])
            self.assertIsNone(settings["cc_duration"])
            self.assertIsNone(settings["observe_duration"])
            self.assertIs(settings["ban_only"], True)


def _write_blaze_engine_fixtures(tmp_path):
    write_json(
        tmp_path / "policy-meta.json",
        {
            "source_policy": "/src/policy.json",
            "source_policy_sha256": "sha256:src",
            "generated_policy_sha256": "sha256:gen",
            "site_id": "site_waf",
            "mode": "enforce",
            "fail_mode": "open",
            "block_level": "high",
            "common_enabled": True,
            "common_block_level": "high",
            "vuln_enabled": True,
            "body": {
                "mode": "stream",
                "window_bytes": 65536,
                "overlap_bytes": 4096,
                "stream_limit": 16777216,
                "stream_forward": False,
                "overflow": "block",
            },
            "allowlist_enabled": False,
            "http_limits_enabled": False,
            "exceptions_enabled": False,
            "geo_enabled": False,
            "cc_enabled": False,
        },
    )
    write_json(
        tmp_path / "pack-meta.json",
        {
            "format_version": 2,
            "size_bytes": 100,
            "pack_sha256": "sha256:file",
            "payload_sha256": "sha256:payload",
            "build_id": "build-1",
            "vuln_rules": 7,
            "vuln_sites": 1,
            "vuln_overrides": 0,
        },
    )
    write_json(
        tmp_path / "pack-check.json",
        {
            "pack_id": "sha256:payload",
            "format": 2,
            "bytes": 100,
            "sites": 1,
            "sections": 2,
            "vuln_rules": 7,
            "vuln_sites": 1,
            "vuln_overrides": 0,
            "vectorscan": 1,
            "xs_patterns": 10,
            "build_id": "build-1",
        },
    )
    status_before = {
        "schema_version": 1,
        "pack_format": 2,
        "pack_id": "sha256:payload",
        "config_sha256": "sha256:config",
        "mode": "enforce",
        "common_enabled": True,
        "vuln_enabled": True,
        "body_mode": "stream",
        "body_window_bytes": 65536,
        "body_overlap_bytes": 4096,
        "body_stream_limit_bytes": 16777216,
        "stream_forward": False,
        "nginx_version": "nginx/1.30.9",
    }
    write_json(tmp_path / "status-before.json", status_before)
    write_json(tmp_path / "status-after.json", status_before)
    workers = {
        "master_pid": 10,
        "master_alive": True,
        "master_comm": "nginx",
        "requested_workers": 2,
        "observed_workers": 2,
        "workers": [{"pid": 11}, {"pid": 12}],
        "other_children": [],
        "source": "/proc/<pid>/stat",
    }
    write_json(tmp_path / "workers-before.json", workers)
    write_json(tmp_path / "workers-after.json", workers)
    write_json(
        tmp_path / "cleanup.json",
        {
            "nginx_master_pid": 10,
            "nginx_master_stopped": True,
            "worker_pids": [11, 12],
            "workers_stopped": True,
            "upstream_pid": 20,
            "upstream_stopped": True,
            "verification": "checked via /proc/<pid>/stat",
        },
    )


def _blaze_full_replay_fixture():
    return {
        "mode": "keepalive_full_corpus",
        "corpus": {
            "total": 100,
            "black": 50,
            "white": 50,
            "selected": 100,
            "selected_black": 50,
            "selected_white": 50,
            "selection": "all",
            "effective_exclusions": {
                "excluded_black": 20,
                "exclusion_breakdown": {
                    "missing_body_framing": 19,
                    "url_fragment": 1,
                },
            },
        },
        "warmup": [
            {
                "run": 0,
                "attempted": 100,
                "completed": 99,
                "errors": 1,
                "timeout_count": 0,
                "elapsed_seconds": 1.5,
                "requests_per_sec": 66.0,
            }
        ],
        "runs": [
            {
                "run": 1,
                "attempted": 100,
                "completed": 98,
                "errors": 2,
                "timeout_count": 1,
                "elapsed_seconds": 1.25,
                "requests_per_sec": 78.4,
                "metrics": {
                    "full": {
                        "conservative": {
                            "tp": 40,
                            "fn": 10,
                            "fp": 1,
                            "tn": 47,
                            "detection_rate": 0.8,
                            "fp_rate": 0.02,
                            "accuracy": 0.887,
                        },
                        "valid_response_only": {
                            "total": 98,
                            "tp": 40,
                            "fn": 10,
                            "fp": 1,
                            "tn": 47,
                            "detection_rate": 0.8,
                            "fp_rate": 0.02,
                            "accuracy": 0.887,
                        },
                    },
                    "effective": {
                        "conservative": {
                            "total": 80,
                            "tp": 40,
                            "fn": 0,
                            "fp": 1,
                            "tn": 39,
                            "detection_rate": 1.0,
                            "fp_rate": 0.025,
                            "accuracy": 0.9875,
                        },
                        "valid_response_only": {
                            "total": 78,
                            "tp": 40,
                            "fn": 0,
                            "fp": 1,
                            "tn": 37,
                            "detection_rate": 1.0,
                            "fp_rate": 0.026,
                            "accuracy": 0.987,
                        },
                    },
                },
                "latency_ms": {
                    "count": 98,
                    "min": 0.5,
                    "mean": 1.2,
                    "p50": 1.0,
                    "p95": 2.0,
                    "p99": 3.0,
                    "max": 4.0,
                },
                "status_counts": {"200": 50, "403": 48},
                "errors_by_kind": {"timeout": 1, "reset": 1},
                "hit_client_timeout": False,
                "effective_black_missed": ["black-001"],
                "nonstandard_status_samples": [{"id": "white-001", "status": 500}],
            }
        ],
        "aggregate": {
            "measured_runs": 1,
            "median_rps": 78.4,
            "min_rps": 78.4,
            "max_rps": 78.4,
            "mean_rps": 78.4,
            "median_elapsed_seconds": 1.25,
        },
    }


def _blaze_keepalive_fixture():
    return {
        "mode": "keepalive",
        "duration_seconds": 2.0,
        "concurrency": 4,
        "selected_samples": ["a", "b"],
        "selection_method": "corpus-derived GET subset",
        "runs": [
            {
                "run": 1,
                "attempted": 100,
                "completed": 100,
                "errors": 0,
                "timeout_count": 0,
                "connections_opened": 5,
                "elapsed_seconds": 2.0,
                "requests_per_sec": 50.0,
                "status_counts": {"200": 100},
                "latency_ms": {
                    "min": 0.1,
                    "mean": 0.2,
                    "p50": 0.2,
                    "p95": 0.3,
                    "p99": 0.4,
                    "max": 0.5,
                },
            }
        ],
        "aggregate": {"median_rps": 50.0},
    }


def make_summary_fixture(tmp_path, *, with_keepalive):
    tmp_path = Path(tmp_path)
    results = tmp_path / "results"
    results.mkdir(parents=True)
    _write_blaze_engine_fixtures(tmp_path)
    write_json(results / "full-corpus.json", _blaze_full_replay_fixture())
    if with_keepalive:
        write_json(results / "keepalive.json", _blaze_keepalive_fixture())
    return tmp_path, results


class SummarizeBlazehttpTests(unittest.TestCase):
    def summarize_args(self, tmp_path, results, *, keepalive_ran, keep_output):
        return [
            tmp_path,
            results,
            "/corpus",
            "sha256:nginx-image",
            "2",
            "4",
            "1",
            "1",
            "high",
            "",
            "60s",
            "2s" if keepalive_ran == "1" else "",
            keepalive_ran,
            "8081",
            "8082",
            "1024",
            "confighex",
            "go1.26",
            keep_output,
        ]

    def test_summary_without_keepalive(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path, results = make_summary_fixture(
                tmp, with_keepalive=False
            )
            args = self.summarize_args(
                tmp_path, results, keepalive_ran="0", keep_output="/tmp/keep"
            )
            result = run_tool("summarize_blazehttp.py", *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            summary_md = (results / "summary.md").read_text(encoding="utf-8")
            self.assertEqual(result.stdout, summary_md)
            summary = json.loads((results / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["schema_version"], 1)
            self.assertEqual(summary["kind"], "waf-blazehttp-nginx-measurement")
            self.assertIs(summary["slo_claim"], False)
            self.assertEqual(
                summary["environment"]["nginx_image"], "sha256:nginx-image"
            )
            self.assertEqual(summary["settings"]["nginx_workers_requested"], 2)
            self.assertEqual(summary["settings"]["limit"], None)
            self.assertEqual(summary["settings"]["keep_output"], "/tmp/keep")
            self.assertTrue(summary["settings"]["workers_stable"])
            self.assertEqual(summary["pack"]["vectorscan"], 1)
            self.assertEqual(summary["pack"]["waf_pack_check"]["sections"], 2)
            self.assertEqual(summary["corpus"]["total"], 100)
            self.assertIsNone(summary["keepalive_rps"])
            self.assertEqual(len(summary["notes"]), 6)
            self.assertIn("# BlazeHTTP real-HTTP NGINX measurement", summary_md)
            self.assertIn("### Measured runs: full scope (primary, conservative)", summary_md)
            self.assertIn("Not run (RPS_DURATION was unset or zero).", summary_md)
            self.assertIn("Selected artifacts copied to: /tmp/keep", summary_md)
            self.assertIn("`black-001`", summary_md)
            self.assertIn("`white-001` (500)", summary_md)
            self.assertIn("PIDs before: 11, 12", summary_md)
            self.assertIn("80.00%", summary_md)

    def test_summary_with_keepalive(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path, results = make_summary_fixture(tmp, with_keepalive=True)
            args = self.summarize_args(
                tmp_path, results, keepalive_ran="1", keep_output=""
            )
            result = run_tool("summarize_blazehttp.py", *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads((results / "summary.json").read_text(encoding="utf-8"))
            self.assertIsNotNone(summary["keepalive_rps"])
            self.assertEqual(summary["settings"]["rps_duration"], "2s")
            self.assertIsNone(summary["settings"]["keep_output"])
            summary_md = (results / "summary.md").read_text(encoding="utf-8")
            self.assertIn("## Separate sustained keep-alive RPS scenario", summary_md)
            self.assertIn("Keep-alive median RPS: 50.00", summary_md)
            self.assertIn("No --keep-output directory was requested", summary_md)


def make_perf_summary_fixture(tmp_path):
    tmp_path = Path(tmp_path)
    write_json(
        tmp_path / "run-meta.json",
        {
            "settings": {
                "scenario_duration": "1s",
                "concurrency": 4,
                "nginx_workers": 8,
                "request_timeout": "60s",
                "pack_load_runs": 2,
                "body_16m_requests": None,
                "body_16m_concurrency": None,
                "cc_duration": "1s",
                "observe_duration": None,
                "ban_only": False,
            },
            "environment": {
                "nginx_version": "nginx/1.30.9",
                "go_version": "go1.26",
                "os": "Linux 6 x86_64",
                "cpu_count": "8",
            },
        },
    )
    write_json(
        tmp_path / "pack-build.json",
        {
            "format_version": 2,
            "size_bytes": 100,
            "pack_sha256": "sha256:file",
            "payload_sha256": "sha256:payload",
            "build_id": "build-1",
            "vuln_rules": 7,
        },
    )
    write_json(
        tmp_path / "pack-load.json",
        {
            "runs": 2,
            "min_seconds": 0.01,
            "median_seconds": 0.02,
            "mean_seconds": 0.02,
            "max_seconds": 0.03,
            "samples_seconds": [0.01, 0.03],
            "waf_pack_check": {
                "pack_id": "sha256:payload",
                "format": 2,
                "bytes": 100,
                "vuln_rules": 7,
                "vuln_sites": 1,
                "vuln_overrides": 0,
                "vectorscan": 1,
                "xs_patterns": 10,
            },
        },
    )
    write_json(
        tmp_path / "status-before.json",
        {"schema_version": 1, "config_sha256": "sha256:config"},
    )
    write_json(
        tmp_path / "status-after.json",
        {
            "schema_version": 1,
            "pack_id": "sha256:payload",
            "pack_format": 2,
            "config_sha256": "sha256:config",
            "mode": "enforce",
            "body_mode": "stream",
            "body_window_bytes": 65536,
            "body_overlap_bytes": 4096,
            "body_stream_limit_bytes": 16777216,
            "stream_forward": False,
            "cc_zone_configured": True,
            "cc_zone_name": "waf_cc",
            "cc_zone_size": "16m",
            "cc_zone_entries": 3,
            "cc_zone_used_bytes": 64,
            "cc_shm_full_total": 0,
            "geoip_configured": False,
            "event_socket_configured": False,
            "nginx_version": "nginx/1.30.9",
        },
    )
    for name in ("workers-before.json", "workers-after.json"):
        write_json(
            tmp_path / name,
            {
                "master_pid": 1,
                "master_alive": True,
                "master_comm": "nginx",
                "requested_workers": 8,
                "observed_workers": 8,
                "workers": [
                    {"pid": 100 + index, "comm": "nginx", "state": "S"}
                    for index in range(8)
                ],
            },
        )
    (tmp_path / "scenario-order.txt").write_text(
        "header_baseline\nheader_waf_block\nstream_64k_allow\n",
        encoding="utf-8",
    )
    write_json(
        tmp_path / "scenario-meta.json",
        {
            "header_baseline": {
                "description": "header-only baseline location without waf_site",
                "expected_status": 200,
                "mode": "none",
                "body": "-",
                "params": "-",
            },
            "header_waf_block": {
                "description": "header-only WAF block (literal match in target)",
                "expected_status": 403,
                "mode": "header_only",
                "body": "-",
                "params": "-",
            },
            "stream_64k_allow": {
                "description": "64 KiB body stream allow (64k window/4k overlap/16m limit)",
                "expected_status": 200,
                "mode": "stream",
                "body": "64 KiB",
                "params": "window=64k, overlap=4k, limit=16m",
            },
        },
    )
    write_json(
        tmp_path / "results" / "header_baseline.json",
        {
            "completed_requests": 2,
            "elapsed_seconds": 0.2,
            "requests_per_sec": 100.0,
            "error_count": 0,
            "status_counts": {"200": 2},
            "latency_ms": {"mean": 1.0, "p50": 1.0, "p95": 1.5, "p99": 2.0},
        },
    )
    write_json(
        tmp_path / "cpu" / "header_baseline.json",
        {
            "clock_ticks": 100,
            "before_cpu_ticks": 1000,
            "after_cpu_ticks": 1020,
            "delta_ticks": 20,
        },
    )
    write_json(
        tmp_path / "ban-hot-update.json",
        {
            "operations": {
                "manual_4096": {
                    "iterations": 10,
                    "warmup": 1,
                    "rules": 4096,
                    "body_bytes": 200000,
                    "min_ms": 1.0,
                    "median_ms": 2.0,
                    "mean_ms": 2.1,
                    "p95_ms": 3.0,
                    "max_ms": 3.5,
                    "samples_ms": [1.0, 2.0],
                }
            },
            "workers_before": [100],
            "workers_after": [100],
            "workers_unchanged": True,
        },
    )
    write_json(
        tmp_path / "results" / "header_waf_block.json",
        {
            "completed_requests": 1,
            "requests_per_sec": 50.0,
            "error_count": 1,
            "status_counts": {"200": 1},
            "latency_ms": {"mean": 2.0, "p50": 2.0, "p95": 2.5, "p99": 3.0},
        },
    )
    write_json(
        tmp_path / "results" / "stream_64k_allow.json",
        {
            "completed_requests": 3,
            "requests_per_sec": 75.0,
            "error_count": 0,
            "status_counts": {"200": 3},
            "latency_ms": {"mean": 1.5, "p50": 1.5, "p95": 2.0, "p99": 2.5},
        },
    )
    write_json(
        tmp_path / "rss" / "initial.json",
        {
            "master": {"pid": 10, "vm_rss_kib": 100, "vm_hwm_kib": 120},
            "workers": [{"pid": 11, "vm_rss_kib": 50, "vm_hwm_kib": 60}],
            "total_rss_kib": 150,
            "note": "summing per-process RSS double-counts shared pages",
        },
    )
    write_json(
        tmp_path / "rss" / "final.json",
        {
            "master": {"pid": 10, "vm_rss_kib": 110, "vm_hwm_kib": 130},
            "workers": [{"pid": 11, "vm_rss_kib": 50, "vm_hwm_kib": 70}],
            "total_rss_kib": 160,
            "note": "summing per-process RSS double-counts shared pages",
        },
    )
    write_json(tmp_path / "rss" / "header_baseline.json", {"total_rss_kib": 200})
    return tmp_path


class SummarizePerfTests(unittest.TestCase):
    def test_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = make_perf_summary_fixture(tmp)
            result = run_tool("summarize_perf.py", tmp_path)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            summary = json.loads(
                (tmp_path / "summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(summary["schema_version"], 1)
            self.assertEqual(summary["kind"], "waf-nginx-performance-baseline")
            self.assertIs(summary["slo_claim"], False)
            self.assertEqual(summary["environment"]["nginx_version"], "nginx/1.30.9")
            self.assertEqual(summary["settings"]["nginx_workers"], 8)
            self.assertEqual(summary["workers"]["before"]["observed_workers"], 8)
            self.assertEqual(summary["pack"]["vectorscan"], 1)
            self.assertEqual(summary["pack"]["load_seconds"]["runs"], 2)
            self.assertEqual(summary["runtime_status"]["config_sha256_before"], "sha256:config")
            self.assertEqual(
                summary["rss"]["observed_peak_total_rss_kib"], 200
            )
            self.assertEqual(len(summary["scenarios"]), 3)
            self.assertTrue(summary["scenarios"][0]["expected_status_ok"])
            self.assertFalse(summary["scenarios"][1]["expected_status_ok"])
            self.assertEqual(summary["scenarios"][2]["mode"], "stream")
            self.assertEqual(summary["scenarios"][2]["body"], "64 KiB")
            self.assertEqual(
                summary["scenarios"][2]["params"],
                "window=64k, overlap=4k, limit=16m",
            )
            self.assertEqual(summary["scenarios"][0]["cpu"]["delta_ticks"], 20)
            self.assertEqual(summary["scenarios"][0]["cpu"]["clock_ticks"], 100)
            self.assertAlmostEqual(
                summary["scenarios"][0]["cpu"]["cpu_seconds"], 0.2
            )
            self.assertAlmostEqual(
                summary["scenarios"][0]["cpu"]["avg_cores"], 1.0
            )
            self.assertAlmostEqual(
                summary["scenarios"][0]["cpu"]["ms_per_request"], 100.0
            )
            self.assertEqual(
                summary["ban_hot_update"]["operations"]["manual_4096"]["rules"],
                4096,
            )
            summary_md = (tmp_path / "summary.md").read_text(encoding="utf-8")
            self.assertIn("# WAF NGINX performance baseline", summary_md)
            self.assertIn("8 NGINX workers", summary_md)
            self.assertIn(
                "- NGINX workers: 8 observed (requested 8)", summary_md
            )
            self.assertIn("| header_baseline | none | - | 2 | 100.00 |", summary_md)
            self.assertIn(
                "| stream_64k_allow | stream | "
                "64 KiB / window=64k, overlap=4k, limit=16m | 3 | 75.00 |",
                summary_md,
            )
            self.assertIn(
                "- WARNING: header_waf_block expected HTTP 403", summary_md
            )
            self.assertIn("## NGINX CPU (`/proc`)", summary_md)
            self.assertIn("| header_baseline | 0.2000 | 1.000 | 100.000 |", summary_md)
            self.assertIn("## Ban hot update (`waf_ban_sock`)", summary_md)
            self.assertIn(
                "| manual_4096 | 4096 | 200000 | 10 | 1 | "
                "1.000 | 2.000 | 2.100 | 3.000 | 3.500 |",
                summary_md,
            )
            self.assertIn("Worker PIDs unchanged: True ([100] -> [100]).", summary_md)
            self.assertIn(
                "Observed peak sampled master+worker RSS total: 200 KiB",
                summary_md,
            )
            self.assertIn("| initial master | 10 | 100 | 120 |", summary_md)


if __name__ == "__main__":
    unittest.main()
