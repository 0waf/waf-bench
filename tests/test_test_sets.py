"""Unit tests for pinned external test sets and corpus builders."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from harness import test_sets
from harness.corpus_pack import iter_corpus_pack_records
from harness.test_sets import (
    StrideSampler,
    TestSetError,
    build_raw_http_request,
    build_wcp_request,
    ensure_local_data_path,
    requote_uri,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_zip(path: Path, members: dict[str, object]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, payload in members.items():
            if isinstance(payload, bytes):
                data = payload
            else:
                data = json.dumps(payload).encode("utf-8")
            archive.writestr(name, data)


class RawHttpBuilderTests(unittest.TestCase):
    def test_requote_uri_matches_requests_semantics(self) -> None:
        self.assertEqual(
            requote_uri("/a b?x=%7e&y=%2f"),
            "/a%20b?x=~&y=%2f",
        )
        self.assertEqual(requote_uri("/bad%zz"), "/bad%25zz")
        self.assertEqual(requote_uri("/bad%1G"), "/bad%251G")
        self.assertEqual(requote_uri("/%%20"), "/%%20")
        self.assertEqual(requote_uri("/trailing%"), "/trailing%")
        self.assertEqual(requote_uri("/%2"), "/%2")
        self.assertEqual(requote_uri("/café"), "/caf%C3%A9")

    def test_build_wcp_request_normalizes_headers_and_framing(self) -> None:
        raw = build_wcp_request(
            {
                "method": "post",
                "url": "/submit?q=a b#fragment",
                "headers": {
                    "host": "original.example",
                    "Content-Length": "999",
                    "Transfer-Encoding": "chunked",
                    "X-Latin": "café",
                    "X-Unicode": "中文",
                    "Cookie": "a=1",
                },
                "data": "x=1&y=2",
            }
        )
        head, body = raw.split(b"\r\n\r\n", 1)
        self.assertTrue(head.startswith(b"POST /submit?q=a%20b HTTP/1.1\r\n"))
        self.assertIn(b"Host: waf-bench.invalid\r\n", head)
        self.assertNotIn(b"original.example", head)
        self.assertNotIn(b"Transfer-Encoding", head)
        self.assertNotIn(b"Content-Length: 999", head)
        self.assertTrue(head.endswith(b"Content-Length: 7"))
        self.assertIn(b"X-Latin: caf\xe9\r\n", head)
        self.assertIn(b"X-Unicode: " + "中文".encode("utf-8") + b"\r\n", head)
        self.assertIn(b"Cookie: a=1\r\n", head)
        self.assertEqual(body, b"x=1&y=2")

    def test_wcp_empty_post_and_nul_body(self) -> None:
        empty_post = build_wcp_request(
            {"method": "POST", "url": "/", "headers": {"host": "x"}, "data": ""}
        )
        self.assertIn(b"Content-Length: 0\r\n", empty_post)
        empty_options = build_wcp_request(
            {"method": "OPTIONS", "url": "/", "headers": {}, "data": ""}
        )
        self.assertIn(b"Content-Length: 0\r\n", empty_options)
        empty_get = build_wcp_request(
            {"method": "GET", "url": "/", "headers": {}, "data": ""}
        )
        self.assertNotIn(b"Content-Length:", empty_get)
        nul_post = build_wcp_request(
            {
                "method": "PUT",
                "url": "/binary",
                "headers": {},
                "data": "a\x00b",
            }
        )
        head, body = nul_post.split(b"\r\n\r\n", 1)
        self.assertTrue(head.endswith(b"Content-Length: 3"))
        self.assertEqual(body, b"a\x00b")

    def test_raw_builder_rejects_unsafe_targets_and_headers(self) -> None:
        with self.assertRaises(TestSetError):
            build_raw_http_request(
                method="GET", target="/bad target", headers=(), body=b""
            )
        with self.assertRaises(TestSetError):
            build_wcp_request(
                {
                    "method": "GET",
                    "url": "/",
                    "headers": {"X-Test": "bad\r\nInjected: 1"},
                    "data": "",
                }
            )
        with self.assertRaises(TestSetError):
            build_wcp_request(
                {
                    "method": "GET",
                    "url": "http://example.com/",
                    "headers": {},
                    "data": "",
                }
            )


class SamplerTests(unittest.TestCase):
    def test_stride_sampler_exact_counts(self) -> None:
        for total, target in ((10, 5), (10, 1), (10, 10), (7, 3), (3, 2)):
            sampler = StrideSampler(total, target)
            selected = [i for i in range(total) if sampler.take()]
            self.assertEqual(len(selected), target, (total, target))
        with self.assertRaises(TestSetError):
            StrideSampler(10, 0)
        with self.assertRaises(TestSetError):
            StrideSampler(-1, 1)


class WcpConversionTests(unittest.TestCase):
    def test_fake_archives_convert_and_sample(self) -> None:
        malicious_records = [
            {
                "method": "GET",
                "url": "/?p=1",
                "headers": {"User-Agent": "x", "Connection": "close"},
                "data": "",
            },
            {
                "method": "POST",
                "url": "/x",
                "headers": {
                    "Content-Type": "application/x-www-form-urlencoded"
                },
                "data": "p=2",
            },
        ]
        legitimate_records = [
            {
                "method": "GET",
                "url": "/a#frag",
                "headers": {"host": "example.com", "Accept": "text/html"},
                "data": "",
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = root / "sources"
            sources.mkdir()
            malicious = sources / "malicious.zip"
            legitimate = sources / "legitimate.zip"
            make_zip(malicious, {"Malicious/sqli.json": malicious_records})
            make_zip(
                legitimate, {"Legitimate/site.json": legitimate_records}
            )
            malicious_bytes = malicious.read_bytes()
            legitimate_bytes = legitimate.read_bytes()
            with mock.patch.multiple(
                test_sets,
                WCP_MALICIOUS_SHA256=sha256_bytes(malicious_bytes),
                WCP_MALICIOUS_SIZE=len(malicious_bytes),
                WCP_LEGITIMATE_SHA256=sha256_bytes(legitimate_bytes),
                WCP_LEGITIMATE_SIZE=len(legitimate_bytes),
                WCP_EXPECTED_BLACK=2,
                WCP_EXPECTED_WHITE=1,
            ):
                out = root / "wcp.wbcorpus"
                metadata = test_sets.build_wcp_corpus(sources, out)
                self.assertEqual(metadata["samples"], 3)
                self.assertEqual(metadata["black"], 2)
                self.assertEqual(metadata["white"], 1)
                records = list(iter_corpus_pack_records(out))
                self.assertEqual(
                    [item[0] for item in records],
                    [
                        "wcp/malicious/sqli/000000",
                        "wcp/malicious/sqli/000001",
                        "wcp/legitimate/site/000000",
                    ],
                )
                self.assertIn(b"GET /?p=1 HTTP/1.1", records[0][2])
                self.assertEqual(records[0][1], "black")
                self.assertIn(b"Content-Length: 3\r\n", records[1][2])
                self.assertTrue(records[1][2].endswith(b"\r\n\r\np=2"))
                self.assertIn(b"GET /a HTTP/1.1", records[2][2])
                self.assertEqual(records[2][1], "white")
                self.assertNotIn(b"example.com", records[2][2])

                sampled = root / "wcp-sample.wbcorpus"
                sample_meta = test_sets.build_wcp_corpus(
                    sources, sampled, max_per_label=1
                )
                self.assertEqual(sample_meta["samples"], 2)
                self.assertEqual(sample_meta["black"], 1)
                self.assertEqual(sample_meta["white"], 1)
                self.assertEqual(
                    sample_meta["extra"]["selected_records"],
                    {"black": 1, "white": 1},
                )

    def test_wcp_source_count_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = root / "sources"
            sources.mkdir()
            malicious = sources / "malicious.zip"
            legitimate = sources / "legitimate.zip"
            make_zip(
                malicious,
                {
                    "Malicious/a.json": [
                        {
                            "method": "GET",
                            "url": "/",
                            "headers": {},
                            "data": "",
                        }
                    ]
                },
            )
            make_zip(
                legitimate,
                {
                    "Legitimate/a.json": [
                        {
                            "method": "GET",
                            "url": "/",
                            "headers": {},
                            "data": "",
                        }
                    ]
                },
            )
            with mock.patch.multiple(
                test_sets,
                WCP_MALICIOUS_SHA256=sha256_bytes(malicious.read_bytes()),
                WCP_MALICIOUS_SIZE=malicious.stat().st_size,
                WCP_LEGITIMATE_SHA256=sha256_bytes(legitimate.read_bytes()),
                WCP_LEGITIMATE_SIZE=legitimate.stat().st_size,
                WCP_EXPECTED_BLACK=2,
                WCP_EXPECTED_WHITE=1,
            ):
                with self.assertRaises(TestSetError):
                    test_sets.build_wcp_corpus(sources, root / "bad.wbcorpus")


class SecVecConversionTests(unittest.TestCase):
    def test_fake_jsonl_projection_and_split_filter(self) -> None:
        rows = [
            {
                "id": "wild-001",
                "label": "AtkSQLi",
                "split": "wild_holdout",
                "payload": "a b&c",
            },
            {
                "id": "wild-002",
                "label": "BenignNaturalText",
                "split": "wild_holdout",
                "payload": "hello",
            },
            {
                "id": "wild-003",
                "label": "AtkXSS",
                "split": "wild_holdout",
                "payload": "<script>alert(1)</script>",
            },
            {
                "id": "wild-000",
                "label": "AtkSQLi",
                "split": "wild_train",
                "payload": "1' or 1=1",
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_dir = root / "source"
            source_dir.mkdir()
            source_file = source_dir / "wild_github_benchmark.jsonl"
            source_file.write_text(
                "".join(json.dumps(row) + "\n" for row in rows),
                encoding="utf-8",
            )
            data = source_file.read_bytes()
            expected = {"wild_holdout": {"black": 2, "white": 1}}
            with mock.patch.multiple(
                test_sets,
                SECVEC_DATASET_SHA256=sha256_bytes(data),
                SECVEC_DATASET_SIZE=len(data),
                SECVEC_SPLIT_EXPECTED=expected,
            ):
                out = root / "secvec.wbcorpus"
                metadata = test_sets.build_secvec_corpus(
                    source_dir, out, split="wild_holdout"
                )
                self.assertEqual(metadata["samples"], 3)
                self.assertEqual(metadata["black"], 2)
                self.assertEqual(metadata["white"], 1)
                records = list(iter_corpus_pack_records(out))
                self.assertEqual(len(records), 3)
                self.assertEqual(records[0][0], "secvec/wild_holdout/wild-001/AtkSQLi")
                head, body = records[0][2].split(b"\r\n\r\n", 1)
                self.assertTrue(head.startswith(b"POST / HTTP/1.1\r\n"))
                self.assertIn(
                    b"Content-Type: application/x-www-form-urlencoded\r\n", head
                )
                self.assertEqual(body, b"input=a%20b%26c")
                self.assertEqual(records[0][1], "black")
                self.assertEqual(records[1][1], "white")
                self.assertEqual(records[2][1], "black")

                query_out = root / "secvec-query.wbcorpus"
                test_sets.build_secvec_corpus(
                    source_dir,
                    query_out,
                    split="wild_holdout",
                    projection="query",
                )
                first_query = next(iter_corpus_pack_records(query_out))[2]
                self.assertIn(
                    b"GET /?input=a%20b%26c HTTP/1.1\r\n", first_query
                )

                sample_out = root / "secvec-sample.wbcorpus"
                sample_meta = test_sets.build_secvec_corpus(
                    source_dir,
                    sample_out,
                    split="wild_holdout",
                    max_per_label=1,
                )
                self.assertEqual(sample_meta["samples"], 2)
                self.assertEqual(sample_meta["black"], 1)
                self.assertEqual(sample_meta["white"], 1)

    def test_secvec_rejects_wrong_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_dir = root / "source"
            source_dir.mkdir()
            source_file = source_dir / "wild_github_benchmark.jsonl"
            source_file.write_text(
                json.dumps(
                    {
                        "id": "wild-001",
                        "label": "AtkSQLi",
                        "split": "wild_holdout",
                        "payload": "x",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            data = source_file.read_bytes()
            with mock.patch.multiple(
                test_sets,
                SECVEC_DATASET_SHA256=sha256_bytes(data),
                SECVEC_DATASET_SIZE=len(data),
                SECVEC_SPLIT_EXPECTED={
                    "wild_holdout": {"black": 2, "white": 1}
                },
            ):
                with self.assertRaises(TestSetError):
                    test_sets.build_secvec_corpus(
                        source_dir, root / "bad.wbcorpus"
                    )


class GoTestWafConversionTests(unittest.TestCase):
    def test_exported_jsonl_converts_to_pack(self) -> None:
        black_raw = b"POST / HTTP/1.1\r\nHost: waf-bench.invalid\r\nContent-Length: 3\r\n\r\nabc"
        white_raw = b"GET / HTTP/1.1\r\nHost: waf-bench.invalid\r\n\r\n"
        exported_rows = [
            {
                "id": "gotestwaf/owasp/sqli/0001/Plain/URLParam",
                "label": "black",
                "request_b64": base64.b64encode(black_raw).decode("ascii"),
                "test_set": "owasp",
                "test_case": "sqli",
                "encoder": "Plain",
                "placeholder": "URLParam",
                "type": "SQL Injection",
            },
            {
                "id": "gotestwaf/false-pos/texts/0002/Plain/URLParam",
                "label": "white",
                "request_b64": base64.b64encode(white_raw).decode("ascii"),
                "test_set": "false-pos",
                "test_case": "texts",
                "encoder": "Plain",
                "placeholder": "URLParam",
                "type": "False positive",
            },
            {
                "id": "gotestwaf/owasp-api/grpc/0003/Plain/gRPC",
                "label": "black",
                "test_set": "owasp-api",
                "test_case": "grpc",
                "encoder": "Plain",
                "placeholder": "gRPC",
                "skipped": True,
                "reason": "gRPC requires an endpoint",
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_dir = root / "gotestwaf"
            (source_dir / "testcases" / "owasp").mkdir(parents=True)
            (source_dir / "testcases" / "owasp" / "x.yml").write_text(
                "payload: []\n", encoding="utf-8"
            )
            (source_dir / "config.yaml").write_text(
                "headers: {}\n", encoding="utf-8"
            )
            (source_dir / "go.mod").write_text(
                "module example.invalid/gotestwaf\n", encoding="utf-8"
            )
            export_dir = root / "export-tmp"
            export_dir.mkdir()
            exported = export_dir / "exported.jsonl"
            exported.write_text(
                "".join(json.dumps(row) + "\n" for row in exported_rows),
                encoding="utf-8",
            )
            tree_sha = "b" * 64

            def fake_export(source: Path, out_path: Path) -> Path:
                out_path = Path(out_path)
                out_path.write_bytes(exported.read_bytes())
                return out_path

            with mock.patch.multiple(
                test_sets,
                GOTESTWAF_REVISION="a" * 40,
                GOTESTWAF_TREE_SHA256=tree_sha,
                GOTESTWAF_EXPECTED_BLACK=1,
                GOTESTWAF_EXPECTED_WHITE=1,
                GOTESTWAF_EXPECTED_SKIPPED=1,
            ), mock.patch.object(
                test_sets, "_run_git", return_value="a" * 40
            ), mock.patch.object(
                test_sets, "gotestwaf_tree_sha256", return_value=tree_sha
            ), mock.patch.object(
                test_sets, "_gotestwaf_export", side_effect=fake_export
            ):
                out = root / "gotestwaf.wbcorpus"
                metadata = test_sets.build_gotestwaf_corpus(source_dir, out)
                self.assertEqual(metadata["samples"], 2)
                self.assertEqual(metadata["black"], 1)
                self.assertEqual(metadata["white"], 1)
                records = list(iter_corpus_pack_records(out))
                self.assertEqual(records[0][2], black_raw)
                self.assertEqual(records[1][2], white_raw)
                self.assertEqual(
                    len(metadata["extra"]["skipped"]),
                    1,
                )
                self.assertTrue(metadata["extra"]["randomized_tokens_normalized"])

    def test_helper_template_is_present(self) -> None:
        template = REPO_ROOT / "tools" / "gotestwaf_export.go.tmpl"
        self.assertTrue(template.is_file())
        text = template.read_text(encoding="utf-8")
        self.assertIn("normalizeRandomizedPlaceholder", text)
        self.assertIn("db.LoadTestCases", text)


class PathAndCacheTests(unittest.TestCase):
    def test_local_data_path_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            external = Path(tmp) / "corpus.wbcorpus"
            self.assertEqual(ensure_local_data_path(external), external.resolve())
            inside_data = REPO_ROOT / ".data" / "corpora" / "demo.wbcorpus"
            self.assertEqual(
                ensure_local_data_path(inside_data), inside_data.resolve()
            )
            with self.assertRaises(TestSetError):
                ensure_local_data_path(REPO_ROOT / "tracked.wbcorpus")

    def test_download_cache_hit_and_corruption_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "file.bin"
            payload = b"hello world"
            path.write_bytes(payload)
            digest = sha256_bytes(payload)
            self.assertEqual(
                test_sets._download_file(
                    "https://example.invalid/file.bin",
                    path,
                    sha256=digest,
                    size=len(payload),
                ),
                path,
            )
            path.write_bytes(b"HELLO WORLD")
            with self.assertRaises(TestSetError):
                test_sets._download_file(
                    "https://example.invalid/file.bin",
                    path,
                    sha256=digest,
                    size=len(payload),
                )


class TestSetCliTests(unittest.TestCase):
    def test_cli_help_and_list_json(self) -> None:
        script = REPO_ROOT / "scripts" / "fetch-test-sets.py"
        help_result = subprocess.run(
            [sys.executable, str(script), "--help"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        list_result = subprocess.run(
            [sys.executable, str(script), "list", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(list_result.returncode, 0, list_result.stderr)
        items = json.loads(list_result.stdout)
        self.assertEqual([item["id"] for item in items], ["wcp", "secvec", "gotestwaf"])


if __name__ == "__main__":
    unittest.main()
