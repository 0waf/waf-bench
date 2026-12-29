"""Unit tests for the random-access waf-bench corpus pack format."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
from pathlib import Path

from harness.corpus_pack import (
    CORPUS_PACK_HEADER_SIZE,
    CORPUS_PACK_INDEX_ENTRY_SIZE,
    CORPUS_PACK_MAGIC,
    CorpusPackError,
    CorpusPackWriter,
    inspect_corpus_pack,
    iter_corpus_pack_records,
    read_corpus_pack_header,
    verify_corpus_pack,
)


def write_pack(
    path: Path,
    records: list[tuple[str, str, bytes]],
    *,
    replace: bool = False,
) -> Path:
    with CorpusPackWriter(
        path,
        dataset_id="demo",
        name="Demo Dataset",
        version="v1.2.3",
        source="https://example.invalid/demo",
        revision="0123456789abcdef",
        license_text="MIT",
        projection="demo-http-v1",
        notes=["unit test"],
        extra={"k": "v"},
        replace=replace,
    ) as writer:
        for record_id, label, raw in records:
            writer.add(record_id, label, raw)
    return path


class CorpusPackTests(unittest.TestCase):
    def test_roundtrip_metadata_and_determinism(self) -> None:
        records = [
            ("demo/1", "black", b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"),
            ("demo/2", "white", b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n"),
            ("demo/3", "white", b"POST /c HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = write_pack(root / "one.wbcorpus", records)
            second = write_pack(root / "two.wbcorpus", records)
            self.assertEqual(first.read_bytes(), second.read_bytes())

            header = verify_corpus_pack(first, full=True)
            self.assertEqual(header["records"], 3)
            self.assertEqual(header["black"], 1)
            self.assertEqual(header["white"], 2)
            self.assertEqual(header["format"], "waf-bench-corpus-v1")
            self.assertEqual(
                list(iter_corpus_pack_records(first)),
                records,
            )
            self.assertEqual(list(iter_corpus_pack_records(first, limit=1)), records[:1])

            metadata = inspect_corpus_pack(first)
            self.assertEqual(metadata["id"], "demo")
            self.assertEqual(metadata["samples"], 3)
            self.assertEqual(metadata["scopes"]["full"]["samples"], 3)
            self.assertEqual(
                metadata["scopes"]["effective"]["sha256"],
                metadata["sha256"],
            )
            self.assertEqual(metadata["pack_file"], "one.wbcorpus")

    def test_effective_exclusions_recompute_scope(self) -> None:
        records = [
            ("demo/1", "black", b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"),
            ("demo/2", "black", b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n"),
            ("demo/3", "white", b"GET /c HTTP/1.1\r\nHost: x\r\n\r\n"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            pack = write_pack(Path(tmp) / "demo.wbcorpus", records)
            metadata = inspect_corpus_pack(pack, effective_exclusions=["demo/1"])
            self.assertEqual(metadata["scopes"]["full"]["samples"], 3)
            self.assertEqual(metadata["scopes"]["effective"]["samples"], 2)
            self.assertEqual(metadata["scopes"]["effective"]["black"], 1)
            self.assertEqual(metadata["scopes"]["effective"]["white"], 1)
            self.assertNotEqual(
                metadata["scopes"]["effective"]["sha256"],
                metadata["sha256"],
            )
            with self.assertRaises(CorpusPackError):
                inspect_corpus_pack(pack, effective_exclusions=["missing"])

    def test_duplicate_ids_and_invalid_fields_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.wbcorpus"
            with self.assertRaises(CorpusPackError):
                with CorpusPackWriter(
                    path,
                    dataset_id="Bad ID",
                    name="x",
                    version="v1",
                    source="https://example.invalid",
                    projection="test",
                ):
                    pass
            with self.assertRaises(CorpusPackError):
                with CorpusPackWriter(
                    path,
                    dataset_id="demo",
                    name="x",
                    version="v1",
                    source="https://example.invalid",
                    projection="test",
                ) as writer:
                    writer.add("a", "black", b"x")
                    writer.add("a", "black", b"y")
            self.assertFalse(path.exists())
            with self.assertRaises(CorpusPackError):
                with CorpusPackWriter(
                    path,
                    dataset_id="demo",
                    name="x",
                    version="v1",
                    source="https://example.invalid",
                    projection="test",
                ) as writer:
                    writer.add("a", "gray", b"x")
            with self.assertRaises(CorpusPackError):
                with CorpusPackWriter(
                    path,
                    dataset_id="demo",
                    name="x",
                    version="v1",
                    source="https://example.invalid",
                    projection="test",
                ) as writer:
                    writer.add("a", "black", b"")

    def test_existing_pack_requires_replace(self) -> None:
        records = [("a", "black", b"GET / HTTP/1.1\r\n\r\n")]
        with tempfile.TemporaryDirectory() as tmp:
            path = write_pack(Path(tmp) / "demo.wbcorpus", records)
            with self.assertRaises(FileExistsError):
                write_pack(path, records)
            write_pack(path, records, replace=True)
            self.assertEqual(read_corpus_pack_header(path)["records"], 1)

    def test_corrupt_pack_is_rejected(self) -> None:
        records = [("a", "black", b"GET / HTTP/1.1\r\n\r\n")]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = write_pack(root / "demo.wbcorpus", records)
            data = bytearray(path.read_bytes())

            bad_magic = root / "bad-magic.wbcorpus"
            bad_magic.write_bytes(b"NOTAPACK" + data[8:])
            with self.assertRaises(CorpusPackError):
                read_corpus_pack_header(bad_magic)

            truncated = root / "truncated.wbcorpus"
            truncated.write_bytes(data[:-1])
            with self.assertRaises(CorpusPackError):
                read_corpus_pack_header(truncated)

            bad_label = bytearray(data)
            # Locate the index section from the header and corrupt label byte.
            header = read_corpus_pack_header(path)
            index_offset = int(header["index_offset"])
            bad_label[index_offset + 20] = 7
            bad_label_path = root / "bad-label.wbcorpus"
            bad_label_path.write_bytes(bytes(bad_label))
            with self.assertRaises(CorpusPackError):
                verify_corpus_pack(bad_label_path, full=True)

            bad_data = bytearray(data)
            bad_data[int(header["data_offset"])] ^= 0x01
            bad_data_path = root / "bad-data.wbcorpus"
            bad_data_path.write_bytes(bytes(bad_data))
            with self.assertRaises(CorpusPackError):
                verify_corpus_pack(bad_data_path, full=True)

            bad_id = bytearray(data)
            bad_id[int(header["ids_offset"])] = 0xFF
            bad_id_path = root / "bad-id.wbcorpus"
            bad_id_path.write_bytes(bytes(bad_id))
            with self.assertRaises(CorpusPackError):
                verify_corpus_pack(bad_id_path, full=True)

    def test_header_rejects_inconsistent_counts(self) -> None:
        records = [("a", "black", b"GET / HTTP/1.1\r\n\r\n")]
        with tempfile.TemporaryDirectory() as tmp:
            path = write_pack(Path(tmp) / "demo.wbcorpus", records)
            data = bytearray(path.read_bytes())
            header_raw = bytes(
                data[12 : 12 + CORPUS_PACK_HEADER_SIZE]
            ).rstrip(b" ")
            header = json.loads(header_raw.decode("utf-8"))
            header["black"] = 2
            encoded = json.dumps(
                header, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            padded = encoded + b" " * (CORPUS_PACK_HEADER_SIZE - len(encoded))
            data[12 : 12 + CORPUS_PACK_HEADER_SIZE] = padded
            path.write_bytes(bytes(data))
            with self.assertRaises(CorpusPackError):
                read_corpus_pack_header(path)

    def test_index_entry_size_constant(self) -> None:
        self.assertEqual(CORPUS_PACK_INDEX_ENTRY_SIZE, 24)
        self.assertEqual(CORPUS_PACK_MAGIC, b"WBCORP01")


if __name__ == "__main__":
    unittest.main()
