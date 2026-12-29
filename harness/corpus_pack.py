"""Compact, random-access corpus pack for large external test sets.

The pack keeps one raw HTTP request per record and stores a fixed-size index so
the Go replay tool can read individual requests without unpacking the whole
corpus into memory or creating one file per request. Packs are local data
artifacts and must stay under ``.data/`` or another external path.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

CORPUS_PACK_MAGIC = b"WBCORP01"
CORPUS_PACK_FORMAT = "waf-bench-corpus-v1"
CORPUS_PACK_HASH_KIND = "ordered-record-sha256-v1"
CORPUS_PACK_HEADER_SIZE = 4096
CORPUS_PACK_INDEX_ENTRY_SIZE = 24
CORPUS_PACK_INDEX = struct.Struct(">QIIIB3x")
CORPUS_PACK_MAX_SAMPLE_BYTES = 128 << 20
_PACK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_LABEL_BYTES = {"white": 0, "black": 1}
_BYTE_LABELS = {value: key for key, value in _LABEL_BYTES.items()}


class CorpusPackError(ValueError):
    """Raised when a corpus pack is malformed or cannot be written safely."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _nonempty_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CorpusPackError(f"{name} must be a non-empty string")
    return value.strip()


@dataclass
class _IndexEntry:
    data_offset: int
    data_length: int
    id_offset: int
    id_length: int
    label_byte: int


class CorpusPackWriter:
    """Stream records into a deterministic ``.wbcorpus`` file.

    The write order is preserved and hashed into ``records_sha256`` using a
    length-prefixed canonical record encoding. No timestamps or host paths are
    stored in the header, so repeated builds from the same inputs are
    byte-identical.
    """

    def __init__(
        self,
        path: Path,
        *,
        dataset_id: str,
        name: str,
        version: str,
        source: str,
        projection: str,
        revision: str | None = None,
        license_text: str | None = None,
        source_sha256: str | None = None,
        source_files: int | None = None,
        notes: Iterable[str] = (),
        extra: Mapping[str, Any] | None = None,
        replace: bool = False,
    ) -> None:
        self.path = Path(path)
        self.dataset_id = _nonempty_text(dataset_id, "dataset_id")
        if not _PACK_ID_RE.fullmatch(self.dataset_id):
            raise CorpusPackError(
                "dataset_id must use lowercase letters, digits, dot, underscore, or hyphen"
            )
        self.name = _nonempty_text(name, "name")
        self.version = _nonempty_text(version, "version")
        self.source = _nonempty_text(source, "source")
        self.projection = _nonempty_text(projection, "projection")
        self.revision = revision.strip() if isinstance(revision, str) and revision.strip() else None
        self.license_text = (
            license_text.strip()
            if isinstance(license_text, str) and license_text.strip()
            else None
        )
        self.source_sha256 = (
            source_sha256.strip().lower()
            if isinstance(source_sha256, str) and source_sha256.strip()
            else None
        )
        if self.source_sha256 is not None and not re.fullmatch(
            r"[0-9a-f]{64}", self.source_sha256
        ):
            raise CorpusPackError("source_sha256 must be a 64-character hex digest")
        if source_files is not None and (
            not isinstance(source_files, int) or isinstance(source_files, bool) or source_files < 0
        ):
            raise CorpusPackError("source_files must be a non-negative integer")
        self.source_files = source_files
        self.notes = [str(item) for item in notes]
        self.extra = dict(extra or {})
        self.replace = replace

        self._tmp_path: Path | None = None
        self._handle: Any = None
        self._ids = bytearray()
        self._index = bytearray()
        self._digest = hashlib.sha256()
        self._record_ids: set[str] = set()
        self._records = 0
        self._black = 0
        self._white = 0
        self._data_bytes = 0
        self._data_offset = 12 + CORPUS_PACK_HEADER_SIZE

    def __enter__(self) -> "CorpusPackWriter":
        if self.path.exists() and not self.replace:
            raise FileExistsError(f"corpus pack already exists: {self.path}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(
            mode="w+b",
            prefix=f".{self.path.name}.",
            suffix=".tmp",
            dir=self.path.parent,
            delete=False,
        )
        self._tmp_path = Path(handle.name)
        self._handle = handle
        handle.write(b"\x00" * self._data_offset)
        return self

    def add(self, record_id: str, label: str, raw: bytes) -> None:
        if self._handle is None:
            raise CorpusPackError("CorpusPackWriter must be entered before add()")
        if not isinstance(record_id, str) or not record_id:
            raise CorpusPackError("record_id must be a non-empty string")
        if record_id in self._record_ids:
            raise CorpusPackError(f"duplicate record_id: {record_id}")
        if label not in _LABEL_BYTES:
            raise CorpusPackError(f"invalid label {label!r}; expected black or white")
        if not isinstance(raw, (bytes, bytearray)):
            raise CorpusPackError("request bytes must be bytes")
        raw_bytes = bytes(raw)
        if not raw_bytes:
            raise CorpusPackError(f"record {record_id} has empty request bytes")
        if len(raw_bytes) > CORPUS_PACK_MAX_SAMPLE_BYTES:
            raise CorpusPackError(
                f"record {record_id} exceeds {CORPUS_PACK_MAX_SAMPLE_BYTES} bytes"
            )
        id_bytes = record_id.encode("utf-8")
        if len(id_bytes) >= 1 << 32:
            raise CorpusPackError(f"record_id is too long: {record_id}")

        data_offset = self._data_bytes
        id_offset = len(self._ids)
        self._handle.write(raw_bytes)
        self._ids.extend(id_bytes)
        self._index.extend(
            CORPUS_PACK_INDEX.pack(
                data_offset,
                len(raw_bytes),
                id_offset,
                len(id_bytes),
                _LABEL_BYTES[label],
            )
        )
        self._digest.update(
            struct.pack(">BII", _LABEL_BYTES[label], len(id_bytes), len(raw_bytes))
        )
        self._digest.update(id_bytes)
        self._digest.update(raw_bytes)
        self._record_ids.add(record_id)
        self._records += 1
        self._data_bytes += len(raw_bytes)
        if label == "black":
            self._black += 1
        else:
            self._white += 1

    def finish(self) -> dict[str, Any]:
        if self._handle is None or self._tmp_path is None:
            raise CorpusPackError("CorpusPackWriter must be entered before finish()")
        if self._records == 0:
            raise CorpusPackError("corpus pack has no records")

        handle = self._handle
        ids_offset = handle.tell()
        handle.write(self._ids)
        ids_bytes = len(self._ids)
        index_offset = handle.tell()
        handle.write(self._index)
        file_size = handle.tell()

        header = {
            "format": CORPUS_PACK_FORMAT,
            "id": self.dataset_id,
            "name": self.name,
            "version": self.version,
            "source": self.source,
            "revision": self.revision,
            "license": self.license_text,
            "projection": self.projection,
            "records": self._records,
            "black": self._black,
            "white": self._white,
            "records_sha256": self._digest.hexdigest(),
            "hash_kind": CORPUS_PACK_HASH_KIND,
            "data_offset": self._data_offset,
            "data_bytes": self._data_bytes,
            "ids_offset": ids_offset,
            "ids_bytes": ids_bytes,
            "index_offset": index_offset,
            "index_entry_size": CORPUS_PACK_INDEX_ENTRY_SIZE,
            "file_size": file_size,
            "source_sha256": self.source_sha256,
            "source_files": self.source_files,
            "notes": self.notes,
            "extra": self.extra,
        }
        encoded = json.dumps(
            header,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(encoded) > CORPUS_PACK_HEADER_SIZE:
            raise CorpusPackError(
                f"corpus pack header is {len(encoded)} bytes; maximum is {CORPUS_PACK_HEADER_SIZE}"
            )
        padded = encoded + b" " * (CORPUS_PACK_HEADER_SIZE - len(encoded))
        handle.seek(0)
        handle.write(CORPUS_PACK_MAGIC)
        handle.write(struct.pack(">I", CORPUS_PACK_HEADER_SIZE))
        handle.write(padded)
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        self._handle = None
        os.replace(self._tmp_path, self.path)
        self._tmp_path = None
        return read_corpus_pack_header(self.path)

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        if exc_type is None and self._handle is not None and self._tmp_path is not None:
            try:
                self.finish()
                return
            except Exception:
                self._cleanup()
                raise
        self._cleanup()

    def _cleanup(self) -> None:
        if self._handle is not None:
            try:
                self._handle.close()
            finally:
                self._handle = None
        if self._tmp_path is not None:
            try:
                self._tmp_path.unlink(missing_ok=True)
            finally:
                self._tmp_path = None


def read_corpus_pack_header(path: Path) -> dict[str, Any]:
    path = Path(path)
    try:
        file_size = path.stat().st_size
    except OSError as exc:
        raise CorpusPackError(f"cannot stat corpus pack {path}: {exc}") from exc
    if file_size < 12 + CORPUS_PACK_HEADER_SIZE:
        raise CorpusPackError(f"corpus pack is too small: {path}")
    with path.open("rb") as handle:
        prefix = handle.read(12)
        if len(prefix) != 12 or prefix[:8] != CORPUS_PACK_MAGIC:
            raise CorpusPackError(f"not a waf-bench corpus pack: {path}")
        header_length = struct.unpack(">I", prefix[8:12])[0]
        if header_length != CORPUS_PACK_HEADER_SIZE:
            raise CorpusPackError(
                f"unsupported corpus pack header length: {header_length}"
            )
        raw_header = handle.read(header_length).rstrip(b" ")
    try:
        header = json.loads(raw_header.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CorpusPackError(f"invalid corpus pack header JSON: {exc}") from exc
    if not isinstance(header, dict):
        raise CorpusPackError("corpus pack header must be a JSON object")
    _validate_header(header, file_size=file_size)
    return header


def _validate_header(header: dict[str, Any], *, file_size: int) -> None:
    if header.get("format") != CORPUS_PACK_FORMAT:
        raise CorpusPackError(
            f"unsupported corpus pack format: {header.get('format')!r}"
        )
    for key in ("id", "name", "version", "source", "projection", "hash_kind"):
        _nonempty_text(header.get(key), f"header.{key}")
    if not _PACK_ID_RE.fullmatch(str(header["id"])):
        raise CorpusPackError("header.id is invalid")
    records = header.get("records")
    black = header.get("black")
    white = header.get("white")
    for name, value in (("records", records), ("black", black), ("white", white)):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise CorpusPackError(f"header.{name} must be a non-negative integer")
    if records <= 0:
        raise CorpusPackError("header.records must be positive")
    if records != black + white:
        raise CorpusPackError("header.records must equal header.black + header.white")
    sha = header.get("records_sha256")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise CorpusPackError("header.records_sha256 must be 64 lowercase hex characters")

    data_offset = header.get("data_offset")
    data_bytes = header.get("data_bytes")
    ids_offset = header.get("ids_offset")
    ids_bytes = header.get("ids_bytes")
    index_offset = header.get("index_offset")
    entry_size = header.get("index_entry_size")
    declared_size = header.get("file_size")
    for name, value in (
        ("data_offset", data_offset),
        ("data_bytes", data_bytes),
        ("ids_offset", ids_offset),
        ("ids_bytes", ids_bytes),
        ("index_offset", index_offset),
        ("file_size", declared_size),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise CorpusPackError(f"header.{name} must be a non-negative integer")
    if entry_size != CORPUS_PACK_INDEX_ENTRY_SIZE:
        raise CorpusPackError(
            f"unsupported corpus pack index entry size: {entry_size!r}"
        )
    if declared_size != file_size:
        raise CorpusPackError(
            f"corpus pack file size mismatch: header={declared_size}, actual={file_size}"
        )
    if data_offset < 12 + CORPUS_PACK_HEADER_SIZE:
        raise CorpusPackError("header.data_offset overlaps the pack header")
    if ids_offset != data_offset + data_bytes:
        raise CorpusPackError("header.ids_offset does not follow the data section")
    if index_offset != ids_offset + ids_bytes:
        raise CorpusPackError("header.index_offset does not follow the ids section")
    expected_index_bytes = records * CORPUS_PACK_INDEX_ENTRY_SIZE
    if index_offset + expected_index_bytes != file_size:
        raise CorpusPackError("corpus pack index section size does not match records")


def iter_corpus_pack_records(
    path: Path,
    *,
    limit: int | None = None,
) -> Iterator[tuple[str, str, bytes]]:
    path = Path(path)
    header = read_corpus_pack_header(path)
    records = int(header["records"])
    if limit is not None:
        if limit < 0:
            raise CorpusPackError("limit must be non-negative")
        records = min(records, limit)
    data_offset = int(header["data_offset"])
    ids_offset = int(header["ids_offset"])
    index_offset = int(header["index_offset"])
    ids_bytes = int(header["ids_bytes"])
    data_bytes = int(header["data_bytes"])
    with path.open("rb") as handle:
        handle.seek(ids_offset)
        id_blob = handle.read(ids_bytes)
        if len(id_blob) != ids_bytes:
            raise CorpusPackError("short read while loading corpus pack ids")
        for index in range(records):
            handle.seek(index_offset + index * CORPUS_PACK_INDEX_ENTRY_SIZE)
            raw_entry = handle.read(CORPUS_PACK_INDEX_ENTRY_SIZE)
            if len(raw_entry) != CORPUS_PACK_INDEX_ENTRY_SIZE:
                raise CorpusPackError(f"short index entry at record {index}")
            entry = _unpack_index(raw_entry, index)
            if entry.data_offset + entry.data_length > data_bytes:
                raise CorpusPackError(f"record {index} data range exceeds data section")
            if entry.id_offset + entry.id_length > len(id_blob):
                raise CorpusPackError(f"record {index} id range exceeds ids section")
            raw_id = id_blob[
                entry.id_offset : entry.id_offset + entry.id_length
            ]
            try:
                record_id = raw_id.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CorpusPackError(
                    f"record {index} id is not valid UTF-8"
                ) from exc
            handle.seek(data_offset + entry.data_offset)
            raw = handle.read(entry.data_length)
            if len(raw) != entry.data_length:
                raise CorpusPackError(f"short data read at record {index}")
            yield record_id, _BYTE_LABELS[entry.label_byte], raw


def _unpack_index(raw_entry: bytes, index: int) -> _IndexEntry:
    data_offset, data_length, id_offset, id_length, label_byte = CORPUS_PACK_INDEX.unpack(
        raw_entry
    )
    if label_byte not in _BYTE_LABELS:
        raise CorpusPackError(f"record {index} has invalid label byte {label_byte}")
    if data_length == 0:
        raise CorpusPackError(f"record {index} has empty request data")
    if data_length > CORPUS_PACK_MAX_SAMPLE_BYTES:
        raise CorpusPackError(f"record {index} exceeds maximum sample size")
    if id_length == 0:
        raise CorpusPackError(f"record {index} has empty id")
    return _IndexEntry(
        data_offset=data_offset,
        data_length=data_length,
        id_offset=id_offset,
        id_length=id_length,
        label_byte=label_byte,
    )


def verify_corpus_pack(path: Path, *, full: bool = False) -> dict[str, Any]:
    """Validate the header and optionally recompute the canonical record hash."""

    path = Path(path)
    header = read_corpus_pack_header(path)
    if not full:
        return header
    digest = hashlib.sha256()
    records = 0
    black = 0
    white = 0
    seen: set[str] = set()
    for record_id, label, raw in iter_corpus_pack_records(path):
        if record_id in seen:
            raise CorpusPackError(f"duplicate record id: {record_id}")
        seen.add(record_id)
        id_bytes = record_id.encode("utf-8")
        digest.update(struct.pack(">BII", _LABEL_BYTES[label], len(id_bytes), len(raw)))
        digest.update(id_bytes)
        digest.update(raw)
        records += 1
        if label == "black":
            black += 1
        else:
            white += 1
    if records != header["records"] or black != header["black"] or white != header["white"]:
        raise CorpusPackError("corpus pack counts do not match header")
    if digest.hexdigest() != header["records_sha256"]:
        raise CorpusPackError("corpus pack records_sha256 does not match contents")
    return header


def inspect_corpus_pack(
    path: Path,
    *,
    effective_exclusions: Iterable[str] = (),
) -> dict[str, Any]:
    """Return report-compatible dataset metadata for a corpus pack."""

    path = Path(path)
    header = read_corpus_pack_header(path)
    black = int(header["black"])
    white = int(header["white"])
    samples = int(header["records"])
    full_scope = {
        "samples": samples,
        "black": black,
        "white": white,
        "sha256": str(header["records_sha256"]),
        "exclusions": [],
    }
    exclusions = sorted(
        {str(item).replace("\\", "/") for item in effective_exclusions}
    )
    if not exclusions:
        effective_scope = dict(full_scope)
    else:
        excluded_ids = set(exclusions)
        remaining = 0
        remaining_black = 0
        remaining_white = 0
        digest = hashlib.sha256()
        for record_id, label, raw in iter_corpus_pack_records(path):
            if record_id in excluded_ids:
                excluded_ids.remove(record_id)
                continue
            id_bytes = record_id.encode("utf-8")
            digest.update(
                struct.pack(">BII", _LABEL_BYTES[label], len(id_bytes), len(raw))
            )
            digest.update(id_bytes)
            digest.update(raw)
            remaining += 1
            if label == "black":
                remaining_black += 1
            else:
                remaining_white += 1
        if excluded_ids:
            missing = sorted(excluded_ids)[:3]
            raise CorpusPackError(
                "effective exclusion is not a corpus record: " + ", ".join(missing)
            )
        effective_scope = {
            "samples": remaining,
            "black": remaining_black,
            "white": remaining_white,
            "sha256": digest.hexdigest(),
            "exclusions": exclusions,
        }
    result: dict[str, Any] = {
        "name": header["name"],
        "id": header["id"],
        "version": header["version"],
        "source": header["source"],
        "revision": header.get("revision"),
        "license": header.get("license"),
        "projection": header["projection"],
        "samples": samples,
        "black": black,
        "white": white,
        "sha256": str(header["records_sha256"]),
        "hash_kind": str(header["hash_kind"]),
        "scopes": {
            "full": full_scope,
            "effective": effective_scope,
        },
        "source_sha256": header.get("source_sha256"),
        "pack_format": header["format"],
        "pack_sha256": sha256_file(path),
        "pack_file": path.name,
        "pack_size_bytes": path.stat().st_size,
        "notes": list(header.get("notes") or []),
        "extra": dict(header.get("extra") or {}),
    }
    return result
