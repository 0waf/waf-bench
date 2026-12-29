"""Pinned external WAF test sets and their local corpus builders.

The repository does not vendor third-party corpora. This module fetches pinned
upstream inputs into git-ignored local caches, verifies their hashes, and
normalizes them into ``.wbcorpus`` packs consumed by the Go replay tool.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

from . import REPO_ROOT, TOOLS_DIR, log
from .corpus_pack import (
    CORPUS_PACK_MAX_SAMPLE_BYTES,
    CorpusPackError,
    CorpusPackWriter,
    inspect_corpus_pack,
    verify_corpus_pack,
)

TEST_SETS_SOURCE_DIR = REPO_ROOT / ".data" / "sources"
TEST_SETS_CORPUS_DIR = REPO_ROOT / ".data" / "corpora"
GOTESTWAF_EXPORT_TEMPLATE = TOOLS_DIR / "gotestwaf_export.go.tmpl"

WCP_REPO = "https://github.com/openappsec/waf-comparison-project"
WCP_REVISION = "8ec8263eebba76816601f7c7052f8ffb83e31312"
WCP_VERSION = "wcp-2024-12-01+8ec8263"
WCP_LEGITIMATE_URL = (
    "https://downloads.openappsec.io/waf-comparison-project/legitimate.zip"
)
WCP_MALICIOUS_URL = (
    "https://downloads.openappsec.io/waf-comparison-project/malicious.zip"
)
WCP_LEGITIMATE_SHA256 = (
    "58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778"
)
WCP_MALICIOUS_SHA256 = (
    "131314e5c13b07ec686e6b16b8010008063d977b5ff8eb552819c138c00b7b2b"
)
WCP_LEGITIMATE_SIZE = 1_203_983_791
WCP_MALICIOUS_SIZE = 452_537
WCP_EXPECTED_BLACK = 73_924
WCP_EXPECTED_WHITE = 1_040_242

SECVEC_REPO = "https://github.com/yaklang/secvec"
SECVEC_VERSION = "v0.4.2"
SECVEC_REVISION = "12ace4f4ad8f9eb1ce510e5861146fae7bc967d5"
SECVEC_DATASET_REL = "examples/datasets/wild_github_benchmark.jsonl"
SECVEC_DATASET_URL = (
    "https://raw.githubusercontent.com/yaklang/secvec/"
    f"{SECVEC_REVISION}/{SECVEC_DATASET_REL}"
)
SECVEC_DATASET_SHA256 = (
    "9f0fc525b8ef02851bccc9555a4c6bf362cfe8199b360dfe5876816ba671d2c9"
)
SECVEC_DATASET_SIZE = 42_902_877
SECVEC_SPLIT_EXPECTED = {
    "wild_holdout": {"black": 1_709, "white": 1_845},
    "wild_train": {"black": 3_718, "white": 3_761},
    "all": {"black": 5_427, "white": 5_606},
}

GOTESTWAF_REPO = "https://github.com/wallarm/gotestwaf"
GOTESTWAF_VERSION = "v0.5.11"
GOTESTWAF_REVISION = "5daeba073823a57e79ba922beef0c2d92a8dd776"
GOTESTWAF_TREE_SHA256 = (
    "0da950278691e9c77688cb10a668724b49c21d480ce14df5733fabc9b23e749b"
)
GOTESTWAF_EXPECTED_BLACK = 679
GOTESTWAF_EXPECTED_WHITE = 141
GOTESTWAF_EXPECTED_SKIPPED = 2

DEFAULT_HOST = "waf-bench.invalid"
_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_WITH_PERCENT = "!#$%&'()*+,/:;=?@[]~"
_SAFE_WITHOUT_PERCENT = "!#$&'()*+,/:;=?@[]~"
_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


class TestSetError(RuntimeError):
    """Raised when a pinned test set cannot be fetched, built, or verified."""


@dataclass(frozen=True)
class TestSetSpec:
    id: str
    name: str
    version: str
    source: str
    revision: str
    license_text: str
    description: str
    projection: str


TEST_SET_SPECS: dict[str, TestSetSpec] = {
    "wcp": TestSetSpec(
        id="wcp",
        name="WAF Comparison Project (WCP)",
        version=WCP_VERSION,
        source=WCP_REPO,
        revision=WCP_REVISION,
        license_text=(
            "Apache-2.0 (Legitimate dataset and tooling); malicious dataset "
            "assembled by MGM with upstream licenses (mostly MIT)"
        ),
        description=(
            "OpenAppSec WAF Comparison Project legitimate and malicious HTTP "
            "request datasets"
        ),
        projection="wcp-json-request-v1",
    ),
    "secvec": TestSetSpec(
        id="secvec",
        name="SecVec Wild GitHub Benchmark",
        version=SECVEC_VERSION,
        source=SECVEC_REPO,
        revision=SECVEC_REVISION,
        license_text=(
            "AGPL-3.0-only OR LicenseRef-Yaklang-Commercial (upstream secvec "
            "repository); third-party fixtures retain upstream terms"
        ),
        description=(
            "Public SecVec labeled wild GitHub payload benchmark, projected "
            "into canonical HTTP form requests for WAF replay"
        ),
        projection="secvec-payload-post-form-v1",
    ),
    "gotestwaf": TestSetSpec(
        id="gotestwaf",
        name="GoTestWAF default test cases",
        version=GOTESTWAF_VERSION,
        source=GOTESTWAF_REPO,
        revision=GOTESTWAF_REVISION,
        license_text="MIT",
        description=(
            "Wallarm GoTestWAF default OWASP, OWASP API, community, and "
            "false-positive HTTP test cases"
        ),
        projection="gotestwaf-gohttp-request-v1",
    ),
}


def default_source_dir(test_set_id: str) -> Path:
    return TEST_SETS_SOURCE_DIR / test_set_id


def default_corpus_path(test_set_id: str) -> Path:
    return TEST_SETS_CORPUS_DIR / f"{test_set_id}.wbcorpus"


def ensure_local_data_path(path: Path, *, kind: str = "corpus") -> Path:
    """Keep generated corpora out of tracked repository paths."""

    resolved = Path(path).expanduser().resolve()
    repo = REPO_ROOT.resolve()
    if resolved == repo or repo in resolved.parents:
        data_root = (repo / ".data").resolve()
        if resolved != data_root and data_root not in resolved.parents:
            raise TestSetError(
                f"{kind} path inside the repository must be under .data/: {resolved}"
            )
    return resolved


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_file(path: Path, *, sha256: str, size: int | None = None) -> None:
    if not path.is_file():
        raise TestSetError(f"required file not found: {path}")
    if size is not None and path.stat().st_size != size:
        raise TestSetError(
            f"file size mismatch for {path}: got {path.stat().st_size}, expected {size}"
        )
    actual = _sha256_file(path)
    if actual != sha256:
        raise TestSetError(
            f"SHA-256 mismatch for {path}: got {actual}, expected {sha256}"
        )


def _download_file(
    url: str,
    destination: Path,
    *,
    sha256: str,
    size: int | None,
    force: bool = False,
) -> Path:
    destination = Path(destination)
    if destination.is_file() and not force:
        try:
            _verify_file(destination, sha256=sha256, size=size)
            log(f"cache hit: {destination}")
            return destination
        except TestSetError:
            if size is not None and destination.stat().st_size != size:
                pass
            else:
                raise
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp = destination.with_name(f".{destination.name}.download")
    digest = hashlib.sha256()
    written = 0
    log(f"downloading {url}")
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "waf-bench-test-set-fetcher/1"},
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response, temp.open("wb") as out:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                digest.update(chunk)
                written += len(chunk)
        if size is not None and written != size:
            raise TestSetError(
                f"download size mismatch for {url}: got {written}, expected {size}"
            )
        actual = digest.hexdigest()
        if actual != sha256:
            raise TestSetError(
                f"download SHA-256 mismatch for {url}: got {actual}, expected {sha256}"
            )
        os.replace(temp, destination)
        log(f"fetched {destination} ({written} bytes, sha256 {actual})")
        return destination
    except Exception:
        temp.unlink(missing_ok=True)
        raise


def _run_git(args: list[str], *, cwd: Path | None = None) -> str:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    result = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=1800,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-600:]
        raise TestSetError(
            f"git {' '.join(args)} failed"
            + (f": {detail}" if detail else "")
        )
    return result.stdout.strip()


def _clone_pinned(
    repo: str,
    *,
    ref: str,
    revision: str,
    destination: Path,
    force: bool = False,
) -> Path:
    destination = Path(destination)
    if destination.is_dir() and not force:
        head = _run_git(["rev-parse", "HEAD"], cwd=destination)
        if head == revision:
            log(f"cache hit: {destination} ({revision})")
            return destination
        raise TestSetError(
            f"existing checkout {destination} is {head}, expected {revision}; "
            "pass --force to replace it"
        )
    if destination.exists() and not force:
        raise TestSetError(
            f"destination exists and is not a matching checkout: {destination}"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp = Path(
        tempfile.mkdtemp(prefix=f".{destination.name}.clone.", dir=destination.parent)
    )
    try:
        _run_git(
            ["clone", "--quiet", "--branch", ref, "--depth", "1", repo, str(temp)]
        )
        actual = _run_git(["rev-parse", "HEAD"], cwd=temp)
        if actual != revision:
            raise TestSetError(
                f"{repo} {ref} resolved to {actual}, expected {revision}"
            )
        if destination.exists():
            if destination.is_dir():
                shutil.rmtree(destination)
            else:
                destination.unlink()
        os.replace(temp, destination)
        log(f"fetched {destination} ({ref}, {actual})")
        return destination
    except Exception:
        shutil.rmtree(temp, ignore_errors=True)
        raise


def fetch_wcp(destination: Path, *, force: bool = False) -> Path:
    destination = ensure_local_data_path(destination, kind="source")
    destination.mkdir(parents=True, exist_ok=True)
    _download_file(
        WCP_MALICIOUS_URL,
        destination / "malicious.zip",
        sha256=WCP_MALICIOUS_SHA256,
        size=WCP_MALICIOUS_SIZE,
        force=force,
    )
    _download_file(
        WCP_LEGITIMATE_URL,
        destination / "legitimate.zip",
        sha256=WCP_LEGITIMATE_SHA256,
        size=WCP_LEGITIMATE_SIZE,
        force=force,
    )
    return destination


def fetch_secvec(destination: Path, *, force: bool = False) -> Path:
    destination = ensure_local_data_path(destination, kind="source")
    destination.mkdir(parents=True, exist_ok=True)
    _download_file(
        SECVEC_DATASET_URL,
        destination / "wild_github_benchmark.jsonl",
        sha256=SECVEC_DATASET_SHA256,
        size=SECVEC_DATASET_SIZE,
        force=force,
    )
    return destination


def gotestwaf_tree_sha256(source_dir: Path) -> str:
    root = Path(source_dir)
    lines: list[str] = []
    for path in sorted((root / "testcases").rglob("*.yml")):
        rel = path.relative_to(root).as_posix()
        lines.append(f"{_sha256_file(path)}  {rel}\n")
    config_path = root / "config.yaml"
    lines.append(f"{_sha256_file(config_path)}  config.yaml\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def fetch_gotestwaf(destination: Path, *, force: bool = False) -> Path:
    destination = ensure_local_data_path(destination, kind="source")
    _clone_pinned(
        GOTESTWAF_REPO,
        ref=GOTESTWAF_VERSION,
        revision=GOTESTWAF_REVISION,
        destination=destination,
        force=force,
    )
    actual_tree = gotestwaf_tree_sha256(destination)
    if actual_tree != GOTESTWAF_TREE_SHA256:
        raise TestSetError(
            f"GoTestWAF testcase tree SHA-256 mismatch: got {actual_tree}, "
            f"expected {GOTESTWAF_TREE_SHA256}"
        )
    return destination


class StrideSampler:
    """Deterministic exact-count sampling over a source stream."""

    def __init__(self, total: int, target: int | None) -> None:
        if total < 0:
            raise TestSetError("sample total must be non-negative")
        if target is None or target >= total:
            self.total = total
            self.target = total
        elif target <= 0:
            raise TestSetError("sample target must be positive")
        else:
            self.total = total
            self.target = target
        self.index = 0

    def take(self) -> bool:
        if self.index >= self.total:
            self.index += 1
            return False
        take = (
            ((self.index + 1) * self.target) // self.total
            > (self.index * self.target) // self.total
        )
        self.index += 1
        return take

    @property
    def remaining(self) -> int:
        if self.index >= self.total:
            return 0
        return self.target - (self.index * self.target) // self.total


def _sample_targets(
    source_counts: Mapping[str, int],
    *,
    max_per_label: int | None,
    sample_rate: float | None,
) -> dict[str, int]:
    if max_per_label is not None and sample_rate is not None:
        raise TestSetError("use either max_per_label or sample_rate, not both")
    if max_per_label is not None and (
        not isinstance(max_per_label, int)
        or isinstance(max_per_label, bool)
        or max_per_label <= 0
    ):
        raise TestSetError("max_per_label must be a positive integer")
    if sample_rate is not None and (
        not isinstance(sample_rate, (int, float))
        or isinstance(sample_rate, bool)
        or not math.isfinite(float(sample_rate))
        or not 0 < float(sample_rate) <= 1
    ):
        raise TestSetError("sample_rate must be greater than 0 and at most 1")
    targets: dict[str, int] = {}
    for label, total in source_counts.items():
        if max_per_label is not None:
            target = min(total, max_per_label)
        elif sample_rate is not None:
            target = min(total, max(1, int(math.floor(total * float(sample_rate)))))
        else:
            target = total
        targets[label] = target
    return targets


def _unquote_unreserved(uri: str) -> str:
    parts = uri.split("%")
    for index in range(1, len(parts)):
        escape = parts[index][:2]
        if len(escape) == 2 and escape.isalnum():
            try:
                decoded = chr(int(escape, 16))
            except ValueError as exc:
                raise ValueError(
                    f"invalid percent-escape sequence: {escape!r}"
                ) from exc
            parts[index] = (
                decoded + parts[index][2:]
                if decoded in _UNRESERVED
                else f"%{parts[index]}"
            )
        else:
            parts[index] = f"%{parts[index]}"
    return "".join(parts)


def requote_uri(uri: str) -> str:
    """Mirror requests 2.32.x ``requests.utils.requote_uri``."""

    try:
        unquoted = _unquote_unreserved(uri)
    except ValueError:
        return urllib.parse.quote(uri, safe=_SAFE_WITHOUT_PERCENT)
    return urllib.parse.quote(unquoted, safe=_SAFE_WITH_PERCENT)


def _validate_method(method: Any) -> str:
    if not isinstance(method, str) or not _TOKEN_RE.fullmatch(method):
        raise TestSetError(f"invalid HTTP method: {method!r}")
    return method.upper()


def _validate_header(name: Any, value: Any) -> tuple[str, str]:
    if not isinstance(name, str) or not _TOKEN_RE.fullmatch(name):
        raise TestSetError(f"invalid HTTP header name: {name!r}")
    if not isinstance(value, str):
        raise TestSetError(f"invalid HTTP header value for {name}: {value!r}")
    if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in value):
        raise TestSetError(f"HTTP header {name} contains a control character")
    return name, value


def _encode_data(data: Any) -> tuple[bytes, bool]:
    """Encode a WCP request body, returning (bytes, add_form_content_type)."""

    if data is None or data == "":
        return b"", False
    if isinstance(data, str):
        return data.encode("utf-8"), False
    if isinstance(data, (bytes, bytearray)):
        return bytes(data), False
    if isinstance(data, (dict, list, tuple)):
        return urllib.parse.urlencode(data, doseq=True).encode("ascii"), True
    raise TestSetError(f"unsupported WCP request data type: {type(data).__name__}")


def build_raw_http_request(
    *,
    method: str,
    target: str,
    headers: Mapping[str, Any] | Iterable[tuple[Any, Any]] | None,
    body: bytes,
    host: str = DEFAULT_HOST,
    drop_body_framing: bool = True,
) -> bytes:
    """Serialize one normalized HTTP/1.1 request.

    Host and Content-Length are normalized; Transfer-Encoding is dropped when
    the source provides an already-decoded body. Header order is preserved
    after the synthesized Host line.
    """

    method = _validate_method(method)
    if not isinstance(target, str) or not target:
        raise TestSetError("request target must be a non-empty string")
    if target.startswith("#"):
        raise TestSetError("request target is empty")
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in target):
        raise TestSetError("request target contains whitespace or control bytes")
    if not target.startswith("/") and target != "*":
        raise TestSetError(f"request target must be origin-form: {target!r}")
    if len(body) > CORPUS_PACK_MAX_SAMPLE_BYTES:
        raise TestSetError("request body exceeds corpus sample limit")

    items: Iterable[tuple[Any, Any]]
    if headers is None:
        items = ()
    elif isinstance(headers, Mapping):
        items = headers.items()
    else:
        items = headers

    lines: list[bytes] = [
        f"{method} {target} HTTP/1.1".encode("ascii"),
        f"Host: {host}".encode("ascii"),
    ]
    for raw_name, raw_value in items:
        name, value = _validate_header(raw_name, raw_value)
        lower = name.lower()
        if drop_body_framing and lower in {
            "host",
            "content-length",
            "transfer-encoding",
        }:
            continue
        line = f"{name}: {value}"
        try:
            lines.append(line.encode("latin-1"))
        except UnicodeEncodeError:
            lines.append(line.encode("utf-8"))
    if body or method not in {"GET", "HEAD"}:
        lines.append(f"Content-Length: {len(body)}".encode("ascii"))
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def build_wcp_request(record: Mapping[str, Any]) -> bytes:
    """Convert one WCP JSON request object into normalized raw HTTP bytes."""

    if not isinstance(record, Mapping):
        raise TestSetError("WCP record must be a JSON object")
    method = _validate_method(record.get("method"))
    url = record.get("url")
    if not isinstance(url, str) or not url:
        raise TestSetError("WCP record has no URL")
    if url.startswith(("http://", "https://")):
        raise TestSetError("WCP record URL must be relative")
    target = url.split("#", 1)[0]
    if not target.startswith("/"):
        raise TestSetError(f"WCP record URL must start with '/': {url!r}")
    target = requote_uri(target)
    headers = record.get("headers")
    if not isinstance(headers, Mapping):
        raise TestSetError("WCP record headers must be an object")
    body, add_form_type = _encode_data(record.get("data"))
    header_items = list(headers.items())
    if add_form_type and not any(
        str(name).lower() == "content-type" for name, _ in header_items
    ):
        header_items.append(("Content-Type", "application/x-www-form-urlencoded"))
    return build_raw_http_request(
        method=method,
        target=target,
        headers=header_items,
        body=body,
    )


def _wcp_sources(source_dir: Path) -> list[dict[str, Any]]:
    source_dir = Path(source_dir)
    malicious = source_dir / "malicious.zip"
    legitimate = source_dir / "legitimate.zip"
    _verify_file(
        malicious, sha256=WCP_MALICIOUS_SHA256, size=WCP_MALICIOUS_SIZE
    )
    _verify_file(
        legitimate, sha256=WCP_LEGITIMATE_SHA256, size=WCP_LEGITIMATE_SIZE
    )
    return [
        {
            "path": malicious,
            "label": "black",
            "prefix": "wcp/malicious",
            "archive": "malicious.zip",
            "url": WCP_MALICIOUS_URL,
            "sha256": WCP_MALICIOUS_SHA256,
            "size": WCP_MALICIOUS_SIZE,
        },
        {
            "path": legitimate,
            "label": "white",
            "prefix": "wcp/legitimate",
            "archive": "legitimate.zip",
            "url": WCP_LEGITIMATE_URL,
            "sha256": WCP_LEGITIMATE_SHA256,
            "size": WCP_LEGITIMATE_SIZE,
        },
    ]


def _wcp_json_member_count(source: Mapping[str, Any]) -> int:
    with zipfile.ZipFile(source["path"]) as archive:
        return sum(
            1 for info in archive.infolist() if info.filename.endswith(".json")
        )


def _iter_wcp_source_records(
    source: Mapping[str, Any],
) -> Iterator[tuple[str, str, bytes]]:
    archive_path = Path(source["path"])
    with zipfile.ZipFile(archive_path) as archive:
        infos = sorted(
            (info for info in archive.infolist() if info.filename.endswith(".json")),
            key=lambda info: info.filename,
        )
        for info in infos:
            stem = Path(info.filename).stem
            try:
                records = json.loads(archive.read(info))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise TestSetError(
                    f"invalid JSON in {source['archive']}:{info.filename}: {exc}"
                ) from exc
            if not isinstance(records, list):
                raise TestSetError(
                    f"{source['archive']}:{info.filename} is not a JSON array"
                )
            for index, record in enumerate(records):
                try:
                    raw = build_wcp_request(record)
                except TestSetError as exc:
                    raise TestSetError(
                        f"{source['archive']}:{info.filename}[{index}]: {exc}"
                    ) from exc
                yield (
                    f"{source['prefix']}/{stem}/{index:06d}",
                    str(source["label"]),
                    raw,
                )


def _combined_source_sha(entries: Iterable[tuple[str, str]]) -> str:
    digest = hashlib.sha256()
    for name, value in sorted(entries):
        digest.update(f"{name}:{value}\n".encode("utf-8"))
    return digest.hexdigest()


def build_wcp_corpus(
    source_dir: Path,
    output_path: Path,
    *,
    max_per_label: int | None = None,
    sample_rate: float | None = None,
    replace: bool = False,
) -> dict[str, Any]:
    output_path = ensure_local_data_path(output_path, kind="corpus")
    sources = _wcp_sources(source_dir)
    spec = TEST_SET_SPECS["wcp"]
    source_counts = {"black": WCP_EXPECTED_BLACK, "white": WCP_EXPECTED_WHITE}
    targets = _sample_targets(
        source_counts, max_per_label=max_per_label, sample_rate=sample_rate
    )
    samplers = {
        label: StrideSampler(source_counts[label], targets[label])
        for label in ("black", "white")
    }
    selected = {"black": 0, "white": 0}
    observed_source = {"black": 0, "white": 0}
    archive_meta = [
        {
            "file": source["archive"],
            "url": source["url"],
            "sha256": source["sha256"],
            "size_bytes": source["size"],
        }
        for source in sources
    ]
    extra = {
        "source_records": source_counts,
        "selected_records": selected,
        "sampling": (
            {
                "max_per_label": max_per_label,
                "sample_rate": sample_rate,
            }
            if max_per_label is not None or sample_rate is not None
            else None
        ),
        "archives": archive_meta,
        "normalization": {
            "host": DEFAULT_HOST,
            "url_requote": "requests.utils.requote_uri-compatible",
            "content_length": "recomputed from UTF-8 body",
            "transfer_encoding": "removed",
            "fragments": "stripped",
        },
    }
    with CorpusPackWriter(
        output_path,
        dataset_id=spec.id,
        name=spec.name,
        version=spec.version,
        source=spec.source,
        revision=spec.revision,
        license_text=spec.license_text,
        projection=spec.projection,
        source_sha256=_combined_source_sha(
            [(source["archive"], source["sha256"]) for source in sources]
        ),
        source_files=sum(_wcp_json_member_count(source) for source in sources),
        notes=[
            "WCP JSON request objects are serialized to raw HTTP/1.1 requests.",
            "Dataset Host headers are replaced with waf-bench.invalid, matching WCP's own Host stripping.",
            "URIs are requoted and Content-Length is recomputed from the UTF-8 body.",
        ],
        extra=extra,
        replace=replace,
    ) as writer:
        for source in sources:
            label = str(source["label"])
            sampler = samplers[label]
            for record_id, record_label, raw in _iter_wcp_source_records(source):
                if record_label != label:
                    raise TestSetError("internal WCP label mismatch")
                observed_source[label] += 1
                if not sampler.take():
                    continue
                writer.add(record_id, record_label, raw)
                selected[label] += 1
        for label in ("black", "white"):
            if observed_source[label] != source_counts[label]:
                raise TestSetError(
                    f"WCP {label} source count mismatch: got {observed_source[label]}, "
                    f"expected {source_counts[label]}"
                )
            if selected[label] != targets[label]:
                raise TestSetError(
                    f"WCP {label} selected count mismatch: got {selected[label]}, "
                    f"expected {targets[label]}"
                )
    return inspect_corpus_pack(output_path)


def _secvec_projection_request(payload: str, projection: str) -> bytes:
    if projection not in {"form", "query"}:
        raise TestSetError(
            f"unsupported SecVec projection {projection!r}; expected form or query"
        )
    encoded = urllib.parse.quote(payload.encode("utf-8"), safe="")
    if projection == "form":
        body = f"input={encoded}".encode("ascii")
        return build_raw_http_request(
            method="POST",
            target="/",
            headers=[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Connection", "close"),
            ],
            body=body,
        )
    target = f"/?input={encoded}"
    return build_raw_http_request(
        method="GET",
        target=target,
        headers=[("Connection", "close")],
        body=b"",
    )


def build_secvec_corpus(
    source_dir: Path,
    output_path: Path,
    *,
    split: str = "wild_holdout",
    projection: str = "form",
    max_per_label: int | None = None,
    sample_rate: float | None = None,
    replace: bool = False,
) -> dict[str, Any]:
    output_path = ensure_local_data_path(output_path, kind="corpus")
    if projection not in {"form", "query"}:
        raise TestSetError(
            f"unsupported SecVec projection {projection!r}; expected form or query"
        )
    source_file = Path(source_dir) / "wild_github_benchmark.jsonl"
    _verify_file(
        source_file,
        sha256=SECVEC_DATASET_SHA256,
        size=SECVEC_DATASET_SIZE,
    )
    if split not in SECVEC_SPLIT_EXPECTED:
        raise TestSetError(
            f"unsupported SecVec split {split!r}; expected one of "
            + ", ".join(sorted(SECVEC_SPLIT_EXPECTED))
        )
    source_counts = dict(SECVEC_SPLIT_EXPECTED[split])
    targets = _sample_targets(
        source_counts, max_per_label=max_per_label, sample_rate=sample_rate
    )
    samplers = {
        label: StrideSampler(source_counts[label], targets[label])
        for label in ("black", "white")
    }
    selected = {"black": 0, "white": 0}
    observed_source = {"black": 0, "white": 0}
    families: Counter[str] = Counter()
    spec = TEST_SET_SPECS["secvec"]
    projection_name = (
        "secvec-payload-post-form-v1"
        if projection == "form"
        else "secvec-payload-get-query-v1"
    )
    extra = {
        "split": split,
        "projection": projection,
        "source_file": SECVEC_DATASET_REL,
        "source_records": source_counts,
        "selected_records": selected,
        "families": families,
        "sampling": (
            {
                "max_per_label": max_per_label,
                "sample_rate": sample_rate,
            }
            if max_per_label is not None or sample_rate is not None
            else None
        ),
    }
    with CorpusPackWriter(
        output_path,
        dataset_id=spec.id,
        name=spec.name,
        version=spec.version,
        source=spec.source,
        revision=spec.revision,
        license_text=spec.license_text,
        projection=projection_name,
        source_sha256=SECVEC_DATASET_SHA256,
        source_files=1,
        notes=[
            "Public SecVec wild_github_benchmark.jsonl labels are preserved; Atk* is black and Benign* is white.",
            "SecVec's separate secvec-corpus evaluation panels are not included.",
            "Payloads are projected into HTTP form/query requests for WAF replay; this is a waf-bench projection, not SecVec's native detector benchmark.",
        ],
        extra=extra,
        replace=replace,
    ) as writer:
        with source_file.open("r", encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise TestSetError(
                        f"invalid JSON at {source_file}:{line_no}: {exc}"
                    ) from exc
                if not isinstance(record, dict):
                    raise TestSetError(
                        f"non-object record at {source_file}:{line_no}"
                    )
                if split != "all" and record.get("split") != split:
                    continue
                label_name = record.get("label")
                payload = record.get("payload")
                record_id = record.get("id")
                if (
                    not isinstance(label_name, str)
                    or not isinstance(payload, str)
                    or not payload
                    or not isinstance(record_id, str)
                    or not record_id
                ):
                    raise TestSetError(
                        f"invalid SecVec record at {source_file}:{line_no}"
                    )
                if label_name.startswith("Atk"):
                    label = "black"
                elif label_name.startswith("Benign"):
                    label = "white"
                else:
                    raise TestSetError(
                        f"unknown SecVec label {label_name!r} at {source_file}:{line_no}"
                    )
                families[label_name] += 1
                observed_source[label] += 1
                if not samplers[label].take():
                    continue
                raw = _secvec_projection_request(payload, projection)
                writer.add(
                    f"secvec/{split}/{record_id}/{label_name}",
                    label,
                    raw,
                )
                selected[label] += 1
        for label in ("black", "white"):
            if observed_source[label] != source_counts[label]:
                raise TestSetError(
                    f"SecVec {label} source count mismatch: got {observed_source[label]}, "
                    f"expected {source_counts[label]}"
                )
            if selected[label] != targets[label]:
                raise TestSetError(
                    f"SecVec {label} selected count mismatch: got {selected[label]}, "
                    f"expected {targets[label]}"
                )
    return inspect_corpus_pack(output_path)


def _gotestwaf_export(source_dir: Path, out_path: Path) -> Path:
    source_dir = Path(source_dir)
    if not (source_dir / "go.mod").is_file() or not (source_dir / "testcases").is_dir():
        raise TestSetError(
            f"GoTestWAF checkout is incomplete: {source_dir}; run fetch-gotestwaf first"
        )
    if not GOTESTWAF_EXPORT_TEMPLATE.is_file():
        raise TestSetError(
            f"GoTestWAF export helper template is missing: {GOTESTWAF_EXPORT_TEMPLATE}"
        )
    export_dir = source_dir / ".waf-bench-export"
    export_dir.mkdir(parents=True, exist_ok=True)
    helper_path = export_dir / "main.go"
    helper_path.write_text(
        GOTESTWAF_EXPORT_TEMPLATE.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["GOWORK"] = "off"
    env["GOFLAGS"] = "-mod=readonly"
    log(f"materializing GoTestWAF requests via pinned loader in {source_dir}")
    try:
        result = subprocess.run(
            [
                "go",
                "run",
                "./.waf-bench-export",
                "--testcases",
                str(source_dir / "testcases"),
                "--config",
                str(source_dir / "config.yaml"),
                "--out",
                str(out_path),
            ],
            cwd=str(source_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=1800,
            check=False,
        )
    except Exception as exc:  # noqa: BLE001 - report toolchain/process failures
        raise TestSetError(f"failed to run GoTestWAF export helper: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-1000:]
        raise TestSetError(
            "GoTestWAF request export failed"
            + (f": {detail}" if detail else "")
        )
    return out_path


def build_gotestwaf_corpus(
    source_dir: Path,
    output_path: Path,
    *,
    max_per_label: int | None = None,
    sample_rate: float | None = None,
    replace: bool = False,
) -> dict[str, Any]:
    output_path = ensure_local_data_path(output_path, kind="corpus")
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise TestSetError(f"GoTestWAF source directory not found: {source_dir}")
    head = _run_git(["rev-parse", "HEAD"], cwd=source_dir)
    if head != GOTESTWAF_REVISION:
        raise TestSetError(
            f"GoTestWAF checkout is {head}, expected {GOTESTWAF_REVISION}"
        )
    tree_sha = gotestwaf_tree_sha256(source_dir)
    if tree_sha != GOTESTWAF_TREE_SHA256:
        raise TestSetError(
            f"GoTestWAF testcase tree SHA-256 mismatch: got {tree_sha}, "
            f"expected {GOTESTWAF_TREE_SHA256}"
        )
    with tempfile.TemporaryDirectory(prefix="waf-bench-gotestwaf-") as temp_name:
        exported_path = _gotestwaf_export(
            source_dir, Path(temp_name) / "requests.jsonl"
        )
        source_counts = {
            "black": GOTESTWAF_EXPECTED_BLACK,
            "white": GOTESTWAF_EXPECTED_WHITE,
        }
        targets = _sample_targets(
            source_counts, max_per_label=max_per_label, sample_rate=sample_rate
        )
        samplers = {
            label: StrideSampler(source_counts[label], targets[label])
            for label in ("black", "white")
        }
        selected = {"black": 0, "white": 0}
        observed = {"black": 0, "white": 0}
        test_sets: Counter[str] = Counter()
        placeholders: Counter[str] = Counter()
        encoders: Counter[str] = Counter()
        skipped_records: list[dict[str, str]] = []
        spec = TEST_SET_SPECS["gotestwaf"]
        extra = {
            "source_records": source_counts,
            "selected_records": selected,
            "test_sets": test_sets,
            "placeholders": placeholders,
            "encoders": encoders,
            "skipped": skipped_records,
            "graphql_check": "assumed available at / (matches --skipGraphQLCheck)",
            "grpc": "excluded because no gRPC endpoint/port is configured",
            "randomized_tokens_normalized": True,
            "sampling": (
                {
                    "max_per_label": max_per_label,
                    "sample_rate": sample_rate,
                }
                if max_per_label is not None or sample_rate is not None
                else None
            ),
        }
        with CorpusPackWriter(
            output_path,
            dataset_id=spec.id,
            name=spec.name,
            version=spec.version,
            source=spec.source,
            revision=spec.revision,
            license_text=spec.license_text,
            projection=spec.projection,
            source_sha256=tree_sha,
            source_files=45,
            notes=[
                "Requests are materialized from GoTestWAF v0.5.11 using its own loader, encoders, placeholders, and config.yaml headers.",
                "GraphQL requests assume availability at / (equivalent to --skipGraphQLCheck); gRPC combinations are excluded.",
                "Crypto-random parameter/header/boundary tokens are replaced with fixed same-length tokens for reproducible builds.",
            ],
            extra=extra,
            replace=replace,
        ) as writer:
            with exported_path.open("r", encoding="utf-8") as handle:
                for line_no, line in enumerate(handle, 1):
                    if not line.strip():
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise TestSetError(
                            f"invalid GoTestWAF export JSON at line {line_no}: {exc}"
                        ) from exc
                    if record.get("skipped"):
                        skipped_records.append(
                            {
                                "id": str(record.get("id") or ""),
                                "reason": str(record.get("reason") or ""),
                            }
                        )
                        continue
                    label = record.get("label")
                    record_id = record.get("id")
                    request_b64 = record.get("request_b64")
                    if (
                        label not in {"black", "white"}
                        or not isinstance(record_id, str)
                        or not record_id
                        or not isinstance(request_b64, str)
                    ):
                        raise TestSetError(
                            f"invalid GoTestWAF exported record at line {line_no}"
                        )
                    try:
                        raw = base64.b64decode(request_b64, validate=True)
                    except (ValueError, base64.binascii.Error) as exc:
                        raise TestSetError(
                            f"invalid base64 request at line {line_no}"
                        ) from exc
                    observed[label] += 1
                    test_sets[str(record.get("test_set") or "")] += 1
                    placeholders[str(record.get("placeholder") or "")] += 1
                    encoders[str(record.get("encoder") or "")] += 1
                    if not samplers[label].take():
                        continue
                    writer.add(record_id, label, raw)
                    selected[label] += 1
            for label in ("black", "white"):
                if observed[label] != source_counts[label]:
                    raise TestSetError(
                        f"GoTestWAF {label} count mismatch: got {observed[label]}, "
                        f"expected {source_counts[label]}"
                    )
                if selected[label] != targets[label]:
                    raise TestSetError(
                        f"GoTestWAF {label} selected count mismatch: got {selected[label]}, "
                        f"expected {targets[label]}"
                    )
            if len(skipped_records) != GOTESTWAF_EXPECTED_SKIPPED:
                raise TestSetError(
                    f"GoTestWAF skipped count mismatch: got {len(skipped_records)}, "
                    f"expected {GOTESTWAF_EXPECTED_SKIPPED}"
                )
        return inspect_corpus_pack(output_path)


def build_test_set(
    test_set_id: str,
    *,
    source_dir: Path | None = None,
    output_path: Path | None = None,
    max_per_label: int | None = None,
    sample_rate: float | None = None,
    replace: bool = False,
    secvec_split: str = "wild_holdout",
    secvec_projection: str = "form",
) -> dict[str, Any]:
    if test_set_id not in TEST_SET_SPECS:
        raise TestSetError(
            f"unknown test set {test_set_id!r}; expected one of "
            + ", ".join(TEST_SET_SPECS)
        )
    source_dir = Path(source_dir) if source_dir is not None else default_source_dir(test_set_id)
    output_path = (
        Path(output_path)
        if output_path is not None
        else default_corpus_path(test_set_id)
    )
    if test_set_id == "wcp":
        return build_wcp_corpus(
            source_dir,
            output_path,
            max_per_label=max_per_label,
            sample_rate=sample_rate,
            replace=replace,
        )
    if test_set_id == "secvec":
        return build_secvec_corpus(
            source_dir,
            output_path,
            split=secvec_split,
            projection=secvec_projection,
            max_per_label=max_per_label,
            sample_rate=sample_rate,
            replace=replace,
        )
    return build_gotestwaf_corpus(
        source_dir,
        output_path,
        max_per_label=max_per_label,
        sample_rate=sample_rate,
        replace=replace,
    )


def fetch_test_set(test_set_id: str, *, destination: Path | None = None, force: bool = False) -> Path:
    if test_set_id not in TEST_SET_SPECS:
        raise TestSetError(
            f"unknown test set {test_set_id!r}; expected one of "
            + ", ".join(TEST_SET_SPECS)
        )
    destination = (
        Path(destination)
        if destination is not None
        else default_source_dir(test_set_id)
    )
    if test_set_id == "wcp":
        return fetch_wcp(destination, force=force)
    if test_set_id == "secvec":
        return fetch_secvec(destination, force=force)
    return fetch_gotestwaf(destination, force=force)


def verify_test_set_corpus(path: Path, *, full: bool = False) -> dict[str, Any]:
    try:
        header = verify_corpus_pack(path, full=full)
    except CorpusPackError as exc:
        raise TestSetError(str(exc)) from exc
    return header


def corpus_summary_line(metadata: Mapping[str, Any]) -> str:
    return (
        f"{metadata.get('id')}: {metadata.get('samples')} samples "
        f"({metadata.get('black')} black / {metadata.get('white')} white), "
        f"version={metadata.get('version')}, sha256={metadata.get('sha256')}"
    )


def list_test_sets() -> list[dict[str, Any]]:
    return [
        {
            "id": spec.id,
            "name": spec.name,
            "version": spec.version,
            "source": spec.source,
            "revision": spec.revision,
            "license": spec.license_text,
            "projection": spec.projection,
            "description": spec.description,
            "source_dir": str(default_source_dir(spec.id)),
            "corpus_path": str(default_corpus_path(spec.id)),
        }
        for spec in TEST_SET_SPECS.values()
    ]
