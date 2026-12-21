"""Unified waf-bench report schema, completeness rules, and site mapping."""

from __future__ import annotations

import datetime as _dt
import ipaddress
import math
import re
import socket
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterable

from .adapters.base import (
    SITE_TARGET_ORDER,
    TARGET_ORDER,
    TARGET_TO_SITE,
    is_digest,
    is_exact_version,
    is_sha256,
    sha256_bytes,
)
from .synthetic import SCENARIO_NAMES, canonical_json_sha256

SCHEMA_VERSION = 1
REPORT_KIND = "waf-bench-report"
MANIFEST_KIND = "waf-bench-report-manifest"

REQUIRED_ENVIRONMENT_KEYS = (
    "host",
    "cpu",
    "memory",
    "kernel",
    "docker",
    "cpuset",
    "origin",
    "upstream",
)
SITE_ENVIRONMENT_KEYS = ("host", "cpu", "memory", "kernel", "docker", "cpuset")
REQUIRED_METRICS = (
    "detection",
    "false_positive_rate",
    "accuracy",
    "rps",
    "latency_ms",
    "rss_kib",
)
NATIVE_SYNTHETIC_SCENARIOS = (
    "benign_get",
    "attack_get",
    "body_4k_allow",
    "body_64k_allow",
    "body_1m_allow",
)
METRIC_STATUSES = frozenset({"measured", "not_run", "error", "not_applicable"})
RATE_METRICS = frozenset({"detection", "false_positive_rate", "accuracy"})
DATASET_SCOPE_KEYS = ("samples", "black", "white")

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*:", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

_PUBLIC_0WAF_REPOS = frozenset({"0waf", "waf-bench", "0waf-site"})
SAFELINE_REQUIRED_ROLES = frozenset(
    {"mgt", "detector", "tengine", "luigi", "fvm", "chaos", "postgres"}
)
_GITHUB_HOST_RE = re.compile(
    r"(?i)(?<![a-z0-9.-])"
    r"(raw\.githubusercontent\.com|api\.github\.com|(?:[a-z0-9-]+\.)*github\.com)"
    r"(?![a-z0-9-])"
)
_URL_PREFIX_RE = re.compile(r"(?i)(?:https?|git|ssh)://$")
_URL_END_RE = re.compile(r"[\s<>\"'`(){}\[\]]")


class ReportIncompleteError(ValueError):
    """Raised when a site-importable entry is requested for an incomplete report."""


@dataclass
class ValidationResult:
    errors: list[str] = field(default_factory=list)
    incomplete: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    complete: bool = False

    @property
    def valid(self) -> bool:
        return not self.errors

    def ok(self, *, require_complete: bool = True) -> bool:
        if self.errors:
            return False
        return self.complete if require_complete else True


def is_plain_dict(value: Any) -> bool:
    return isinstance(value, dict)


def is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def is_valid_date(value: Any) -> bool:
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value):
        return False
    try:
        parsed = _dt.date.fromisoformat(value)
    except ValueError:
        return False
    return parsed.isoformat() == value


def is_iso_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        return False
    return parsed.tzinfo is not None


def is_safe_report_path(value: Any) -> bool:
    if not is_nonempty_str(value):
        return False
    if value.startswith("/") or "\\" in value:
        return False
    if _SCHEME_RE.match(value):
        return False
    if _CONTROL_RE.search(value):
        return False
    segments = value.split("/")
    return all(segment not in {"", ".", ".."} for segment in segments)


def validate_report_url(value: Any) -> str | None:
    if not is_nonempty_str(value):
        return "must be a non-empty HTTPS URL"
    raw = value.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        return "must not contain whitespace or control characters"
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return "is not a valid URL"
    if parsed.scheme.lower() != "https":
        return "must use https://"
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        return "must not contain userinfo"
    try:
        port = parsed.port
    except ValueError:
        return "has an invalid port"
    if port is not None and not 1 <= port <= 65535:
        return "has an invalid port"
    hostname = parsed.hostname
    if not hostname:
        return "must include a hostname"
    host = urllib.parse.unquote(hostname).lower().rstrip(".")
    if not host or "%" in host:
        return "has an invalid hostname"

    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            packed = socket.inet_aton(host)
        except OSError:
            packed = None
        if packed is not None:
            address = ipaddress.IPv4Address(packed)
    if address is not None:
        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped is not None:
                return "must not use IPv4-mapped IPv6 addresses"
            if address.sixtofour is not None and not address.sixtofour.is_global:
                return "must point to a public host, not a local or internal address"
        if (
            not address.is_global
            or address.is_loopback
            or address.is_private
            or address.is_link_local
            or address.is_unspecified
            or address.is_multicast
            or address.is_reserved
        ):
            return "must point to a public host, not a local or internal address"
        return None

    if (
        host in {"localhost", "localhost.localdomain"}
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
        or host.endswith(".home.arpa")
        or host.endswith(".lan")
    ):
        return "must point to a public host, not a local or internal address"
    return None


def _decode_url_text(text: str) -> str:
    decoded = text
    for _ in range(3):
        unquoted = urllib.parse.unquote(decoded)
        if unquoted == decoded:
            break
        decoded = unquoted
    return decoded


def find_forbidden_urls(text: str) -> list[str]:
    """Mirror the site's public-boundary check for private 0waf repos."""

    findings: list[str] = []
    seen: set[str] = set()
    decoded = _decode_url_text(str(text))
    for match in _GITHUB_HOST_RE.finditer(decoded):
        host = match.group(1).lower()
        start = match.start()
        prefix_match = _URL_PREFIX_RE.search(decoded[:start])
        if prefix_match is not None:
            start = prefix_match.start()
        elif decoded[max(0, start - 4) : start].lower() == "git@":
            start -= 4

        cursor = match.end()
        while cursor < len(decoded) and decoded[cursor] == ".":
            cursor += 1
        if cursor < len(decoded) and decoded[cursor] == ":":
            after_colon = decoded[cursor + 1 :]
            port_match = re.match(r"\d{1,5}", after_colon)
            if port_match is not None:
                after_port = after_colon[port_match.end() :]
                if not after_port or after_port[0] in "/?#":
                    cursor += 1 + port_match.end()
                else:
                    cursor += 1
            else:
                cursor += 1
        end_match = _URL_END_RE.search(decoded, cursor)
        raw_end = end_match.start() if end_match is not None else len(decoded)
        tail = decoded[cursor:raw_end].rstrip(".,;:")
        token_end = cursor + len(tail)
        path = tail.lstrip("/\\").split("?", 1)[0].split("#", 1)[0]
        segments = [item for item in re.split(r"[/\\]+", path) if item]
        if host == "api.github.com" and segments and segments[0].lower() == "repos":
            segments = segments[1:]
        normalized_segments: list[str] = []
        for segment in segments:
            if segment == ".":
                continue
            if segment == "..":
                if normalized_segments:
                    normalized_segments.pop()
                continue
            normalized_segments.append(segment)
        segments = normalized_segments
        if not segments or segments[0].lower() != "0waf":
            continue
        if len(segments) < 2:
            continue
        repo = segments[1]
        if repo.lower().endswith(".git"):
            repo = repo[:-4]
        if not repo or repo.lower() in _PUBLIC_0WAF_REPOS:
            continue
        key = decoded[start:token_end]
        if key not in seen:
            seen.add(key)
            findings.append(key)
    return findings


def walk_strings(value: Any, path: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, list):
        for index, item in enumerate(value):
            child = f"{path}[{index}]" if path else f"[{index}]"
            yield from walk_strings(item, child)
    elif isinstance(value, dict):
        for key, item in value.items():
            child = f"{path}.{key}" if path else str(key)
            yield from walk_strings(item, child)


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _is_nonnegative_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _check_sha256(value: Any) -> bool:
    return is_sha256(value)


def _normalized_digest(value: Any) -> str | None:
    if not is_digest(value):
        return None
    text = str(value).strip().lower()
    if text.startswith("sha256:"):
        return text
    return f"sha256:{text}"


def _evidence_mentions_version(evidence: Any, version: Any) -> bool:
    if not isinstance(evidence, list) or not is_exact_version(version):
        return False
    ver = str(version).strip()
    pattern = re.compile(
        r"(?<![A-Za-z0-9._-])" + re.escape(ver) + r"(?![A-Za-z0-9._-])"
    )
    return any(
        isinstance(item, str) and pattern.search(item) is not None
        for item in evidence
    )


def _check_image_binding(
    record: Any,
    *,
    label: str,
    field: str,
    target_version: Any,
    target_digest: str | None,
    errors: list[str],
    check_version: bool = True,
    check_digest: bool = True,
) -> None:
    if not isinstance(record, dict):
        return
    if check_digest:
        record_digest = _normalized_digest(record.get("digest"))
        if (
            target_digest is not None
            and record_digest is not None
            and target_digest != record_digest
        ):
            errors.append(f"{label}.digest must match {field}.digest")
    if check_version:
        record_version = record.get("version")
        if (
            is_exact_version(target_version)
            and is_exact_version(record_version)
            and str(target_version).strip() != str(record_version).strip()
        ):
            errors.append(f"{label}.version must match {field}.version")


def _check_record_matches(
    left: Any,
    right: Any,
    *,
    left_label: str,
    right_label: str,
    errors: list[str],
) -> None:
    if not isinstance(left, dict) or not isinstance(right, dict):
        return
    left_digest = _normalized_digest(left.get("digest"))
    right_digest = _normalized_digest(right.get("digest"))
    if (
        left_digest is not None
        and right_digest is not None
        and left_digest != right_digest
    ):
        errors.append(f"{left_label}.digest must match {right_label}.digest")
    left_version = left.get("version")
    right_version = right.get("version")
    if (
        is_exact_version(left_version)
        and is_exact_version(right_version)
        and str(left_version).strip() != str(right_version).strip()
    ):
        errors.append(f"{left_label}.version must match {right_label}.version")


def _requires_value(
    value: Any,
    label: str,
    *,
    errors: list[str],
    incomplete: list[str],
    exact: bool = False,
    digest: bool = False,
) -> bool:
    if value is None or (isinstance(value, str) and not value.strip()):
        incomplete.append(f"{label} is missing")
        return False
    if digest:
        if not is_digest(value):
            errors.append(f"{label} must be a SHA-256 digest: {value!r}")
            return False
        return True
    if not isinstance(value, str):
        errors.append(f"{label} must be a string: {value!r}")
        return False
    if exact and not is_exact_version(value):
        errors.append(f"{label} must be an exact version: {value!r}")
        return False
    return True


def _validate_source(
    source: Any,
    label: str,
    errors: list[str],
    incomplete: list[str],
) -> None:
    if source is None:
        incomplete.append(f"{label} is missing")
        return
    if not isinstance(source, dict):
        errors.append(f"{label} must be an object")
        return
    for key in ("kind", "reference"):
        _requires_value(
            source.get(key),
            f"{label}.{key}",
            errors=errors,
            incomplete=incomplete,
        )
    if not any(
        is_nonempty_str(source.get(key))
        for key in ("reference", "url", "file_name")
    ):
        incomplete.append(f"{label} has no source reference/url/file_name")
    resolved_at = source.get("resolved_at")
    if resolved_at is None:
        incomplete.append(f"{label}.resolved_at is missing")
    elif not is_iso_timestamp(resolved_at):
        errors.append(f"{label}.resolved_at must be an ISO-8601 timestamp")
    if source.get("url") is not None:
        raw_url = source.get("url")
        if not is_nonempty_str(raw_url):
            errors.append(f"{label}.url must be a non-empty URL string")
        else:
            try:
                parsed = urllib.parse.urlsplit(raw_url)
            except ValueError:
                parsed = None
            if (
                parsed is None
                or parsed.scheme not in {"http", "https"}
                or not parsed.hostname
            ):
                errors.append(f"{label}.url must be an http(s) URL")
    if source.get("sha256") is not None and not _check_sha256(source.get("sha256")):
        errors.append(f"{label}.sha256 must be a 64-character hex SHA-256")
    if source.get("size_bytes") is not None and not _is_nonnegative_int(
        source.get("size_bytes")
    ):
        errors.append(f"{label}.size_bytes must be a non-negative integer")


def _validate_image_record(
    record: Any,
    label: str,
    errors: list[str],
    incomplete: list[str],
    *,
    require_version: bool = True,
    require_role: bool = False,
    require_repo_tags: bool = False,
) -> None:
    if not isinstance(record, dict):
        errors.append(f"{label} must be an object")
        return
    _requires_value(
        record.get("ref"),
        f"{label}.ref",
        errors=errors,
        incomplete=incomplete,
    )
    _requires_value(
        record.get("image_id"),
        f"{label}.image_id",
        errors=errors,
        incomplete=incomplete,
        digest=True,
    )
    _requires_value(
        record.get("digest"),
        f"{label}.digest",
        errors=errors,
        incomplete=incomplete,
        digest=True,
    )
    record_digest = _normalized_digest(record.get("digest"))
    if record.get("repo_digest") is not None:
        repo_digest = _normalized_digest(record.get("repo_digest"))
        if repo_digest is None:
            errors.append(f"{label}.repo_digest must be a SHA-256 digest")
        elif record_digest is not None and repo_digest != record_digest:
            errors.append(f"{label}.digest must match repo_digest")
    if record.get("digest_kind") == "image_id":
        image_id = _normalized_digest(record.get("image_id"))
        if record_digest is not None and image_id is not None and record_digest != image_id:
            errors.append(f"{label}.digest must match image_id for digest_kind=image_id")
    if require_version:
        _requires_value(
            record.get("version"),
            f"{label}.version",
            errors=errors,
            incomplete=incomplete,
            exact=True,
        )
    elif record.get("version") is not None:
        _requires_value(
            record.get("version"),
            f"{label}.version",
            errors=errors,
            incomplete=incomplete,
            exact=True,
        )
    if require_role:
        _requires_value(
            record.get("role"),
            f"{label}.role",
            errors=errors,
            incomplete=incomplete,
        )
    if require_repo_tags:
        tags = record.get("repo_tags")
        if not isinstance(tags, list) or not tags or not all(
            is_nonempty_str(tag) for tag in tags
        ):
            if tags is None:
                incomplete.append(f"{label}.repo_tags is missing")
            else:
                errors.append(f"{label}.repo_tags must be a non-empty string array")


def _validate_rules(
    rules: Any,
    label: str,
    errors: list[str],
    incomplete: list[str],
    *,
    require_sha256: bool = False,
) -> None:
    if rules is None:
        incomplete.append(f"{label} is missing")
        return
    if not isinstance(rules, dict):
        errors.append(f"{label} must be an object")
        return
    _requires_value(
        rules.get("source"),
        f"{label}.source",
        errors=errors,
        incomplete=incomplete,
    )
    _requires_value(
        rules.get("version"),
        f"{label}.version",
        errors=errors,
        incomplete=incomplete,
        exact=True,
    )
    sha = rules.get("sha256")
    if require_sha256:
        _requires_value(
            sha,
            f"{label}.sha256",
            errors=errors,
            incomplete=incomplete,
            digest=False,
        )
        if sha is not None and not _check_sha256(sha):
            errors.append(f"{label}.sha256 must be a 64-character hex SHA-256")
    elif sha is not None and not _check_sha256(sha):
        errors.append(f"{label}.sha256 must be a 64-character hex SHA-256")
    if rules.get("count") is not None and not _is_nonnegative_int(rules.get("count")):
        errors.append(f"{label}.count must be a non-negative integer")


def _validate_target(
    target: Any,
    index: int,
    errors: list[str],
    incomplete: list[str],
    *,
    ruleset_sha: str | None = None,
) -> str | None:
    label = f"targets[{index}]"
    if not isinstance(target, dict):
        errors.append(f"{label} must be an object")
        return None
    name = target.get("name")
    if not is_nonempty_str(name):
        errors.append(f"{label}.name must be a non-empty string")
        return None
    if name not in TARGET_ORDER:
        errors.append(
            f"{label}.name must be one of {', '.join(TARGET_ORDER)}; got {name!r}"
        )
        return None
    expected_site = TARGET_TO_SITE[name]
    site_target = target.get("site_target")
    if site_target != expected_site:
        errors.append(
            f"{label}.site_target must be {expected_site!r} for target {name!r}"
        )
    _requires_value(
        target.get("product"),
        f"{label}.product",
        errors=errors,
        incomplete=incomplete,
    )
    _requires_value(
        target.get("version"),
        f"{label}.version",
        errors=errors,
        incomplete=incomplete,
        exact=True,
    )
    _requires_value(
        target.get("digest"),
        f"{label}.digest",
        errors=errors,
        incomplete=incomplete,
        digest=True,
    )
    _validate_source(target.get("source"), f"{label}.source", errors, incomplete)
    resolved_at = target.get("resolved_at")
    if resolved_at is None:
        src_resolved = (
            target.get("source", {}).get("resolved_at")
            if isinstance(target.get("source"), dict)
            else None
        )
        if src_resolved is None:
            incomplete.append(f"{label}.resolved_at is missing")
        elif not is_iso_timestamp(src_resolved):
            errors.append(f"{label}.source.resolved_at must be ISO-8601")
    elif not is_iso_timestamp(resolved_at):
        errors.append(f"{label}.resolved_at must be an ISO-8601 timestamp")

    evidence = target.get("version_evidence")
    if not isinstance(evidence, list):
        if evidence is None:
            incomplete.append(f"{label}.version_evidence is missing")
        else:
            errors.append(f"{label}.version_evidence must be an array")
    elif not evidence:
        incomplete.append(f"{label}.version_evidence is missing")
    elif not all(is_nonempty_str(item) for item in evidence):
        errors.append(f"{label}.version_evidence items must be non-empty strings")

    missing_evidence = target.get("missing_evidence")
    if missing_evidence is not None:
        if not isinstance(missing_evidence, list):
            errors.append(f"{label}.missing_evidence must be an array")
        elif missing_evidence:
            for item in missing_evidence:
                incomplete.append(
                    f"{label} missing evidence: {item if isinstance(item, str) else item!r}"
                )

    resident = target.get("resident")
    if not isinstance(resident, dict):
        if resident is None:
            incomplete.append(f"{label}.resident is missing")
        else:
            errors.append(f"{label}.resident must be an object")
        resident = {}
    _requires_value(
        resident.get("name"),
        f"{label}.resident.name",
        errors=errors,
        incomplete=incomplete,
    )
    _requires_value(
        resident.get("version"),
        f"{label}.resident.version",
        errors=errors,
        incomplete=incomplete,
        exact=True,
    )

    _validate_rules(
        target.get("rules"),
        f"{label}.rules",
        errors,
        incomplete,
        require_sha256=(name == "0waf"),
    )
    rules = target.get("rules")
    target_digest = _normalized_digest(target.get("digest"))

    if name in {"0waf", "nginx-modsecurity"}:
        image = target.get("image")
        if image is None:
            incomplete.append(f"{label}.image is missing")
        else:
            _validate_image_record(
                image,
                f"{label}.image",
                errors,
                incomplete,
                require_version=False,
            )
            if isinstance(image, dict):
                _check_image_binding(
                    image,
                    label=label,
                    field=f"{label}.image",
                    target_version=target.get("version"),
                    target_digest=target_digest,
                    errors=errors,
                )
            images = target.get("images")
            if images is not None:
                if not isinstance(images, list):
                    errors.append(f"{label}.images must be an array")
                else:
                    for image_index, record in enumerate(images):
                        _validate_image_record(
                            record,
                            f"{label}.images[{image_index}]",
                            errors,
                            incomplete,
                            require_version=False,
                        )
                        if isinstance(image, dict):
                            _check_record_matches(
                                record,
                                image,
                                left_label=f"{label}.images[{image_index}]",
                                right_label=f"{label}.image",
                                errors=errors,
                            )
    elif name == "safeline":
        images = target.get("images")
        if images is None:
            incomplete.append(f"{label}.images is missing")
        elif not isinstance(images, list):
            errors.append(f"{label}.images must be an array")
        elif not images:
            incomplete.append(f"{label}.images is missing")
        else:
            for image_index, record in enumerate(images):
                _validate_image_record(
                    record,
                    f"{label}.images[{image_index}]",
                    errors,
                    incomplete,
                    require_version=True,
                    require_role=True,
                )
            if target.get("image") is not None:
                _validate_image_record(
                    target.get("image"),
                    f"{label}.image",
                    errors,
                    incomplete,
                    require_version=True,
                    require_role=True,
                )
            roles_seen: dict[str, int] = {}
            role_records: dict[str, dict[str, Any]] = {}
            for record in images:
                if not isinstance(record, dict):
                    continue
                role = record.get("role")
                if not is_nonempty_str(role):
                    continue
                role_name = str(role).strip()
                roles_seen[role_name] = roles_seen.get(role_name, 0) + 1
                role_records.setdefault(role_name, record)
            for role_name, count in sorted(roles_seen.items()):
                if count > 1:
                    errors.append(
                        f"{label}.images has duplicate SafeLine role {role_name!r}"
                    )
            missing_roles = sorted(SAFELINE_REQUIRED_ROLES - set(roles_seen))
            if missing_roles:
                errors.append(
                    f"{label}.images must include required SafeLine component "
                    "roles: " + ", ".join(missing_roles)
                )
            mgt_record = role_records.get("mgt")
            if mgt_record is None:
                errors.append(
                    f"{label}.images must include the primary 'mgt' role"
                )
            else:
                _check_image_binding(
                    mgt_record,
                    label=label,
                    field=f"{label}.images[role=mgt]",
                    target_version=target.get("version"),
                    target_digest=target_digest,
                    errors=errors,
                )
            target_image = target.get("image")
            if isinstance(target_image, dict):
                image_role = target_image.get("role")
                if (
                    is_nonempty_str(image_role)
                    and str(image_role).strip() != "mgt"
                ):
                    errors.append(
                        f"{label}.image.role must be 'mgt' for SafeLine"
                    )
                _check_image_binding(
                    target_image,
                    label=label,
                    field=f"{label}.image",
                    target_version=target.get("version"),
                    target_digest=target_digest,
                    errors=errors,
                )
                _check_record_matches(
                    target_image,
                    mgt_record,
                    left_label=f"{label}.image",
                    right_label=f"{label}.images[role=mgt]",
                    errors=errors,
                )
            detector_record = role_records.get("detector")
            if isinstance(rules, dict) and detector_record is not None:
                detector_version = detector_record.get("version")
                if (
                    is_exact_version(detector_version)
                    and is_exact_version(rules.get("version"))
                    and str(detector_version).strip()
                    != str(rules.get("version")).strip()
                ):
                    errors.append(
                        f"{label}.rules.version must match the detector image version"
                    )
                if rules.get("image_digest") is not None:
                    detector_digest = _normalized_digest(
                        detector_record.get("digest")
                    )
                    rule_digest = _normalized_digest(
                        rules.get("image_digest")
                    )
                    if (
                        detector_digest is not None
                        and rule_digest is not None
                        and detector_digest != rule_digest
                    ):
                        errors.append(
                            f"{label}.rules.image_digest must match the detector image digest"
                        )
            if (
                name == "safeline"
                and is_exact_version(target.get("version"))
                and is_exact_version(resident.get("version"))
                and str(target["version"]).strip()
                != str(resident["version"]).strip()
            ):
                errors.append(
                    f"{label}.resident.version must match target.version for SafeLine"
                )
    elif name == "baota-aawaf":
        packages = target.get("packages")
        if not isinstance(packages, dict):
            if packages is None:
                incomplete.append(f"{label}.packages is missing")
            else:
                errors.append(f"{label}.packages must be an object")
            packages = {}
        for package_name in ("cloudwaf", "images"):
            package = packages.get(package_name)
            pkg_label = f"{label}.packages.{package_name}"
            if not isinstance(package, dict):
                if package is None:
                    incomplete.append(f"{pkg_label} is missing")
                else:
                    errors.append(f"{pkg_label} must be an object")
                continue
            _requires_value(
                package.get("sha256"),
                f"{pkg_label}.sha256",
                errors=errors,
                incomplete=incomplete,
            )
            if package.get("sha256") is not None and not _check_sha256(
                package.get("sha256")
            ):
                errors.append(f"{pkg_label}.sha256 must be 64 hex characters")
            _validate_source(
                package, f"{pkg_label}", errors, incomplete
            )
        cloudwaf_pkg = packages.get("cloudwaf")
        if isinstance(cloudwaf_pkg, dict) and is_digest(target.get("digest")):
            target_sha = str(target["digest"]).split(":", 1)[-1].lower()
            if is_sha256(cloudwaf_pkg.get("sha256")):
                if target_sha != str(cloudwaf_pkg["sha256"]).lower():
                    errors.append(
                        f"{label}.digest must match packages.cloudwaf.sha256"
                    )
        version_file = target.get("version_file")
        if not isinstance(version_file, dict):
            incomplete.append(f"{label}.version_file is missing")
        else:
            _requires_value(
                version_file.get("path"),
                f"{label}.version_file.path",
                errors=errors,
                incomplete=incomplete,
            )
            _requires_value(
                version_file.get("value"),
                f"{label}.version_file.value",
                errors=errors,
                incomplete=incomplete,
                exact=True,
            )
            if (
                is_exact_version(version_file.get("value"))
                and is_exact_version(target.get("version"))
                and version_file["value"].strip() != str(target["version"]).strip()
            ):
                errors.append(
                    f"{label}.version must match version_file.value"
                )
        images = target.get("images")
        if images is None:
            incomplete.append(f"{label}.images is missing")
        elif not isinstance(images, list):
            errors.append(f"{label}.images must be an array")
        elif not images:
            incomplete.append(f"{label}.images is missing")
        else:
            for image_index, record in enumerate(images):
                _validate_image_record(
                    record,
                    f"{label}.images[{image_index}]",
                    errors,
                    incomplete,
                    require_version=False,
                    require_repo_tags=True,
                )
                if isinstance(record, dict) and record.get("digest_kind") == "image_id":
                    if (
                        _normalized_digest(record.get("digest"))
                        != _normalized_digest(record.get("image_id"))
                    ):
                        errors.append(
                            f"{label}.images[{image_index}].digest must match image_id"
                        )
        if is_exact_version(target.get("version")) and is_exact_version(
            resident.get("version")
        ):
            if str(target["version"]).strip() != str(resident["version"]).strip():
                errors.append(
                    f"{label}.resident.version must match target.version for aaWAF"
                )
        source = target.get("source")
        if isinstance(source, dict) and isinstance(cloudwaf_pkg, dict):
            source_sha = source.get("sha256")
            package_sha = cloudwaf_pkg.get("sha256")
            if (
                is_sha256(source_sha)
                and is_sha256(package_sha)
                and str(source_sha).lower() != str(package_sha).lower()
            ):
                errors.append(
                    f"{label}.source.sha256 must match packages.cloudwaf.sha256"
                )
        if isinstance(rules, dict):
            engine_version = resident.get("engine_version")
            if (
                is_exact_version(engine_version)
                and is_exact_version(rules.get("version"))
                and str(engine_version).strip()
                != str(rules.get("version")).strip()
            ):
                errors.append(
                    f"{label}.rules.version must match resident.engine_version for aaWAF"
                )
            rules_version_file = rules.get("version_file")
            if isinstance(rules_version_file, dict):
                file_value = rules_version_file.get("value")
                if (
                    is_exact_version(file_value)
                    and is_exact_version(rules.get("version"))
                    and str(file_value).strip()
                    != str(rules.get("version")).strip()
                ):
                    errors.append(
                        f"{label}.rules.version must match rules.version_file.value"
                    )

    if (
        name == "0waf"
        and isinstance(rules, dict)
        and ruleset_sha
        and is_sha256(rules.get("sha256"))
        and str(rules["sha256"]).lower() != ruleset_sha.lower()
    ):
        errors.append(
            f"{label}.rules.sha256 must match the top-level ruleset.sha256"
        )
    if name == "nginx-modsecurity" and isinstance(rules, dict):
        count = rules.get("count")
        if count is None:
            incomplete.append(f"{label}.rules.count is missing")
        elif not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            errors.append(f"{label}.rules.count must be a positive integer")
        if not is_nonempty_str(resident.get("version")):
            incomplete.append(f"{label}.resident.version is missing")
    if (
        is_exact_version(target.get("version"))
        and isinstance(evidence, list)
        and evidence
        and all(isinstance(item, str) for item in evidence)
        and not _evidence_mentions_version(evidence, target.get("version"))
    ):
        errors.append(
            f"{label}.version_evidence must mention target version {target.get('version')!r}"
        )
    return name


def _validate_ruleset(
    ruleset: Any,
    errors: list[str],
    incomplete: list[str],
) -> str | None:
    if not isinstance(ruleset, dict):
        if ruleset is None:
            incomplete.append("ruleset is missing")
        else:
            errors.append("ruleset must be an object")
        return None
    _requires_value(
        ruleset.get("source"),
        "ruleset.source",
        errors=errors,
        incomplete=incomplete,
    )
    _requires_value(
        ruleset.get("version"),
        "ruleset.version",
        errors=errors,
        incomplete=incomplete,
        exact=True,
    )
    sha = ruleset.get("sha256")
    if sha is None:
        incomplete.append("ruleset.sha256 is missing")
        return None
    if not is_sha256(sha):
        errors.append("ruleset.sha256 must be a 64-character hex SHA-256")
        return None
    return str(sha).lower()


def _validate_scope(
    scope: Any,
    label: str,
    errors: list[str],
    incomplete: list[str],
) -> tuple[int, int, int] | None:
    if not isinstance(scope, dict):
        if scope is None:
            incomplete.append(f"{label} is missing")
        else:
            errors.append(f"{label} must be an object")
        return None
    values: list[int] = []
    for key in DATASET_SCOPE_KEYS:
        value = scope.get(key)
        if value is None:
            incomplete.append(f"{label}.{key} is missing")
            return None
        if not _is_nonnegative_int(value):
            errors.append(f"{label}.{key} must be a non-negative integer")
            return None
        values.append(value)
    samples, black, white = values
    if samples != black + white:
        errors.append(
            f"{label}.samples must equal black + white ({samples} != {black + white})"
        )
    if samples <= 0:
        errors.append(f"{label}.samples must be positive")
    return samples, black, white


def _validate_dataset(
    dataset: Any,
    label: str,
    errors: list[str],
    incomplete: list[str],
) -> tuple[str, str, str] | None:
    if not isinstance(dataset, dict):
        errors.append(f"{label} must be an object")
        return None
    name = dataset.get("name")
    if not is_nonempty_str(name):
        incomplete.append(f"{label}.name is missing")
        name = ""
    _requires_value(
        dataset.get("version"),
        f"{label}.version",
        errors=errors,
        incomplete=incomplete,
        exact=True,
    )
    _requires_value(
        dataset.get("source"),
        f"{label}.source",
        errors=errors,
        incomplete=incomplete,
    )
    sha = dataset.get("sha256")
    if sha is None:
        incomplete.append(f"{label}.sha256 is missing")
    elif not _check_sha256(sha):
        errors.append(f"{label}.sha256 must be a 64-character hex SHA-256")
    samples = dataset.get("samples")
    if samples is None:
        incomplete.append(f"{label}.samples is missing")
    elif not _is_nonnegative_int(samples) or samples <= 0:
        errors.append(f"{label}.samples must be a positive integer")
    scopes = dataset.get("scopes")
    if not isinstance(scopes, dict):
        if scopes is None:
            incomplete.append(f"{label}.scopes is missing")
        else:
            errors.append(f"{label}.scopes must be an object")
        return None
    full = _validate_scope(
        scopes.get("full"), f"{label}.scopes.full", errors, incomplete
    )
    effective = _validate_scope(
        scopes.get("effective"), f"{label}.scopes.effective", errors, incomplete
    )
    if full and effective:
        if effective[0] > full[0]:
            errors.append(
                f"{label}.scopes.effective.samples cannot exceed full samples"
            )
        if effective[1] > full[1] or effective[2] > full[2]:
            errors.append(
                f"{label}.scopes.effective black/white cannot exceed full counts"
            )
        if isinstance(samples, int) and not isinstance(samples, bool) and samples != full[0]:
            errors.append(
                f"{label}.samples must match scopes.full.samples"
            )
    if is_nonempty_str(dataset.get("version")) and is_nonempty_str(dataset.get("source")):
        return str(name), str(dataset["version"]).strip(), str(dataset["sha256"]).lower() if _check_sha256(dataset.get("sha256")) else ""
    return None


def _validate_environment(
    environment: Any,
    errors: list[str],
    incomplete: list[str],
) -> None:
    if not isinstance(environment, dict):
        if environment is None:
            incomplete.append("environment is missing")
        else:
            errors.append("environment must be an object")
        return
    for key in REQUIRED_ENVIRONMENT_KEYS:
        value = environment.get(key)
        if value is None or (isinstance(value, str) and not value.strip()):
            incomplete.append(f"environment.{key} is missing")
            continue
        if not isinstance(value, str):
            errors.append(f"environment.{key} must be a string")
            continue
        if value.strip().lower() in {
            "latest",
            "unknown",
            "tbd",
            "todo",
            "n/a",
            "na",
            "placeholder",
        }:
            errors.append(f"environment.{key} cannot be {value!r}")


def _validate_metrics(
    metrics: Any,
    errors: list[str],
    incomplete: list[str],
) -> None:
    if not isinstance(metrics, dict):
        if metrics is None:
            incomplete.append("metrics is missing")
        else:
            errors.append("metrics must be an object keyed by target name")
        return
    for target_name in TARGET_ORDER:
        target_metrics = metrics.get(target_name)
        label = f"metrics.{target_name}"
        if target_metrics is None:
            incomplete.append(f"{label} is missing")
            continue
        if not isinstance(target_metrics, dict):
            errors.append(f"{label} must be an object")
            continue
        for metric_name in REQUIRED_METRICS:
            metric = target_metrics.get(metric_name)
            metric_label = f"{label}.{metric_name}"
            if metric is None:
                incomplete.append(f"{metric_label} is missing")
                continue
            if not isinstance(metric, dict):
                errors.append(f"{metric_label} must be an object with status/value")
                continue
            status = metric.get("status")
            if status not in METRIC_STATUSES:
                errors.append(
                    f"{metric_label}.status must be one of "
                    + ", ".join(sorted(METRIC_STATUSES))
                )
                continue
            value = metric.get("value")
            if status != "measured":
                if value is not None:
                    errors.append(
                        f"{metric_label}.value must be null when status={status}"
                    )
                reason = metric.get("reason") or metric.get("note")
                if status in {"not_run", "error"} and not is_nonempty_str(reason):
                    errors.append(
                        f"{metric_label}.reason is required when status={status}"
                    )
                incomplete.append(f"{metric_label} is {status}")
                continue
            if metric_name in RATE_METRICS:
                if not _is_number(value) or not (0.0 <= float(value) <= 1.0):
                    errors.append(
                        f"{metric_label}.value must be a finite fraction in [0, 1]"
                    )
            elif metric_name == "rps":
                if not _is_number(value) or float(value) <= 0:
                    errors.append(
                        f"{metric_label}.value must be a positive finite number"
                    )
            elif metric_name == "rss_kib":
                if not _is_number(value) or float(value) <= 0:
                    errors.append(
                        f"{metric_label}.value must be a positive finite number"
                    )
            elif metric_name == "latency_ms":
                if not isinstance(value, dict):
                    errors.append(
                        f"{metric_label}.value must be an object with mean/p50/p95/p99"
                    )
                else:
                    for key in ("mean", "p50", "p95", "p99"):
                        item = value.get(key)
                        if not _is_number(item) or float(item) < 0:
                            errors.append(
                                f"{metric_label}.value.{key} must be a finite non-negative number"
                            )


def _validate_native_metrics(
    metrics: Any,
    label: str,
    errors: list[str],
) -> None:
    if not isinstance(metrics, dict):
        errors.append(f"{label} must be an object with all six metrics")
        return
    for metric_name in REQUIRED_METRICS:
        metric_label = f"{label}.{metric_name}"
        metric = metrics.get(metric_name)
        if not isinstance(metric, dict):
            errors.append(f"{metric_label} must be an object with status and value")
            continue
        if metric.get("status") != "measured":
            errors.append(f"{metric_label}.status must be 'measured'")
            continue
        value = metric.get("value")
        if metric_name in RATE_METRICS:
            if not _is_number(value) or not (0.0 <= float(value) <= 1.0):
                errors.append(
                    f"{metric_label}.value must be a finite fraction in [0, 1]"
                )
        elif metric_name in {"rps", "rss_kib"}:
            if not _is_number(value) or float(value) <= 0:
                errors.append(
                    f"{metric_label}.value must be a positive finite number"
                )
        elif metric_name == "latency_ms":
            if not isinstance(value, dict):
                errors.append(
                    f"{metric_label}.value must contain mean, p50, p95, and p99"
                )
            else:
                for key in ("mean", "p50", "p95", "p99"):
                    item = value.get(key)
                    if not _is_number(item) or float(item) <= 0:
                        errors.append(
                            f"{metric_label}.value.{key} must be a positive finite number"
                        )


def _validate_synthetic_result(
    result: Any,
    label: str,
    errors: list[str],
) -> None:
    if not isinstance(result, dict):
        errors.append(f"{label} must be an object")
        return
    rps = result.get("requests_per_sec")
    if not _is_number(rps) or float(rps) <= 0:
        errors.append(f"{label}.requests_per_sec must be a positive number")
    elapsed = result.get("elapsed_seconds")
    if not _is_number(elapsed) or float(elapsed) <= 0:
        errors.append(f"{label}.elapsed_seconds must be a positive number")
    counts: dict[str, int] = {}
    for key in ("total_requests", "completed_requests", "error_count"):
        value = result.get(key)
        if not _is_nonnegative_int(value):
            errors.append(f"{label}.{key} must be a non-negative integer")
        else:
            counts[key] = value
    if len(counts) == 3 and counts["total_requests"] != (
        counts["completed_requests"] + counts["error_count"]
    ):
        errors.append(
            f"{label}.total_requests must equal completed_requests plus error_count"
        )
    latency = result.get("latency_ms")
    if not isinstance(latency, dict):
        errors.append(
            f"{label}.latency_ms must contain mean, p50, p95, and p99"
        )
    else:
        for key in ("mean", "p50", "p95", "p99"):
            value = latency.get(key)
            if not _is_number(value) or float(value) <= 0:
                errors.append(
                    f"{label}.latency_ms.{key} must be a positive number"
                )
    status_counts = result.get("status_counts")
    if not isinstance(status_counts, dict):
        errors.append(f"{label}.status_counts must be an object")
    else:
        valid_counts = True
        status_total = 0
        for code, count in status_counts.items():
            if not re.fullmatch(r"[1-5][0-9]{2}", str(code)):
                errors.append(
                    f"{label}.status_counts.{code} must be an HTTP status code"
                )
            if not _is_nonnegative_int(count):
                errors.append(
                    f"{label}.status_counts.{code} must be a non-negative integer"
                )
                valid_counts = False
            else:
                status_total += count
        if (
            valid_counts
            and "completed_requests" in counts
            and status_total != counts["completed_requests"]
        ):
            errors.append(
                f"{label}.status_counts must sum to completed_requests "
                f"({status_total} != {counts['completed_requests']})"
            )


def _validate_native_synthetic(
    synthetic: Any,
    label: str,
    errors: list[str],
) -> None:
    if not isinstance(synthetic, dict):
        errors.append(f"{label} must be an object")
        return
    for key in ("runId", "command", "warmup", "duration"):
        if not is_nonempty_str(synthetic.get(key)):
            errors.append(f"{label}.{key} must be a non-empty string")
    if not is_valid_date(synthetic.get("date")):
        errors.append(f"{label}.date must be a valid YYYY-MM-DD date")
    concurrency = synthetic.get("concurrency")
    if (
        not isinstance(concurrency, int)
        or isinstance(concurrency, bool)
        or concurrency <= 0
    ):
        errors.append(f"{label}.concurrency must be a positive integer")
    workers = synthetic.get("worker_processes")
    if (
        not isinstance(workers, int)
        or isinstance(workers, bool)
        or workers <= 0
    ):
        errors.append(f"{label}.worker_processes must be a positive integer")
    peak = synthetic.get("peak_rss_kib")
    if not _is_number(peak) or float(peak) <= 0:
        errors.append(f"{label}.peak_rss_kib must be a positive number")
    scenarios = synthetic.get("scenarios")
    if not isinstance(scenarios, dict):
        errors.append(f"{label}.scenarios must be an object")
    else:
        for scenario in NATIVE_SYNTHETIC_SCENARIOS:
            item = scenarios.get(scenario)
            if item is None:
                errors.append(f"{label}.scenarios.{scenario} is missing")
                continue
            _validate_synthetic_result(
                item,
                f"{label}.scenarios.{scenario}",
                errors,
            )
    notes = synthetic.get("notes")
    if notes is not None and (
        not isinstance(notes, list)
        or not all(is_nonempty_str(item) for item in notes)
    ):
        errors.append(f"{label}.notes must be an array of non-empty strings")


def _validate_native_nginx(baseline: Any, errors: list[str]) -> None:
    label = "native_nginx"
    if baseline is None:
        return
    if not isinstance(baseline, dict):
        errors.append(f"{label} must be an object")
        return
    if not is_nonempty_str(baseline.get("product")):
        errors.append(f"{label}.product must be a non-empty string")
    if not is_exact_version(baseline.get("version")):
        errors.append(f"{label}.version must be an exact non-empty version")
    if not is_digest(baseline.get("digest")):
        errors.append(f"{label}.digest must be a SHA-256 digest")
    source_errors: list[str] = []
    source_incomplete: list[str] = []
    _validate_source(
        baseline.get("source"),
        f"{label}.source",
        source_errors,
        source_incomplete,
    )
    errors.extend(source_errors)
    errors.extend(
        f"{label}.source incomplete: {item}" for item in source_incomplete
    )
    evidence = baseline.get("version_evidence")
    if (
        not isinstance(evidence, list)
        or not evidence
        or not all(is_nonempty_str(item) for item in evidence)
    ):
        errors.append(
            f"{label}.version_evidence must be a non-empty array of non-empty strings"
        )
    configured = baseline.get("worker_processes")
    observed = baseline.get("observed_worker_processes")
    if (
        not isinstance(configured, int)
        or isinstance(configured, bool)
        or configured <= 0
    ):
        errors.append(f"{label}.worker_processes must be a positive integer")
    if (
        not isinstance(observed, int)
        or isinstance(observed, bool)
        or observed <= 0
    ):
        errors.append(
            f"{label}.observed_worker_processes must be a positive integer"
        )
    elif isinstance(configured, int) and observed != configured:
        errors.append(
            f"{label}.observed_worker_processes must match worker_processes"
        )
    _validate_native_metrics(baseline.get("metrics"), f"{label}.metrics", errors)
    if baseline.get("synthetic") is None:
        errors.append(f"{label}.synthetic is missing")
    else:
        _validate_native_synthetic(
            baseline.get("synthetic"),
            f"{label}.synthetic",
            errors,
        )
        synthetic_record = baseline.get("synthetic")
        if isinstance(synthetic_record, dict):
            synthetic_workers = synthetic_record.get("worker_processes")
            if (
                isinstance(synthetic_workers, int)
                and not isinstance(synthetic_workers, bool)
                and isinstance(observed, int)
                and not isinstance(observed, bool)
                and synthetic_workers != observed
            ):
                errors.append(
                    f"{label}.synthetic.worker_processes must match "
                    "observed_worker_processes"
                )
    raw_results = baseline.get("raw_results")
    if not isinstance(raw_results, dict):
        errors.append(f"{label}.raw_results must be an object")
    else:
        for key in ("blazehttp", "synthetic"):
            if not _check_sha256(raw_results.get(key)):
                errors.append(
                    f"{label}.raw_results.{key} must be a 64-character hex SHA-256"
                )
    notes = baseline.get("notes")
    if notes is not None and (
        not isinstance(notes, list)
        or not all(is_nonempty_str(item) for item in notes)
    ):
        errors.append(f"{label}.notes must be an array of non-empty strings")


def _validate_synthetic_summary(
    synthetic: Any,
    errors: list[str],
    *,
    label: str = "synthetic",
) -> None:
    if synthetic is None:
        return
    if not isinstance(synthetic, dict):
        errors.append(f"{label} must be an object")
        return
    for key in ("runId", "command", "warmup", "duration"):
        if not is_nonempty_str(synthetic.get(key)):
            errors.append(f"{label}.{key} must be a non-empty string")
    if not is_valid_date(synthetic.get("date")):
        errors.append(f"{label}.date must be a valid YYYY-MM-DD date")
    concurrency = synthetic.get("concurrency")
    if (
        not isinstance(concurrency, int)
        or isinstance(concurrency, bool)
        or concurrency <= 0
    ):
        errors.append(f"{label}.concurrency must be a positive integer")
    if not isinstance(synthetic.get("environment"), dict):
        errors.append(f"{label}.environment must be an object")
    scenarios = synthetic.get("scenarios")
    if not isinstance(scenarios, dict):
        errors.append(f"{label}.scenarios must be an object")
    else:
        for scenario in SCENARIO_NAMES:
            target_values = scenarios.get(scenario)
            if not isinstance(target_values, dict):
                errors.append(
                    f"{label}.scenarios.{scenario} must be an object keyed by site target"
                )
                continue
            for site_target in SITE_TARGET_ORDER:
                result = target_values.get(site_target)
                if result is None:
                    errors.append(
                        f"{label}.scenarios.{scenario}.{site_target} is missing"
                    )
                else:
                    _validate_synthetic_result(
                        result,
                        f"{label}.scenarios.{scenario}.{site_target}",
                        errors,
                    )
    for key, label_key in (
        ("peak_rss_kib", "peak_rss_kib"),
        ("worker_processes", "worker_processes"),
        ("rawResults", "rawResults"),
    ):
        mapping = synthetic.get(key)
        if not isinstance(mapping, dict):
            errors.append(f"{label}.{label_key} must be an object")
            continue
        for site_target in SITE_TARGET_ORDER:
            value = mapping.get(site_target)
            if key == "peak_rss_kib":
                if not _is_number(value) or float(value) <= 0:
                    errors.append(
                        f"{label}.{label_key}.{site_target} must be a positive number"
                    )
            elif key == "worker_processes":
                if (
                    not isinstance(value, int)
                    or isinstance(value, bool)
                    or value <= 0
                ):
                    errors.append(
                        f"{label}.{label_key}.{site_target} must be a positive integer"
                    )
            elif not _check_sha256(value):
                errors.append(
                    f"{label}.{label_key}.{site_target} must be a 64-character hex SHA-256"
                )
    notes = synthetic.get("notes")
    if notes is not None and (
        not isinstance(notes, list)
        or not all(is_nonempty_str(item) for item in notes)
    ):
        errors.append(f"{label}.notes must be an array of non-empty strings")
    sha = synthetic.get("sha256")
    if not _check_sha256(sha):
        errors.append(f"{label}.sha256 must be a 64-character hex SHA-256")
    else:
        body = {key: value for key, value in synthetic.items() if key != "sha256"}
        expected = canonical_json_sha256(body)
        if str(sha).lower() != expected:
            errors.append(
                f"{label}.sha256 does not match the canonical synthetic record"
            )


def _validate_provenance_and_hashes(
    provenance: Any,
    hashes: Any,
    ruleset_sha: str | None,
    dataset_hashes: list[tuple[str, str]],
    errors: list[str],
    incomplete: list[str],
) -> None:
    if not isinstance(provenance, dict):
        if provenance is None:
            incomplete.append("provenance is missing")
        else:
            errors.append("provenance must be an object")
        provenance = {}
    _requires_value(
        provenance.get("tool"),
        "provenance.tool",
        errors=errors,
        incomplete=incomplete,
    )
    command = provenance.get("command")
    if command is None:
        incomplete.append("provenance.command is missing")
    elif isinstance(command, list):
        if not command or not all(is_nonempty_str(item) for item in command):
            errors.append("provenance.command must be a non-empty string array")
    elif not is_nonempty_str(command):
        errors.append("provenance.command must be a string or string array")
    inputs = provenance.get("inputs")
    if inputs is None:
        incomplete.append("provenance.inputs is missing")
    elif not isinstance(inputs, list):
        errors.append("provenance.inputs must be an array")
    elif not inputs:
        incomplete.append("provenance.inputs is missing")
    else:
        for index, item in enumerate(inputs):
            item_label = f"provenance.inputs[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{item_label} must be an object")
                continue
            _requires_value(
                item.get("kind"),
                f"{item_label}.kind",
                errors=errors,
                incomplete=incomplete,
            )
            if not any(
                is_nonempty_str(item.get(key))
                for key in ("path", "source", "reference", "name")
            ):
                incomplete.append(f"{item_label}.path/source is missing")
            _requires_value(
                item.get("sha256"),
                f"{item_label}.sha256",
                errors=errors,
                incomplete=incomplete,
            )
            if item.get("sha256") is not None and not _check_sha256(item.get("sha256")):
                errors.append(f"{item_label}.sha256 must be 64 hex characters")

    scenario = provenance.get("scenario")
    if scenario is None:
        incomplete.append("provenance.scenario is missing")
    elif not isinstance(scenario, dict):
        errors.append("provenance.scenario must be an object")
    else:
        configured = scenario.get("nginx_workers")
        if (
            not isinstance(configured, int)
            or isinstance(configured, bool)
            or configured <= 0
        ):
            errors.append("provenance.scenario.nginx_workers must be a positive integer")
        observed = scenario.get("observed_worker_processes")
        if not isinstance(observed, dict):
            errors.append(
                "provenance.scenario.observed_worker_processes must be an object"
            )
        else:
            for target_name in TARGET_ORDER:
                count = observed.get(target_name)
                if count is None:
                    incomplete.append(
                        "provenance.scenario.observed_worker_processes."
                        f"{target_name} is missing"
                    )
                elif (
                    not isinstance(count, int)
                    or isinstance(count, bool)
                    or count <= 0
                ):
                    errors.append(
                        "provenance.scenario.observed_worker_processes."
                        f"{target_name} must be a positive integer"
                    )
                elif (
                    isinstance(configured, int)
                    and not isinstance(configured, bool)
                    and count != configured
                ):
                    errors.append(
                        "provenance.scenario.observed_worker_processes."
                        f"{target_name} must match nginx_workers"
                    )

    if not isinstance(hashes, dict):
        if hashes is None:
            incomplete.append("hashes is missing")
        else:
            errors.append("hashes must be an object")
        hashes = {}
    hash_ruleset = hashes.get("ruleset")
    if hash_ruleset is None:
        incomplete.append("hashes.ruleset is missing")
    elif not _check_sha256(hash_ruleset):
        errors.append("hashes.ruleset must be 64 hex characters")
    elif ruleset_sha and str(hash_ruleset).lower() != ruleset_sha.lower():
        errors.append("hashes.ruleset must match ruleset.sha256")

    hash_datasets = hashes.get("datasets")
    if hash_datasets is None:
        incomplete.append("hashes.datasets is missing")
    elif not isinstance(hash_datasets, list):
        errors.append("hashes.datasets must be an array")
    elif not hash_datasets:
        incomplete.append("hashes.datasets is missing")
    else:
        for index, item in enumerate(hash_datasets):
            item_label = f"hashes.datasets[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{item_label} must be an object")
                continue
            _requires_value(
                item.get("name") or item.get("id"),
                f"{item_label}.name",
                errors=errors,
                incomplete=incomplete,
            )
            sha = item.get("sha256")
            if sha is None:
                incomplete.append(f"{item_label}.sha256 is missing")
            elif not _check_sha256(sha):
                errors.append(f"{item_label}.sha256 must be 64 hex characters")
        for name, sha in dataset_hashes:
            if not sha:
                continue
            matched = any(
                isinstance(item, dict)
                and _check_sha256(item.get("sha256"))
                and str(item.get("sha256")).lower() == sha.lower()
                for item in hash_datasets
            )
            if not matched:
                errors.append(
                    f"hashes.datasets must include {name!r} with sha256 {sha}"
                )

    raw_results = hashes.get("raw_results")
    if raw_results is None:
        incomplete.append("hashes.raw_results is missing")
    elif not isinstance(raw_results, list):
        errors.append("hashes.raw_results must be an array")
    elif not raw_results:
        incomplete.append("hashes.raw_results is missing")
    else:
        for index, item in enumerate(raw_results):
            item_label = f"hashes.raw_results[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{item_label} must be an object")
                continue
            if not is_safe_report_path(item.get("path")):
                errors.append(
                    f"{item_label}.path must be a safe relative path"
                )
            sha = item.get("sha256")
            if sha is None:
                incomplete.append(f"{item_label}.sha256 is missing")
            elif not _check_sha256(sha):
                errors.append(f"{item_label}.sha256 must be 64 hex characters")


def _analyze_summary(summary: Any) -> tuple[list[str], list[str], list[str], dict[str, Any]]:
    errors: list[str] = []
    incomplete: list[str] = []
    warnings: list[str] = []
    details: dict[str, Any] = {
        "required_targets": list(TARGET_ORDER),
        "present_targets": [],
        "missing_targets": [],
        "missing_evidence": [],
        "missing_metrics": [],
    }
    if not isinstance(summary, dict):
        errors.append("summary root must be a JSON object")
        return errors, incomplete, warnings, details
    if summary.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            f"schema_version must be {SCHEMA_VERSION}"
        )
    if summary.get("kind") is not None and summary.get("kind") != REPORT_KIND:
        errors.append(f"kind must be {REPORT_KIND!r}")
    run_id = summary.get("run_id")
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        errors.append(
            "run_id must be 3-128 characters of letters, digits, dot, underscore, or hyphen"
        )
    if not is_valid_date(summary.get("date")):
        errors.append("date must be a valid YYYY-MM-DD date")
    if summary.get("generated_at") is not None and not is_iso_timestamp(
        summary.get("generated_at")
    ):
        errors.append("generated_at must be an ISO-8601 timestamp")

    _validate_environment(summary.get("environment"), errors, incomplete)
    ruleset_sha = _validate_ruleset(summary.get("ruleset"), errors, incomplete)

    targets = summary.get("targets")
    seen_targets: set[str] = set()
    if not isinstance(targets, list):
        if targets is None:
            incomplete.append("targets is missing")
        else:
            errors.append("targets must be an array")
        targets = []
    for index, target in enumerate(targets):
        name = _validate_target(
            target,
            index,
            errors,
            incomplete,
            ruleset_sha=ruleset_sha,
        )
        if name is None:
            continue
        if name in seen_targets:
            errors.append(f"targets[{index}].name duplicates {name!r}")
        seen_targets.add(name)
    details["present_targets"] = [
        name for name in TARGET_ORDER if name in seen_targets
    ]
    details["missing_targets"] = [
        name for name in TARGET_ORDER if name not in seen_targets
    ]
    for name in details["missing_targets"]:
        incomplete.append(f"missing required target: {name}")

    datasets = summary.get("datasets")
    dataset_hashes: list[tuple[str, str]] = []
    blazehttp_found = False
    if datasets is None:
        incomplete.append("datasets is missing")
    elif not isinstance(datasets, list):
        errors.append("datasets must be an array")
    elif not datasets:
        incomplete.append("datasets is missing")
    else:
        for index, dataset in enumerate(datasets):
            record = _validate_dataset(
                dataset, f"datasets[{index}]", errors, incomplete
            )
            if record is None:
                continue
            dataset_name, _, dataset_sha = record
            if dataset_sha:
                dataset_hashes.append((dataset_name, dataset_sha))
            if "blazehttp" in dataset_name.lower():
                blazehttp_found = True
    if not blazehttp_found:
        incomplete.append("datasets must include BlazeHTTP")

    _validate_metrics(summary.get("metrics"), errors, incomplete)
    _validate_native_nginx(summary.get("native_nginx"), errors)
    _validate_synthetic_summary(summary.get("synthetic"), errors)
    _validate_provenance_and_hashes(
        summary.get("provenance"),
        summary.get("hashes"),
        ruleset_sha,
        dataset_hashes,
        errors,
        incomplete,
    )
    synthetic_summary = summary.get("synthetic")
    provenance_summary = summary.get("provenance")
    if isinstance(synthetic_summary, dict) and isinstance(
        provenance_summary, dict
    ):
        synthetic_workers = synthetic_summary.get("worker_processes")
        provenance_scenario = provenance_summary.get("scenario")
        observed_workers = (
            provenance_scenario.get("observed_worker_processes")
            if isinstance(provenance_scenario, dict)
            else None
        )
        if isinstance(synthetic_workers, dict) and isinstance(
            observed_workers, dict
        ):
            for target_name in TARGET_ORDER:
                site_target = TARGET_TO_SITE[target_name]
                synthetic_worker = synthetic_workers.get(site_target)
                observed_worker = observed_workers.get(target_name)
                if (
                    isinstance(synthetic_worker, int)
                    and not isinstance(synthetic_worker, bool)
                    and isinstance(observed_worker, int)
                    and not isinstance(observed_worker, bool)
                    and synthetic_worker != observed_worker
                ):
                    errors.append(
                        f"synthetic.worker_processes.{site_target} must match "
                        "provenance.scenario.observed_worker_processes."
                        f"{target_name}"
                    )

    for path, text in walk_strings(summary):
        for finding in find_forbidden_urls(text):
            errors.append(
                f"{path}: references a private/non-public 0waf repository: {finding}"
            )
    # Keep completeness detail arrays aligned with the human-readable reasons.
    details["missing_evidence"] = [
        reason
        for reason in incomplete
        if not reason.startswith("metrics.")
        and not reason.startswith("missing required target:")
    ]
    details["missing_metrics"] = [
        reason for reason in incomplete if reason.startswith("metrics.")
    ]
    return errors, incomplete, warnings, details


def compute_completeness(summary: Any) -> dict[str, Any]:
    errors, incomplete, _, details = _analyze_summary(summary)
    result = dict(details)
    result["complete"] = not errors and not incomplete
    return result


def analyze_summary(summary: Any) -> ValidationResult:
    """Validate report structure and evidence without checking status labels."""

    errors, incomplete, warnings, _ = _analyze_summary(summary)
    return ValidationResult(
        errors=errors,
        incomplete=incomplete,
        warnings=warnings,
        complete=not errors and not incomplete,
    )


def validate_summary(summary: Any) -> ValidationResult:
    errors, incomplete, warnings, details = _analyze_summary(summary)
    computed_complete = not errors and not incomplete
    if isinstance(summary, dict):
        status = summary.get("status")
        claimed = summary.get("complete")
        if status not in {"complete", "partial"}:
            errors.append("status must be 'complete' or 'partial'")
        if not isinstance(claimed, bool):
            errors.append("complete must be a boolean")
        completeness = summary.get("completeness")
        if completeness is not None:
            if not isinstance(completeness, dict):
                errors.append("completeness must be an object")
            elif completeness.get("complete") is not computed_complete:
                errors.append(
                    "completeness.complete does not match the computed completeness"
                )
            else:
                required = completeness.get("required_targets")
                if required is not None and required != list(TARGET_ORDER):
                    errors.append(
                        "completeness.required_targets must list the four targets in order"
                    )
        if not computed_complete:
            if status == "complete" or claimed is True:
                errors.append(
                    "report claims complete but required target/version evidence "
                    "or metrics are missing"
                )
                errors.extend(f"incomplete: {reason}" for reason in incomplete)
        elif status != "complete" or claimed is not True:
            errors.append(
                "report meets all completeness requirements but is not marked complete"
            )
    complete = not errors and not incomplete
    return ValidationResult(
        errors=errors,
        incomplete=incomplete,
        warnings=warnings,
        complete=complete,
    )


def _validate_manifest_file_entry(
    entry: Any,
    label: str,
    errors: list[str],
    *,
    bundle_dir: Any = None,
) -> None:
    if not isinstance(entry, dict):
        errors.append(f"{label} must be an object")
        return
    path = entry.get("path")
    if not is_safe_report_path(path):
        errors.append(f"{label}.path must be a safe relative path")
        return
    sha = entry.get("sha256")
    if not _check_sha256(sha):
        errors.append(f"{label}.sha256 must be 64 hex characters")
    size = entry.get("size_bytes")
    if not _is_nonnegative_int(size):
        errors.append(f"{label}.size_bytes must be a non-negative integer")
    if bundle_dir is not None:
        from pathlib import Path

        target = Path(bundle_dir) / str(path)
        if not target.is_file():
            errors.append(f"{label}: file does not exist: {path}")
            return
        data = target.read_bytes()
        actual_sha = sha256_bytes(data)
        if _check_sha256(sha) and actual_sha != str(sha).lower():
            errors.append(
                f"{label}.sha256 does not match {path} ({actual_sha})"
            )
        if _is_nonnegative_int(size) and len(data) != size:
            errors.append(
                f"{label}.size_bytes does not match {path} ({len(data)})"
            )


def validate_manifest(
    manifest: Any,
    *,
    summary: Any = None,
    bundle_dir: Any = None,
) -> ValidationResult:
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ValidationResult(
            errors=["manifest root must be a JSON object"],
            complete=False,
        )
    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"manifest.schema_version must be {SCHEMA_VERSION}")
    if manifest.get("kind") != MANIFEST_KIND:
        errors.append(f"manifest.kind must be {MANIFEST_KIND!r}")
    for key in ("run_id", "date"):
        if not is_nonempty_str(manifest.get(key)):
            errors.append(f"manifest.{key} must be a non-empty string")
    if manifest.get("status") not in {"complete", "partial"}:
        errors.append("manifest.status must be 'complete' or 'partial'")
    if not isinstance(manifest.get("complete"), bool):
        errors.append("manifest.complete must be a boolean")
    files = manifest.get("files")
    if not isinstance(files, dict):
        errors.append("manifest.files must be an object")
        files = {}
    for key in ("summary", "report_md"):
        if key not in files:
            errors.append(f"manifest.files.{key} is missing")
        else:
            _validate_manifest_file_entry(
                files.get(key),
                f"manifest.files.{key}",
                errors,
                bundle_dir=bundle_dir,
            )
    if files.get("site_entry") is not None:
        _validate_manifest_file_entry(
            files.get("site_entry"),
            "manifest.files.site_entry",
            errors,
            bundle_dir=bundle_dir,
        )
        if manifest.get("complete") is not True:
            errors.append("manifest.files.site_entry is only valid for complete reports")
    if summary is not None and isinstance(summary, dict):
        for key in ("run_id", "date", "status", "complete"):
            if manifest.get(key) != summary.get(key):
                errors.append(
                    f"manifest.{key} must match summary.{key}"
                )
        if manifest.get("complete") is True and summary.get("complete") is not True:
            errors.append("manifest cannot be complete when summary is partial")
    return ValidationResult(
        errors=errors,
        incomplete=[],
        complete=bool(manifest.get("complete")) and not errors,
    )


def validate_site_index(data: Any) -> list[str]:
    """Validate the site import array with the same rules as 0waf-site."""

    errors: list[str] = []
    if not isinstance(data, list):
        return ["reports root value must be an array"]
    seen_ids: set[str] = set()
    required_targets = list(SITE_TARGET_ORDER)
    for index, report in enumerate(data):
        label = f"reports[{index}]"
        if not isinstance(report, dict):
            errors.append(f"{label}: must be an object")
            continue
        report_id = report.get("id")
        if not is_nonempty_str(report_id):
            errors.append(f"{label}.id: must be a non-empty string")
        elif report_id.strip() in seen_ids:
            errors.append(f"{label}.id: duplicate id {report_id!r}")
        else:
            seen_ids.add(report_id.strip())
        if not is_valid_date(report.get("date")):
            errors.append(f"{label}.date: must be a valid YYYY-MM-DD date")
        has_path = "reportPath" in report
        has_url = "reportUrl" in report
        if not has_path and not has_url:
            errors.append(
                f"{label}: at least one of reportPath or reportUrl is required"
            )
        if has_path and not is_safe_report_path(report.get("reportPath")):
            errors.append(f"{label}.reportPath: must be a safe relative path")
        if has_url:
            url_error = validate_report_url(report.get("reportUrl"))
            if url_error:
                errors.append(f"{label}.reportUrl: {url_error}")

        versions = report.get("versions")
        if not isinstance(versions, list):
            errors.append(
                f"{label}.versions: must be an array with all four targets"
            )
        else:
            if len(versions) != len(required_targets):
                errors.append(
                    f"{label}.versions: must contain exactly {len(required_targets)} "
                    f"targets ({', '.join(required_targets)})"
                )
            seen_targets: set[str] = set()
            for version_index, version in enumerate(versions):
                version_label = f"{label}.versions[{version_index}]"
                if not isinstance(version, dict):
                    errors.append(f"{version_label}: must be an object")
                    continue
                target = version.get("target")
                if not isinstance(target, str) or target not in required_targets:
                    errors.append(
                        f"{version_label}.target: must be one of "
                        + ", ".join(required_targets)
                    )
                elif target in seen_targets:
                    errors.append(
                        f"{version_label}.target: duplicate target {target!r}"
                    )
                else:
                    seen_targets.add(target)
                if not is_nonempty_str(version.get("name")):
                    errors.append(f"{version_label}.name: must be non-empty")
                if not is_exact_version(version.get("version")):
                    errors.append(
                        f"{version_label}.version: must be an exact non-empty version"
                    )
                if not is_digest(version.get("digest")):
                    errors.append(
                        f"{version_label}.digest: must be a SHA-256 digest"
                    )
            missing = [
                target for target in required_targets if target not in seen_targets
            ]
            if missing:
                errors.append(
                    f"{label}.versions: missing target(s): {', '.join(missing)}"
                )

        ruleset = report.get("ruleset")
        if not isinstance(ruleset, dict):
            errors.append(
                f"{label}.ruleset: must be an object with source, version, and sha256"
            )
        else:
            for key in ("source", "version"):
                if not is_nonempty_str(ruleset.get(key)):
                    errors.append(
                        f"{label}.ruleset.{key}: must be a non-empty string"
                    )
            if not is_sha256(ruleset.get("sha256")):
                errors.append(
                    f"{label}.ruleset.sha256: must be a 64-character hex SHA-256"
                )
        environment = report.get("environment")
        if not isinstance(environment, dict):
            errors.append(
                f"{label}.environment: must be an object with host environment fields"
            )
        else:
            for key in SITE_ENVIRONMENT_KEYS:
                if not is_nonempty_str(environment.get(key)):
                    errors.append(
                        f"{label}.environment.{key}: must be a non-empty string"
                    )
        if not is_sha256(report.get("sha256")):
            errors.append(
                f"{label}.sha256: must be a 64-character hex SHA-256"
            )
        native = report.get("nativeNginx")
        if native is not None:
            native_label = f"{label}.nativeNginx"
            if not isinstance(native, dict):
                errors.append(f"{native_label} must be an object")
            else:
                if not is_nonempty_str(native.get("product")):
                    errors.append(
                        f"{native_label}.product must be a non-empty string"
                    )
                if not is_exact_version(native.get("version")):
                    errors.append(
                        f"{native_label}.version must be an exact non-empty version"
                    )
                if not is_digest(native.get("digest")):
                    errors.append(
                        f"{native_label}.digest must be a SHA-256 digest"
                    )
                workers = native.get("workerProcesses")
                if (
                    not isinstance(workers, int)
                    or isinstance(workers, bool)
                    or workers <= 0
                ):
                    errors.append(
                        f"{native_label}.workerProcesses must be a positive integer"
                    )
                _validate_native_metrics(
                    native.get("metrics"),
                    f"{native_label}.metrics",
                    errors,
                )
                _validate_native_synthetic(
                    native.get("synthetic"),
                    f"{native_label}.synthetic",
                    errors,
                )
                raw_results = native.get("rawResults")
                if raw_results is not None:
                    if not isinstance(raw_results, dict):
                        errors.append(
                            f"{native_label}.rawResults must be an object"
                        )
                    else:
                        for key in ("blazehttp", "synthetic"):
                            if not _check_sha256(raw_results.get(key)):
                                errors.append(
                                    f"{native_label}.rawResults.{key} must be "
                                    "a 64-character hex SHA-256"
                                )
        site_metrics = report.get("metrics")
        if site_metrics is not None:
            if not isinstance(site_metrics, dict):
                errors.append(f"{label}.metrics: must be an object")
            else:
                for site_target in required_targets:
                    _validate_native_metrics(
                        site_metrics.get(site_target),
                        f"{label}.metrics.{site_target}",
                        errors,
                    )
        site_workers = report.get("workerProcesses")
        if site_workers is not None:
            if not isinstance(site_workers, dict):
                errors.append(f"{label}.workerProcesses: must be an object")
            else:
                for site_target in required_targets:
                    count = site_workers.get(site_target)
                    if (
                        not isinstance(count, int)
                        or isinstance(count, bool)
                        or count <= 0
                    ):
                        errors.append(
                            f"{label}.workerProcesses.{site_target}: must be "
                            "a positive integer"
                        )
        if report.get("synthetic") is not None:
            _validate_synthetic_summary(
                report.get("synthetic"),
                errors,
                label=f"{label}.synthetic",
            )
        for path, text in walk_strings(report, label):
            for finding in find_forbidden_urls(text):
                errors.append(
                    f"{path}: references private/non-public 0waf repository: {finding}"
                )
    return errors


def build_site_entry(
    summary: Any,
    summary_sha256: str,
    *,
    report_path: str,
) -> dict[str, Any]:
    """Map a complete summary to one 0waf-site reports.json entry."""

    result = validate_summary(summary)
    if not result.complete:
        raise ReportIncompleteError(
            "cannot build a site import entry from an incomplete report: "
            + "; ".join(result.errors + result.incomplete)
        )
    if not is_sha256(summary_sha256):
        raise ValueError("summary_sha256 must be 64 hex characters")
    if not is_safe_report_path(report_path):
        raise ValueError("report_path must be a safe relative path")
    assert isinstance(summary, dict)
    targets_by_name = {
        target["name"]: target for target in summary["targets"]
    }
    versions: list[dict[str, Any]] = []
    for site_target in SITE_TARGET_ORDER:
        target_id = next(
            name for name, mapped in TARGET_TO_SITE.items() if mapped == site_target
        )
        target = targets_by_name[target_id]
        versions.append(
            {
                "target": site_target,
                "name": target["product"].strip(),
                "version": target["version"].strip(),
                "digest": target["digest"].strip(),
            }
        )
    environment = summary["environment"]
    ruleset = summary["ruleset"]
    entry = {
        "id": summary["run_id"].strip(),
        "date": summary["date"],
        "reportPath": report_path,
        "versions": versions,
        "ruleset": {
            "source": str(ruleset["source"]).strip(),
            "version": str(ruleset["version"]).strip(),
            "sha256": str(ruleset["sha256"]).lower(),
        },
        "environment": {
            key: str(environment[key]).strip() for key in SITE_ENVIRONMENT_KEYS
        },
        "sha256": summary_sha256.lower(),
    }
    native = summary.get("native_nginx")
    if isinstance(native, dict):
        entry["nativeNginx"] = {
            "product": str(native["product"]).strip(),
            "version": str(native["version"]).strip(),
            "digest": str(native["digest"]).strip(),
            "workerProcesses": int(native["worker_processes"]),
            "metrics": native["metrics"],
            "synthetic": native["synthetic"],
            "rawResults": native["raw_results"],
        }
    metrics = summary.get("metrics")
    if isinstance(metrics, dict):
        entry_metrics: dict[str, Any] = {}
        for site_target in SITE_TARGET_ORDER:
            target_id = next(
                name for name, mapped in TARGET_TO_SITE.items() if mapped == site_target
            )
            target_metrics = metrics.get(target_id)
            if isinstance(target_metrics, dict):
                cleaned: dict[str, Any] = {}
                for metric_name, metric in target_metrics.items():
                    if isinstance(metric, dict):
                        cleaned[metric_name] = {
                            key: value
                            for key, value in metric.items()
                            if key not in {"containers", "method"}
                        }
                    else:
                        cleaned[metric_name] = metric
                entry_metrics[site_target] = cleaned
        entry["metrics"] = entry_metrics
    scenario = (
        summary.get("provenance", {}).get("scenario")
        if isinstance(summary.get("provenance"), dict)
        else None
    )
    observed = (
        scenario.get("observed_worker_processes")
        if isinstance(scenario, dict)
        else None
    )
    if isinstance(observed, dict):
        entry["workerProcesses"] = {
            site_target: observed[target_id]
            for site_target in SITE_TARGET_ORDER
            for target_id in [
                next(
                    name
                    for name, mapped in TARGET_TO_SITE.items()
                    if mapped == site_target
                )
            ]
            if observed.get(target_id) is not None
        }
    synthetic = summary.get("synthetic")
    if isinstance(synthetic, dict):
        entry["synthetic"] = synthetic
    errors = validate_site_index([entry])
    if errors:
        raise ValueError(
            "generated site entry failed validation: " + "; ".join(errors)
        )
    return entry
