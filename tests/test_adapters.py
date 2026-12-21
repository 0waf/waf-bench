"""Mock-only tests for the four target adapters and lifecycle contract."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from harness import REPO_ROOT, net as net_utils
from harness.adapters import (
    SITE_TARGET_ORDER,
    TARGET_ORDER,
    TARGET_TO_SITE,
    ResolveOptions,
    TargetBusyError,
    docker as docker_utils,
    get_adapter,
    http as http_utils,
    list_targets,
)
from harness.adapters import aawaf as aawaf_module
from harness.adapters import safeline as safeline_module
from harness.adapters.aawaf import (
    AaWafAdapter,
    configure_benchmark_runtime,
    extract_image_archives,
    extract_program_archive,
    inspect_image_archive,
    inspect_program_archive,
    set_client_body_buffer_size,
    set_client_header_buffers,
    set_worker_processes,
)
from harness.adapters.base import (
    TargetRunLock,
    ensure_workspace_path,
    load_manifest,
)
from harness.adapters.modsecurity import (
    ModSecurityAdapter,
    parse_probe_output,
    patch_proxy_backend_template,
)
from harness.adapters.safeline import (
    _ConsoleClient,
    _PinnedHTTPSConnection,
    _console_client_from_options,
    _parse_env_file,
    SafeLineAdapter,
    expand_compose_variables,
    extract_compose_images,
    read_env_file_nofollow,
    render_env_file,
    set_client_body_buffer_size_config,
    set_client_header_buffers_config,
    set_worker_processes_config,
    validate_compose_policy,
)
from harness.adapters.zero_waf import ZeroWafAdapter
from harness.errors import PerfFailure, PerfSkip, UsageError

SHA_1 = "sha256:" + "1" * 64
SHA_2 = "sha256:" + "2" * 64
SHA_3 = "sha256:" + "3" * 64
SHA_4 = "sha256:" + "4" * 64


def completed(returncode: int = 0, stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess(["docker"], returncode, stdout, stderr)


def fake_image(
    ref: str,
    *,
    image_id: str = SHA_1,
    digest: str | None = SHA_2,
    labels: dict[str, str] | None = None,
    env: tuple[str, ...] = (),
) -> docker_utils.DockerImage:
    return docker_utils.DockerImage(
        ref=ref,
        image_id=image_id,
        digest=digest,
        repo_digests=(f"{ref.split(':')[0]}@{digest}",) if digest else (),
        repo_tags=(ref,),
        labels=dict(labels or {}),
        env=env,
        architecture="amd64",
        os="linux",
        created="2026-01-01T00:00:00Z",
    )


def options_for(tmp: Path, **overrides: object) -> ResolveOptions:
    data: dict[str, object] = {
        "env": {},
        "cache_dir": tmp / "cache",
        "state_dir": tmp / "state",
        "runtime_dir": tmp / "runtime",
    }
    data.update(overrides)
    return ResolveOptions(**data)


def add_tar_file(
    archive: tarfile.TarFile,
    name: str,
    data: bytes,
) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    archive.addfile(info, io.BytesIO(data))


def make_image_tar(repo_tag: str, config_bytes: bytes) -> bytes:
    config_sha = hashlib.sha256(config_bytes).hexdigest()
    manifest = [
        {
            "Config": f"blobs/sha256/{config_sha}",
            "RepoTags": [repo_tag],
            "Layers": [],
        }
    ]
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        add_tar_file(
            archive,
            "manifest.json",
            json.dumps(manifest).encode("utf-8"),
        )
        add_tar_file(
            archive,
            f"blobs/sha256/{config_sha}",
            config_bytes,
        )
    return buffer.getvalue()


def make_gzip_tar(path: Path, members: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, data in members.items():
            add_tar_file(archive, name, data)


def make_aawaf_packages(tmp: Path) -> tuple[Path, Path]:
    program = tmp / "cloudwaf-latest.tar.gz"
    config = {
        "black_status": 403,
        "number_attacks": {
            "retry_cycle": 120,
            "retry": 10,
            "retry_time": 600,
        },
        "cc": {
            "status": 444,
            "cc_type_status": 2,
            "limit": 120,
            "endtime": 300,
            "open": True,
            "cycle": 60,
        },
        "file_upload": {"status": 444, "mode": 3},
    }
    waf_conf = (
        "lua_shared_dict drop_ip 30m;\n"
        "init_by_lua_file /etc/nginx/waf/init.lua;\n"
        "init_worker_by_lua_file /etc/nginx/waf/worker.lua;\n"
        "access_by_lua_file /etc/nginx/waf/access.lua;\n"
    )
    make_gzip_tar(
        program,
        {
            "console/.ver": b"7.9-test\n",
            "nginx/conf.d/waf/version": b"5.4-test\n",
            "nginx/conf.d/waf.conf": waf_conf.encode("utf-8"),
            "nginx/conf.d/waf/config/config.json": json.dumps(
                config, indent="\t"
            ).encode("utf-8"),
            "mysql/conf/conf.d/my.cnf": b"[mysqld]\n",
        },
    )
    openresty_config = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "created": "2026-01-01T00:00:00Z",
            "config": {
                "Labels": {"org.opencontainers.image.version": "1.2.3-test"}
            },
        }
    ).encode("utf-8")
    mysql_config = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "created": "2026-01-01T00:00:00Z",
            "config": {},
        }
    ).encode("utf-8")
    images = tmp / "btwaf_mysql_openresty-latest.tar.gz"
    make_gzip_tar(
        images,
        {
            "btwaf-openresty:latest.tar": make_image_tar(
                "btwaf-openresty:latest", openresty_config
            ),
            "btwaf-mysql:latest.tar": make_image_tar(
                "btwaf-mysql:latest", mysql_config
            ),
        },
    )
    return program, images


class ManifestTests(unittest.TestCase):
    def test_four_target_manifests_and_site_mapping(self) -> None:
        self.assertEqual(
            TARGET_ORDER,
            ("0waf", "safeline", "baota-aawaf", "nginx-modsecurity"),
        )
        self.assertEqual(
            SITE_TARGET_ORDER,
            ("0waf", "safeline", "aawaf", "modsecurity"),
        )
        self.assertEqual(
            TARGET_TO_SITE,
            {
                "0waf": "0waf",
                "safeline": "safeline",
                "baota-aawaf": "aawaf",
                "nginx-modsecurity": "modsecurity",
            },
        )
        items = list_targets()
        self.assertEqual([item["name"] for item in items], list(TARGET_ORDER))
        for target_id in TARGET_ORDER:
            manifest = load_manifest(target_id)
            self.assertEqual(manifest["name"], target_id)
            self.assertEqual(manifest["site_target"], TARGET_TO_SITE[target_id])
            self.assertTrue(manifest["product"])
            self.assertTrue((REPO_ROOT / "targets" / target_id / "README.md").is_file())
            self.assertEqual(get_adapter(target_id).target_id, target_id)
        self.assertEqual(get_adapter("0waf").site_target, "0waf")
        self.assertEqual(get_adapter("nginx-modsecurity").site_target, "modsecurity")
        with self.assertRaises(UsageError):
            get_adapter("unknown-target")

    def test_manifests_default_to_latest_and_do_not_hardcode_upstream_versions(self) -> None:
        zero = load_manifest("0waf")
        self.assertEqual(zero["version_resolution"]["default_ref"], "0waf/0waf:latest")
        self.assertTrue(zero["version_resolution"]["latest"])
        self.assertEqual(zero["image"]["override_env"], "WAF_BENCH_0WAF_IMAGE")

        safeline = load_manifest("safeline")
        self.assertEqual(
            safeline["version_resolution"]["compose_url"],
            "https://waf-ce.chaitin.cn/release/latest/compose.yaml",
        )
        self.assertEqual(safeline["version_resolution"]["defaults"]["image_tag"], "latest")

        aawaf = load_manifest("baota-aawaf")
        self.assertEqual(
            aawaf["version_resolution"]["defaults"]["cloudwaf_url"],
            "https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz",
        )
        self.assertEqual(
            aawaf["version_resolution"]["defaults"]["images_url"],
            "https://download.bt.cn/cloudwaf/package/btwaf_mysql_openresty-latest.tar.gz",
        )

        modsec = load_manifest("nginx-modsecurity")
        self.assertEqual(
            modsec["version_resolution"]["default_ref"],
            "owasp/modsecurity-crs:nginx",
        )
        self.assertTrue(modsec["version_resolution"]["rolling"])

        banned = (
            "9.4." + "7",
            "4.25." + "2",
            "p" + "7." + "8",
            "v" + "7." + "8",
            "7." + "8",
        )
        for path in [
            *(REPO_ROOT / "targets").rglob("target.json"),
            *(REPO_ROOT / "harness" / "adapters").glob("*.py"),
        ]:
            text = path.read_text(encoding="utf-8").lower()
            for literal in banned:
                self.assertNotIn(literal, text, f"{literal} hardcoded in {path}")


class ZeroWafAdapterTests(unittest.TestCase):
    def test_resolve_latest_image_probe_rules_and_digest_fallback(self) -> None:
        calls: list[tuple[object, ...]] = []

        def ensure(ref, *, pull=True, refresh=False, offline=False):
            calls.append((ref, pull, refresh, offline))
            return fake_image(
                ref,
                image_id=SHA_1,
                digest=None,
                env=("NGINX_VERSION=1.2.3-test",),
            )

        probe_output = "\n".join(
            [
                "BEGIN /app/version",
                "0.1.0-test",
                "END /app/version",
                "BEGIN /usr/share/libwaf/contract.json",
                json.dumps(
                    {
                        "0waf_version": "0.1.0-test",
                        "libwaf_version": "0.2.0-test",
                        "nginx_version": "1.2.3-test",
                    }
                ),
                "END /usr/share/libwaf/contract.json",
                "NGINX_BEGIN",
                "nginx version: nginx/1.2.3-test",
                "NGINX_END",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            rules = tmp_path / "rules.json"
            rules.write_text(
                json.dumps(
                    {
                        "ruleset_version": "rules-1",
                        "rules": [{"id": "test.rule"}],
                    }
                ),
                encoding="utf-8",
            )
            opts = options_for(
                tmp_path,
                rules_path=rules,
                rules_source="unit-test-rules",
            )
            with mock.patch.object(
                docker_utils, "ensure_image", side_effect=ensure
            ), mock.patch.object(
                docker_utils, "probe_image", return_value=probe_output
            ):
                resolution = ZeroWafAdapter().resolve(opts)
            rules_sha = hashlib.sha256(rules.read_bytes()).hexdigest()
        self.assertEqual(calls, [("0waf/0waf:latest", True, True, False)])
        self.assertEqual(resolution["version"], "0.1.0-test")
        self.assertEqual(resolution["digest"], SHA_1)
        self.assertEqual(resolution["digest_kind"], "image_id")
        self.assertEqual(resolution["resident"]["version"], "1.2.3-test")
        self.assertEqual(resolution["resident"]["libwaf_version"], "0.2.0-test")
        self.assertEqual(resolution["rules"]["source"], "unit-test-rules")
        self.assertEqual(resolution["rules"]["version"], "rules-1")
        self.assertEqual(resolution["rules"]["count"], 1)
        self.assertEqual(
            resolution["rules"]["sha256"],
            rules_sha,
        )
        self.assertEqual(resolution["missing_evidence"], [])

    def test_resolve_pinned_override_offline_and_missing_version(self) -> None:
        calls: list[tuple[object, ...]] = []

        def ensure(ref, *, pull=True, refresh=False, offline=False):
            calls.append((ref, pull, refresh, offline))
            return fake_image(ref, image_id=SHA_1, digest=None)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            opts = options_for(
                tmp_path,
                env={"WAF_BENCH_0WAF_IMAGE": "0waf/0waf:9.9.9-test"},
                offline=True,
            )
            with mock.patch.object(
                docker_utils, "ensure_image", side_effect=ensure
            ), mock.patch.object(docker_utils, "probe_image", return_value=""):
                pinned = ZeroWafAdapter().resolve(opts)
            self.assertEqual(calls[-1], ("0waf/0waf:9.9.9-test", True, False, True))
            self.assertEqual(pinned["version"], "9.9.9-test")
            self.assertTrue(
                any("rules" in item for item in pinned["missing_evidence"])
            )
            self.assertIn("tag:9.9.9-test", pinned["version_evidence"])

            floating_opts = options_for(
                tmp_path,
                env={},
                offline=False,
            )
            with mock.patch.object(
                docker_utils, "ensure_image", side_effect=ensure
            ), mock.patch.object(docker_utils, "probe_image", return_value=""):
                floating = ZeroWafAdapter().resolve(floating_opts)
            self.assertIsNone(floating["version"])
            self.assertIn("version", floating["missing_evidence"])
            self.assertEqual(floating["digest"], SHA_1)
            self.assertEqual(floating["digest_kind"], "image_id")

    def test_rules_without_version_use_content_addressed_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            rules = tmp_path / "rules.json"
            rules.write_text('{"rules": [{"id": "a"}]}', encoding="utf-8")
            opts = options_for(tmp_path, rules_path=rules)
            with mock.patch.object(
                docker_utils,
                "ensure_image",
                return_value=fake_image(
                    "0waf/0waf:latest", labels={"org.opencontainers.image.version": "0.1.0-test"}
                ),
            ), mock.patch.object(docker_utils, "probe_image", return_value=""):
                resolution = ZeroWafAdapter().resolve(opts)
            digest = hashlib.sha256(rules.read_bytes()).hexdigest()
            self.assertEqual(resolution["rules"]["version"], f"sha256:{digest}")
            self.assertTrue(resolution["rules"]["content_addressed_version"])

    def test_lifecycle_start_lock_stop_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack = tmp_path / "site.pack"
            pack.write_bytes(b"test-pack")
            opts = options_for(tmp_path, pack_path=pack)
            ensure = mock.patch.object(
                docker_utils,
                "ensure_image",
                return_value=fake_image(
                    "0waf/0waf:latest",
                    labels={"org.opencontainers.image.version": "0.1.0-test"},
                ),
            )
            probe = mock.patch.object(
                docker_utils,
                "probe_image",
                return_value="NGINX_BEGIN\nnginx version: nginx/1.2.3-test\nNGINX_END\n",
            )
            run_docker = mock.patch.object(
                docker_utils,
                "run_docker",
                return_value=completed(0, "container-id\n"),
            )
            running = mock.patch.object(
                docker_utils, "container_running", return_value=True
            )
            with ensure, probe, run_docker as run_mock, running:
                adapter = ZeroWafAdapter()
                adapter.prepare(opts)
                with self.assertRaises(PerfFailure) as raised:
                    adapter.start(options_for(tmp_path, pack_path=None))
                self.assertIn("--pack", str(raised.exception))

                started = adapter.start(
                    options_for(tmp_path, pack_path=pack)
                )
                self.assertEqual(started["state"], "running")
                self.assertEqual(len(started["runtime"]["containers"]), 1)
                with self.assertRaises(TargetBusyError):
                    ModSecurityAdapter().start(options_for(tmp_path))
                status = adapter.status(opts, check_runtime=False)
                self.assertTrue(status["is_active"])
                stopped = adapter.stop(opts)
                self.assertEqual(stopped["state"], "stopped")
                target_lock = TargetRunLock(opts.state_dir)
                self.assertIsNone(target_lock.read_owner())
                cleaned = adapter.cleanup(opts)
                self.assertEqual(cleaned["state"], "cleaned")
                self.assertFalse(opts.runtime_dir.exists())
                self.assertGreaterEqual(run_mock.call_count, 2)


class SafeLineAdapterTests(unittest.TestCase):
    def test_set_client_header_buffers_config_normalizes_directives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nginx.conf"
            path.write_text(
                "http {\n"
                "    client_header_buffer_size 1k;\n"
                "    large_client_header_buffers 4 32k;\n"
                "}\n",
                encoding="utf-8",
            )
            set_client_header_buffers_config(path)
            text = path.read_text(encoding="utf-8")
            self.assertIn("client_header_buffer_size 8k;", text)
            self.assertIn("large_client_header_buffers 4 64k;", text)
            self.assertNotIn("client_header_buffer_size 1k;", text)

    def test_set_client_body_buffer_size_config_replaces_directive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nginx.conf"
            path.write_text(
                "http {\n    client_body_buffer_size 128k;\n}\n",
                encoding="utf-8",
            )
            set_client_body_buffer_size_config(path)
            text = path.read_text(encoding="utf-8")
            self.assertIn("client_body_buffer_size 20m;", text)
            self.assertNotIn("client_body_buffer_size 128k;", text)

    def test_set_worker_processes_config_replaces_commented_directive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nginx.conf"
            path.write_text(
                "user nginx users;\n# worker_processes 4;\n"
                "events { worker_connections 131072; }\n",
                encoding="utf-8",
            )
            set_worker_processes_config(path, 8)
            text = path.read_text(encoding="utf-8")
            self.assertIn("worker_processes 8;", text)
            self.assertNotIn("# worker_processes 4;", text)

    COMPOSE = """\
services:
  postgres:
    image: ${POSTGRES_IMAGE:?POSTGRES_IMAGE required}
  mgt:
    image: ${IMAGE_PREFIX}/safeline-mgt${REGION}${ARCH_SUFFIX}${RELEASE}:${IMAGE_TAG:?image tag required}
  detect:
    image: ${IMAGE_PREFIX}/safeline-detector${REGION}${ARCH_SUFFIX}${RELEASE}:${IMAGE_TAG}
"""

    def _probe(self, ref: str, script: str, **kwargs: object) -> str:
        if "safeline-mgt" in ref:
            return "\n".join(
                [
                    "BEGIN /app/version",
                    "v1.2.3-test",
                    "END /app/version",
                    "BEGIN /app/build-metadata.json",
                    json.dumps(
                        {
                            "version": "v1.2.3-test",
                            "commit": "deadbeef",
                            "built_at": "2026-01-01T00:00:00Z",
                        }
                    ),
                    "END /app/build-metadata.json",
                ]
            )
        return ""

    def test_expand_compose_variables_and_parse_images(self) -> None:
        images = extract_compose_images(self.COMPOSE)
        self.assertEqual(len(images), 3)
        variables = {
            "IMAGE_PREFIX": "chaitin",
            "IMAGE_TAG": "latest",
            "POSTGRES_IMAGE": "chaitin/safeline-postgres:15.18",
            "REGION": "",
            "ARCH_SUFFIX": "",
            "RELEASE": "",
        }
        self.assertEqual(
            expand_compose_variables(images[0], variables),
            "chaitin/safeline-postgres:15.18",
        )
        self.assertEqual(
            expand_compose_variables(images[1], variables),
            "chaitin/safeline-mgt:latest",
        )
        with self.assertRaises(PerfFailure):
            expand_compose_variables(
                "${UNKNOWN_REQUIRED:?must be set}", variables
            )
        self.assertEqual(
            expand_compose_variables("${REGION:-fallback}", variables),
            "fallback",
        )
        with self.assertRaises(PerfFailure):
            expand_compose_variables(
                "${UNKNOWN_OPTIONAL:-fallback}", variables
            )

    def test_resolve_records_all_images_versions_digests_and_compose_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            compose = tmp_path / "compose.yaml"
            compose.write_text(self.COMPOSE, encoding="utf-8")
            calls: list[tuple[str, bool, bool]] = []
            digests = {
                "mgt": SHA_1,
                "detector": SHA_2,
                "postgres": SHA_3,
            }

            def ensure(ref, *, pull=True, refresh=False, offline=False):
                calls.append((ref, refresh, offline))
                if "safeline-mgt" in ref:
                    return fake_image(
                        ref,
                        image_id=SHA_1,
                        digest=SHA_1,
                        env=("NGINX_VERSION=1.30.99-test",),
                    )
                if "safeline-detector" in ref:
                    return fake_image(ref, image_id=SHA_2, digest=SHA_2)
                return fake_image(ref, image_id=SHA_3, digest=SHA_3)

            opts = options_for(tmp_path, compose_path=compose)
            opts.compose_sha256 = hashlib.sha256(compose.read_bytes()).hexdigest()
            with mock.patch.object(
                docker_utils, "ensure_image", side_effect=ensure
            ), mock.patch.object(
                docker_utils, "probe_image", side_effect=self._probe
            ):
                resolution = SafeLineAdapter().resolve(opts)
            compose_sha = hashlib.sha256(compose.read_bytes()).hexdigest()
        self.assertEqual(resolution["version"], "v1.2.3-test")
        self.assertEqual(resolution["digest"], digests["mgt"])
        self.assertEqual(resolution["resident"]["nginx_version"], "1.30.99-test")
        self.assertEqual(resolution["resident"]["commit"], "deadbeef")
        by_role = {item["role"]: item for item in resolution["images"]}
        self.assertEqual(set(by_role), {"mgt", "detector", "postgres"})
        self.assertEqual(by_role["mgt"]["version"], "v1.2.3-test")
        self.assertEqual(by_role["detector"]["version"], "v1.2.3-test")
        self.assertEqual(by_role["postgres"]["version"], "15.18")
        self.assertEqual(by_role["detector"]["digest"], digests["detector"])
        self.assertEqual(resolution["rules"]["version"], "v1.2.3-test")
        self.assertEqual(
            resolution["source"]["sha256"],
            compose_sha,
        )
        self.assertEqual(
            resolution["source"]["integrity"]["mode"], "pinned-sha256"
        )
        self.assertTrue(resolution["source"]["integrity"]["verified"])
        self.assertEqual(resolution["missing_evidence"], [])
        # Floating SafeLine images refresh, the pinned Postgres tag does not.
        refresh_by_ref = {ref: refresh for ref, refresh, _ in calls}
        self.assertTrue(refresh_by_ref["chaitin/safeline-mgt:latest"])
        self.assertTrue(refresh_by_ref["chaitin/safeline-detector:latest"])
        self.assertFalse(refresh_by_ref["chaitin/safeline-postgres:15.18"])

    def test_resolve_overrides_online_fetch_and_offline_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            opts = options_for(
                tmp_path,
                env={
                    "WAF_BENCH_SAFELINE_IMAGE_PREFIX": "mirror.example/safeline",
                    "WAF_BENCH_SAFELINE_IMAGE_TAG": "2.2.2-test",
                },
                trust_compose=True,
            )
            fetched = http_utils.FetchResult(
                data=self.COMPOSE.encode("utf-8"),
                url="https://example.org/compose.yaml",
                etag=None,
                last_modified=None,
            )
            refs: list[str] = []

            def ensure(ref, *, pull=True, refresh=False, offline=False):
                refs.append(ref)
                return fake_image(
                    ref,
                    labels={"org.opencontainers.image.version": "v2.2.2-test"}
                    if "safeline-mgt" in ref
                    else None,
                )

            with mock.patch.object(
                http_utils, "fetch_bytes", return_value=fetched
            ) as fetch, mock.patch.object(
                docker_utils, "ensure_image", side_effect=ensure
            ), mock.patch.object(
                docker_utils, "probe_image", side_effect=self._probe
            ):
                resolution = SafeLineAdapter().resolve(opts)
            fetch.assert_called_once()
            self.assertIn(
                "mirror.example/safeline/safeline-mgt:2.2.2-test", refs
            )
            self.assertIn(
                "mirror.example/safeline/safeline-detector:2.2.2-test", refs
            )
            self.assertEqual(resolution["source"]["kind"], "official-compose")
            self.assertTrue((tmp_path / "cache" / "compose.yaml").is_file())

            offline_opts = options_for(
                tmp_path,
                env={
                    "WAF_BENCH_SAFELINE_IMAGE_PREFIX": "mirror.example/safeline",
                    "WAF_BENCH_SAFELINE_IMAGE_TAG": "2.2.2-test",
                },
                offline=True,
                trust_compose=True,
            )
            with mock.patch.object(
                http_utils, "fetch_bytes", side_effect=AssertionError("network used")
            ), mock.patch.object(
                docker_utils, "ensure_image", side_effect=ensure
            ), mock.patch.object(
                docker_utils, "probe_image", side_effect=self._probe
            ):
                cached = SafeLineAdapter().resolve(offline_opts)
            self.assertEqual(cached["source"]["kind"], "cached-compose")
            self.assertEqual(cached["version"], "v1.2.3-test")

            with tempfile.TemporaryDirectory() as empty:
                missing_cache = options_for(
                    Path(empty), offline=True, trust_compose=True
                )
                with self.assertRaises(PerfSkip):
                    SafeLineAdapter().resolve(missing_cache)

    def test_lifecycle_compose_env_start_stop_and_lease(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            compose = tmp_path / "compose.yaml"
            compose.write_text(self.COMPOSE, encoding="utf-8")
            opts = options_for(
                tmp_path,
                compose_path=compose,
                trust_compose=True,
                extra={"mgt_port": 19443},
            )
            calls: list[list[object]] = []

            def run_docker(args, *, timeout=120.0):
                calls.append(list(args))
                if args[:2] == ["compose", "-f"] and "ps" in args:
                    return completed(0, "container-id-1\n")
                return completed(0)

            with mock.patch.object(
                docker_utils,
                "ensure_image",
                return_value=fake_image(
                    "chaitin/safeline-mgt:latest",
                    labels={"org.opencontainers.image.version": "v1.2.3-test"},
                    env=("NGINX_VERSION=1.30.99-test",),
                ),
            ), mock.patch.object(
                docker_utils, "probe_image", side_effect=self._probe
            ), mock.patch.object(
                docker_utils, "run_docker", side_effect=run_docker
            ):
                adapter = SafeLineAdapter()
                prepared = adapter.prepare(opts)
                artifacts = prepared["artifacts"]
                self.assertTrue(Path(artifacts["compose_path"]).is_file())
                self.assertTrue(Path(artifacts["env_path"]).is_file())
                self.assertEqual(
                    os.stat(artifacts["env_path"]).st_mode & 0o777, 0o600
                )
                self.assertTrue(
                    (Path(artifacts["safeline_dir"]) / "resources" / "mgt").is_dir()
                )
                started = adapter.start(opts)
                self.assertEqual(started["state"], "running")
                self.assertEqual(started["ports"]["management"], 19443)
                status = adapter.status(opts, check_runtime=True)
                self.assertTrue(status["is_active"])
                self.assertTrue(status["runtime"]["running"])
                with self.assertRaises(TargetBusyError):
                    ModSecurityAdapter().start(options_for(tmp_path))
                stopped = adapter.stop(opts)
                self.assertEqual(stopped["state"], "stopped")
                self.assertIsNone(TargetRunLock(opts.state_dir).read_owner())
                cleaned = adapter.cleanup(opts)
                self.assertTrue(cleaned["cleanup"]["runtime_removed"])
                self.assertFalse(opts.runtime_dir.exists())
            self.assertTrue(
                any("up" in call and "-d" in call for call in calls), calls
            )
            self.assertTrue(
                any("down" in call and "--remove-orphans" in call for call in calls),
                calls,
            )

    def test_host_secret_env_never_reaches_expansion_errors_or_resolution(self) -> None:
        secret = "ghp_SUPER_SECRET_TOKEN_1234567890"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_compose = tmp_path / "bad.yaml"
            bad_compose.write_text(
                "services:\n  mgt:\n    image: ${GITHUB_TOKEN}\n",
                encoding="utf-8",
            )
            opts = options_for(
                tmp_path,
                env={"GITHUB_TOKEN": secret},
                compose_path=bad_compose,
                trust_compose=True,
            )
            with mock.patch.object(
                docker_utils,
                "ensure_image",
                side_effect=AssertionError("docker must not run"),
            ):
                with self.assertRaises(PerfFailure) as raised:
                    SafeLineAdapter().resolve(opts)
            self.assertIn("GITHUB_TOKEN", str(raised.exception))
            self.assertNotIn(secret, str(raised.exception))
            with self.assertRaises(PerfFailure) as direct:
                expand_compose_variables(
                    "${GITHUB_TOKEN}", {"GITHUB_TOKEN": secret}
                )
            self.assertNotIn(secret, str(direct.exception))
            with self.assertRaises(PerfFailure) as defaulted:
                expand_compose_variables(
                    "chaitin/${GITHUB_TOKEN:-safeline-mgt:latest}",
                    {"GITHUB_TOKEN": secret},
                )
            self.assertNotIn(secret, str(defaulted.exception))

            secret_image = tmp_path / "secret-image.yaml"
            secret_image.write_text(
                "services:\n  mgt:\n    image: ${POSTGRES_PASSWORD}\n",
                encoding="utf-8",
            )
            opts2 = options_for(
                tmp_path,
                compose_path=secret_image,
                trust_compose=True,
            )
            with mock.patch.object(
                docker_utils,
                "ensure_image",
                side_effect=AssertionError("docker must not run"),
            ):
                with self.assertRaises(PerfFailure) as raised2:
                    SafeLineAdapter().resolve(opts2)
            self.assertIn("not allowed", str(raised2.exception))

            compose = tmp_path / "compose.yaml"
            compose.write_text(self.COMPOSE, encoding="utf-8")

            def ensure(ref, *, pull=True, refresh=False, offline=False):
                return fake_image(
                    ref,
                    labels={
                        "org.opencontainers.image.version": "v1.2.3-test"
                    }
                    if "safeline-mgt" in ref
                    else None,
                )

            opts3 = options_for(
                tmp_path,
                env={
                    "GITHUB_TOKEN": secret,
                    "IMAGE_PREFIX": "host-env-must-be-ignored",
                    "IMAGE_TAG": "host-env-tag",
                    "POSTGRES_PASSWORD": secret,
                },
                compose_path=compose,
                trust_compose=True,
            )
            with mock.patch.object(
                docker_utils, "ensure_image", side_effect=ensure
            ), mock.patch.object(
                docker_utils, "probe_image", side_effect=self._probe
            ):
                resolution = SafeLineAdapter().resolve(opts3)
            self.assertNotIn(secret, json.dumps(resolution))
            refs = [item["ref"] for item in resolution["images"]]
            self.assertIn("chaitin/safeline-mgt:latest", refs)
            self.assertFalse(
                any("host-env" in ref for ref in refs), refs
            )

    def test_official_optional_compose_variables_are_allowed(self) -> None:
        variables = {
            "MGT_PROXY": "",
            "RIVER_WIRE_V2": "off",
            "RIVER_SELFCHECK": "audit",
            "RIVER_CN_CAPABILITY_GATE": "off",
            "RIVER_HEARTBEAT_EVIDENCE": "off",
            "DETECTOR_MGMT_AUTH": "on",
            "DETECTOR_UPDATE_VERIFY": "on",
            "DETECTOR_UPDATE_PUBLIC_KEY": "",
            "ENTITLEMENT_CONSUMER_VERIFY": "off",
        }
        expression = (
            "${MGT_PROXY}|${RIVER_WIRE_V2:-off}|${RIVER_SELFCHECK:-audit}|"
            "${RIVER_CN_CAPABILITY_GATE:-off}|"
            "${RIVER_HEARTBEAT_EVIDENCE:-off}|${DETECTOR_MGMT_AUTH:-on}|"
            "${DETECTOR_UPDATE_VERIFY:-on}|${DETECTOR_UPDATE_PUBLIC_KEY:-}|"
            "${ENTITLEMENT_CONSUMER_VERIFY:-off}"
        )
        self.assertEqual(
            expand_compose_variables(expression, variables),
            "|off|audit|off|off|on|on||off",
        )

    def test_compose_url_and_image_references_are_redacted(self) -> None:
        secret = "URLSECRET1234567890"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            compose = tmp_path / "compose.yaml"
            compose.write_text(self.COMPOSE, encoding="utf-8")
            url = f"https://example.org/compose.yaml?token={secret}"
            opts = options_for(
                tmp_path,
                compose_url=url,
                trust_compose=True,
            )
            fetched = http_utils.FetchResult(
                data=compose.read_bytes(),
                url=url,
                etag=None,
                last_modified=None,
            )

            def ensure(ref, *, pull=True, refresh=False, offline=False):
                return fake_image(
                    ref,
                    labels={
                        "org.opencontainers.image.version": "v1.2.3-test"
                    }
                    if "safeline-mgt" in ref
                    else None,
                )

            with mock.patch.object(
                http_utils, "fetch_bytes", return_value=fetched
            ), mock.patch.object(
                docker_utils, "ensure_image", side_effect=ensure
            ), mock.patch.object(
                docker_utils, "probe_image", side_effect=self._probe
            ):
                resolution = SafeLineAdapter().resolve(opts)
            self.assertNotIn(secret, json.dumps(resolution))
            self.assertEqual(
                resolution["source"]["url"], http_utils.redact_url(url)
            )
            self.assertIn("[redacted]", resolution["source"]["url"])

            bad_image = f"https://user:{secret}@example.org/app:tag"
            bad_opts = options_for(
                tmp_path,
                compose_path=compose,
                trust_compose=True,
                image=bad_image,
            )
            with mock.patch.object(
                docker_utils,
                "ensure_image",
                side_effect=AssertionError("docker must not run"),
            ):
                with self.assertRaises(PerfFailure) as raised:
                    SafeLineAdapter().resolve(bad_opts)
            self.assertNotIn(secret, str(raised.exception))
            self.assertEqual(
                http_utils.redact_url(
                    f"https://user:{secret}@example.org/x?token={secret}#f{secret}"
                ),
                "https://***@example.org/x?[redacted]#[redacted]",
            )
            self.assertEqual(
                docker_utils.redact_image_reference(bad_image),
                "https://***@example.org/[redacted]",
            )
            self.assertEqual(
                docker_utils.redact_image_reference(
                    f"user:{secret}@registry.example/app:1"
                ),
                "***@registry.example/app:1",
            )

    def test_compose_integrity_requires_pin_or_explicit_trust(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            compose = tmp_path / "compose.yaml"
            compose.write_text(self.COMPOSE, encoding="utf-8")
            digest = hashlib.sha256(compose.read_bytes()).hexdigest()

            def ensure(ref, *, pull=True, refresh=False, offline=False):
                return fake_image(
                    ref,
                    labels={
                        "org.opencontainers.image.version": "v1.2.3-test"
                    }
                    if "safeline-mgt" in ref
                    else None,
                )

            def mocks():
                return (
                    mock.patch.object(docker_utils, "ensure_image", side_effect=ensure),
                    mock.patch.object(docker_utils, "probe_image", side_effect=self._probe),
                )

            with mock.patch.object(
                docker_utils,
                "ensure_image",
                side_effect=AssertionError("docker must not run"),
            ):
                with self.assertRaises(PerfFailure) as unpinned:
                    SafeLineAdapter().resolve(
                        options_for(tmp_path, compose_path=compose)
                    )
            self.assertIn("not pinned", str(unpinned.exception))

            with mock.patch.object(
                docker_utils,
                "ensure_image",
                side_effect=AssertionError("docker must not run"),
            ):
                with self.assertRaises(PerfFailure) as mismatch:
                    SafeLineAdapter().resolve(
                        options_for(
                            tmp_path,
                            compose_path=compose,
                            compose_sha256="0" * 64,
                        )
                    )
            self.assertIn("SHA-256 mismatch", str(mismatch.exception))

            m_ensure, m_probe = mocks()
            with m_ensure, m_probe:
                pinned = SafeLineAdapter().resolve(
                    options_for(
                        tmp_path,
                        compose_path=compose,
                        compose_sha256=digest,
                    )
                )
            self.assertEqual(
                pinned["source"]["integrity"]["mode"], "pinned-sha256"
            )
            self.assertTrue(pinned["source"]["integrity"]["verified"])

            m_ensure, m_probe = mocks()
            with m_ensure, m_probe:
                trusted = SafeLineAdapter().resolve(
                    options_for(
                        tmp_path,
                        compose_path=compose,
                        env={"WAF_BENCH_SAFELINE_TRUST_COMPOSE": "1"},
                    )
                )
            self.assertEqual(
                trusted["source"]["integrity"]["mode"], "explicit-trust"
            )
            self.assertFalse(trusted["source"]["integrity"]["verified"])

            with mock.patch.object(
                http_utils,
                "fetch_bytes",
                side_effect=AssertionError("network must not run"),
            ):
                with self.assertRaises(PerfFailure) as online_unpinned:
                    SafeLineAdapter().resolve(options_for(tmp_path))
            self.assertIn("not pinned", str(online_unpinned.exception))

    def test_cached_compose_integrity_is_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cache = tmp_path / "cache"
            cache.mkdir(parents=True)
            (cache / "compose.yaml").write_text(self.COMPOSE, encoding="utf-8")
            (cache / "compose.meta.json").write_text(
                json.dumps({"sha256": "0" * 64}),
                encoding="utf-8",
            )
            with mock.patch.object(
                docker_utils,
                "ensure_image",
                side_effect=AssertionError("docker must not run"),
            ):
                with self.assertRaises(PerfFailure) as raised:
                    SafeLineAdapter().resolve(
                        options_for(tmp_path, offline=True, trust_compose=True)
                    )
            self.assertIn("recorded SHA-256", str(raised.exception))

    def test_http_scheme_redirect_and_redaction_policy(self) -> None:
        for bad in (
            "file:///etc/passwd",
            "http://example.org/compose.yaml",
            "https://user:pass@example.org/compose.yaml",
            "ftp://example.org/compose.yaml",
            "https://example.org/with space",
        ):
            with self.subTest(url=bad), self.assertRaises(PerfFailure):
                http_utils.validate_https_url(bad)
        with self.assertRaises(PerfFailure):
            http_utils.fetch_bytes("file:///etc/passwd")
        self.assertEqual(
            http_utils.validate_redirect_target(
                "https://waf-ce.chaitin.cn/release/latest/compose.yaml",
                "https://download.chaitin.cn/compose.yaml",
                allowed_hosts={"waf-ce.chaitin.cn"},
                allowed_suffixes=("chaitin.cn",),
            ),
            "https://download.chaitin.cn/compose.yaml",
        )
        for target in (
            "http://waf-ce.chaitin.cn/compose.yaml",
            "file:///etc/passwd",
            "https://evil.example/compose.yaml",
            "https://user:pass@waf-ce.chaitin.cn/compose.yaml",
        ):
            with self.subTest(target=target), self.assertRaises(PerfFailure):
                http_utils.validate_redirect_target(
                    "https://waf-ce.chaitin.cn/release/latest/compose.yaml",
                    target,
                    allowed_hosts={"waf-ce.chaitin.cn"},
                    allowed_suffixes=("chaitin.cn",),
                )
        handler = http_utils._SafeRedirectHandler(
            "https://example.org/a",
            allowed_hosts={"example.org"},
            max_redirects=1,
        )
        with mock.patch.object(
            urllib.request.HTTPRedirectHandler,
            "redirect_request",
            return_value=object(),
        ):
            handler.redirect_request(None, None, 302, "", {}, "https://example.org/b")
            with self.assertRaises(PerfFailure):
                handler.redirect_request(None, None, 302, "", {}, "https://example.org/c")
        with self.assertRaises(PerfFailure):
            http_utils._SafeRedirectHandler(
                "https://example.org/a", allowed_hosts={"example.org"}
            ).redirect_request(
                None, None, 302, "", {}, "https://evil.example/b"
            )

    def test_compose_policy_rejects_escape_configs_and_accepts_safe_compose(self) -> None:
        safe = """\
version: "3"
services:
  mgt:
    image: ${IMAGE_PREFIX}/safeline-mgt:${IMAGE_TAG}
    network_mode: host
    privileged: false
    cap_add: [NET_BIND_SERVICE]
    security_opt: [no-new-privileges:true]
    volumes:
      - ${SAFELINE_DIR}/resources/mgt:/app/data
      - /etc/localtime:/etc/localtime:ro
      - safeline-data:/var/lib/data
    environment:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    healthcheck:
      test: ["CMD", "true"]
volumes:
  safeline-data:
networks:
  default:
    name: safeline_net
"""
        variables = {
            "SAFELINE_DIR": "/tmp/safe/safeline",
            "IMAGE_PREFIX": "chaitin",
            "IMAGE_TAG": "latest",
            "ARCH_SUFFIX": "",
            "REGION": "",
            "RELEASE": "",
            "POSTGRES_IMAGE": "chaitin/safeline-postgres:15.18",
            "MGT_PORT": "9443",
            "SUBNET_PREFIX": "172.22.222",
            "POSTGRES_PASSWORD": "<redacted>",
            "DETECTOR_MGMT_TOKEN": "<redacted>",
            "MGT_INTERNAL_TOKEN": "<redacted>",
            "MGT_LICENSE_INTEGRITY_KEY": "<redacted>",
            "DETECTOR_AES_KEY": "<redacted>",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            safeline_dir = root / "safeline"
            (safeline_dir / "resources" / "mgt").mkdir(parents=True)
            result = validate_compose_policy(
                safe,
                {**variables, "SAFELINE_DIR": str(safeline_dir)},
                safeline_dir=safeline_dir,
                compose_dir=root,
            )
            self.assertEqual(result["images"], ["chaitin/safeline-mgt:latest"])
            evil = safeline_dir / "resources" / "evil"
            evil.symlink_to("/etc")
            escaped = safe.replace(
                "${SAFELINE_DIR}/resources/mgt",
                "${SAFELINE_DIR}/resources/evil",
            )
            with self.assertRaises(PerfFailure):
                validate_compose_policy(
                    escaped,
                    {**variables, "SAFELINE_DIR": str(safeline_dir)},
                    safeline_dir=safeline_dir,
                    compose_dir=root,
                )

        base = "services:\n  mgt:\n    image: chaitin/safeline-mgt:latest\n"
        dangerous_snippets = [
            ("privileged", "    privileged: true\n"),
            ("privileged-var", "    privileged: ${MGT_PORT}\n"),
            ("cap-add", "    cap_add: [SYS_ADMIN]\n"),
            ("cap-all", "    cap_add: [ALL]\n"),
            ("devices", "    devices: [\"/dev/sda:/dev/sda\"]\n"),
            ("root-mount", "    volumes: [\"/:/host\"]\n"),
            ("etc-mount", "    volumes: [\"/etc:/host\"]\n"),
            (
                "docker-sock",
                "    volumes: [\"/var/run/docker.sock:/var/run/docker.sock\"]\n",
            ),
            ("relative-escape", "    volumes: [\"../etc:/host\"]\n"),
            (
                "rw-localtime",
                "    volumes: [\"/etc/localtime:/etc/localtime:rw\"]\n",
            ),
            (
                "rw-resolv",
                "    volumes: [\"/etc/resolv.conf:/etc/resolv.conf:rw\"]\n",
            ),
            ("seccomp", "    security_opt: [seccomp:unconfined]\n"),
            ("apparmor", "    security_opt: [apparmor:unconfined]\n"),
            ("pid", "    pid: host\n"),
            ("ipc", "    ipc: host\n"),
            ("network-container", "    network_mode: container:host\n"),
            ("build", "    build: .\n"),
            ("extends", "    extends: base\n"),
            ("env-file", "    env_file: /etc/shadow\n"),
            (
                "sysctls-host",
                "    network_mode: host\n    sysctls: [\"kernel.hostname=evil\"]\n",
            ),
            (
                "unknown-variable",
                "    environment: {TOKEN: ${GITHUB_TOKEN}}\n",
            ),
        ]
        for name, snippet in dangerous_snippets:
            with self.subTest(name=name):
                with self.assertRaises(PerfFailure):
                    validate_compose_policy(
                        base + snippet,
                        variables,
                        safeline_dir=Path("/tmp/safe/safeline"),
                        compose_dir=Path("/tmp/safe"),
                    )
        for bad in (
            (
                "include: [other.yaml]\n"
                "services:\n  mgt:\n    image: chaitin/safeline-mgt:latest\n"
            ),
            (
                "services:\n  mgt:\n    image: chaitin/safeline-mgt:latest\n"
                "volumes:\n  evil:\n    driver_opts:\n"
                "      o: bind\n      device: /\n"
            ),
            (
                "services:\n  mgt:\n    image: chaitin/safeline-mgt:latest\n"
                "    volumes: [\"evil:/data\"]\n"
                "volumes:\n  evil:\n    external: true\n"
            ),
            "services:\n  mgt:\n    image: ${GITHUB_TOKEN}\n",
        ):
            with self.assertRaises(PerfFailure):
                validate_compose_policy(
                    bad,
                    variables,
                    safeline_dir=Path("/tmp/safe/safeline"),
                    compose_dir=Path("/tmp/safe"),
                )

    def test_start_revalidates_compose_hash_and_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            compose = tmp_path / "compose.yaml"
            compose.write_text(self.COMPOSE, encoding="utf-8")
            opts = options_for(
                tmp_path,
                compose_path=compose,
                trust_compose=True,
            )
            calls: list[list[object]] = []

            def run_docker(args, *, timeout=120.0):
                calls.append(list(args))
                if args[:2] == ["compose", "-f"] and "ps" in args:
                    return completed(0, "container-id-1\n")
                return completed(0)

            with mock.patch.object(
                docker_utils,
                "ensure_image",
                return_value=fake_image(
                    "chaitin/safeline-mgt:latest",
                    labels={"org.opencontainers.image.version": "v1.2.3-test"},
                ),
            ), mock.patch.object(
                docker_utils, "probe_image", side_effect=self._probe
            ), mock.patch.object(
                docker_utils, "run_docker", side_effect=run_docker
            ):
                adapter = SafeLineAdapter()
                adapter.prepare(opts)
                runtime_compose = tmp_path / "runtime" / "compose.yaml"
                self.assertTrue(runtime_compose.is_file())
                tampered = compose.read_text(encoding="utf-8").replace(
                    "  mgt:\n",
                    "  mgt:\n    privileged: true\n",
                )
                runtime_compose.write_text(tampered, encoding="utf-8")
                with self.assertRaises(PerfFailure) as changed:
                    adapter.start(opts)
                self.assertIn("changed on disk", str(changed.exception))
                self.assertFalse(
                    any("up" in call and "-d" in call for call in calls)
                )

                state_path = tmp_path / "state" / "safeline.json"
                state = json.loads(state_path.read_text(encoding="utf-8"))
                state["artifacts"]["compose_sha256"] = hashlib.sha256(
                    runtime_compose.read_bytes()
                ).hexdigest()
                state_path.write_text(json.dumps(state), encoding="utf-8")
                with self.assertRaises(PerfFailure) as policy_error:
                    adapter._start(opts, state)
                self.assertIn("privileged", str(policy_error.exception))
                self.assertFalse(
                    any("up" in call and "-d" in call for call in calls)
                )

    def test_compose_subprocess_env_strips_host_secrets(self) -> None:
        env = docker_utils.compose_subprocess_env(
            {
                "PATH": "/usr/bin",
                "HOME": "/home/tester",
                "DOCKER_HOST": "unix:///var/run/docker.sock",
                "GITHUB_TOKEN": "secret-token",
                "COMPOSE_FILE": "/tmp/evil.yaml",
                "COMPOSE_PROJECT_NAME": "evil",
            }
        )
        self.assertEqual(env.get("PATH"), "/usr/bin")
        self.assertEqual(env.get("DOCKER_HOST"), "unix:///var/run/docker.sock")
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("COMPOSE_FILE", env)
        self.assertNotIn("COMPOSE_PROJECT_NAME", env)

        captured: dict[str, object] = {}

        def fake_run_command(args, *, timeout=None, env=None):
            captured["env"] = env
            return completed(0)

        with mock.patch.object(
            docker_utils,
            "run_command",
            side_effect=fake_run_command,
        ), mock.patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "secret-token",
                "COMPOSE_FILE": "/tmp/evil.yaml",
                "PATH": "/usr/bin",
            },
            clear=False,
        ):
            docker_utils.run_docker(
                ["compose", "-f", "compose.yaml", "up", "-d"],
                timeout=1,
            )
        compose_env = captured["env"]
        self.assertIsInstance(compose_env, dict)
        self.assertNotIn("GITHUB_TOKEN", compose_env)
        self.assertNotIn("COMPOSE_FILE", compose_env)
        self.assertEqual(compose_env.get("PATH"), "/usr/bin")


class SafeLineHardeningTests(unittest.TestCase):
    COMPOSE = SafeLineAdapterTests.COMPOSE

    @staticmethod
    def _probe(ref: str, script: str, **kwargs: object) -> str:
        if "safeline-mgt" in ref:
            return "\n".join(
                [
                    "BEGIN /app/version",
                    "v1.2.3-test",
                    "END /app/version",
                ]
            )
        return ""

    @staticmethod
    def _ensure(ref: str, *, pull: bool = True, refresh: bool = False, offline: bool = False):
        return fake_image(
            ref,
            labels={"org.opencontainers.image.version": "v1.2.3-test"}
            if "safeline-mgt" in ref
            else None,
        )

    def _prepare(self, tmp_path: Path, *, env: dict[str, str] | None = None):
        compose = tmp_path / "compose.yaml"
        compose.write_text(self.COMPOSE, encoding="utf-8")
        opts = options_for(
            tmp_path,
            env=env or {},
            compose_path=compose,
            trust_compose=True,
        )
        with mock.patch.object(
            docker_utils, "ensure_image", side_effect=self._ensure
        ), mock.patch.object(
            docker_utils, "probe_image", side_effect=self._probe
        ):
            adapter = SafeLineAdapter()
            state = adapter.prepare(opts)
        return adapter, opts, state

    def test_env_file_validation_and_compose_quoting(self) -> None:
        values = {
            "SAFELINE_DIR": "/tmp/dir with space",
            "IMAGE_PREFIX": "chaitin",
            "REGION": "",
            "RELEASE": "quoted # value",
            "ARCH_SUFFIX": "has'quote$dollar\\slash",
            "SUBNET_PREFIX": "both'and\"quote$",
        }
        rendered = render_env_file(values)
        self.assertTrue(rendered.endswith("\n"))
        self.assertEqual(_parse_env_file(rendered), values)
        for bad in ("a\nb", "a\rb", "a\x00b", "a\x1fb", "a\x7fb", "a\tb"):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(PerfFailure):
                    render_env_file({"IMAGE_TAG": bad})
        with self.assertRaises(PerfFailure):
            _parse_env_file("IMAGE_TAG=v1\r\n")
        with self.assertRaises(PerfFailure):
            _parse_env_file("IMAGE_TAG='unterminated\n")
        with self.assertRaises(PerfFailure):
            _parse_env_file("IMAGE_TAG=v1\nIMAGE_TAG=v2\n")
        with self.assertRaises(PerfFailure):
            _parse_env_file("BAD KEY=v1\n")

    def test_prepare_rejects_env_controls_and_atomically_creates_0600_files(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with self.assertRaises(PerfFailure) as raised:
                self._prepare(
                    tmp_path,
                    env={
                        "WAF_BENCH_SAFELINE_SUBNET_PREFIX": "172.22.222\nEVIL=1"
                    },
                )
            self.assertIn("control", str(raised.exception))
            self.assertFalse((tmp_path / "runtime" / ".env").exists())

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            chmod_paths: list[Path] = []
            real_chmod = os.chmod

            def tracking_chmod(path: object, mode: int) -> None:
                chmod_paths.append(Path(path))
                real_chmod(path, mode)

            with mock.patch.object(os, "chmod", side_effect=tracking_chmod):
                _, _, state = self._prepare(tmp_path)
            artifacts = state["artifacts"]
            env_path = Path(artifacts["env_path"])
            compose_path = Path(artifacts["compose_path"])
            self.assertEqual(os.stat(env_path).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(compose_path).st_mode & 0o777, 0o600)
            self.assertNotIn(env_path, chmod_paths)
            self.assertFalse(
                any(
                    path.name.startswith(".env.") and path.name.endswith(".tmp")
                    for path in env_path.parent.iterdir()
                )
            )
            self.assertEqual(read_env_file_nofollow(env_path)["SAFELINE_DIR"], artifacts["safeline_dir"])

    def test_load_compose_uses_unpredictable_temp_and_rejects_symlink_cache(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            adapter = SafeLineAdapter()
            opts = options_for(
                tmp_path,
                compose_url="https://waf-ce.chaitin.cn/release/latest/compose.yaml",
                trust_compose=True,
            )
            cache = tmp_path / "cache"
            cache.mkdir()
            victim = tmp_path / "victim.txt"
            victim.write_text("keep", encoding="utf-8")
            predictable = cache / f".compose.{os.getpid()}.tmp"
            predictable.symlink_to(victim)
            fetched = http_utils.FetchResult(
                data=self.COMPOSE.encode("utf-8"),
                url=opts.compose_url,
                etag=None,
                last_modified=None,
            )
            with mock.patch.object(
                http_utils, "fetch_bytes", return_value=fetched
            ):
                data, _, _ = adapter._load_compose(opts, adapter.manifest())
            self.assertEqual(data, fetched.data)
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")
            self.assertTrue(predictable.is_symlink())
            cache_file = cache / "compose.yaml"
            self.assertEqual(cache_file.read_bytes(), fetched.data)
            self.assertEqual(os.stat(cache_file).st_mode & 0o777, 0o600)

            outside = tmp_path / "outside.yaml"
            outside.write_bytes(fetched.data)
            cache_file.unlink()
            cache_file.symlink_to(outside)
            offline_opts = options_for(
                tmp_path, offline=True, trust_compose=True
            )
            with self.assertRaises(PerfFailure) as raised:
                adapter._load_compose(offline_opts, adapter.manifest())
            self.assertIn("symlink", str(raised.exception))

    def test_start_rejects_safeline_dir_escape_and_env_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            adapter, opts, state = self._prepare(tmp_path)
            safeline_dir = Path(state["artifacts"]["safeline_dir"])
            outside = tmp_path / "outside-safeline"
            shutil.move(str(safeline_dir), str(outside))
            safeline_dir.symlink_to(outside)
            with mock.patch.object(
                docker_utils,
                "run_docker",
                side_effect=AssertionError("docker must not run"),
            ):
                with self.assertRaises(PerfFailure) as raised:
                    adapter._start(opts, state)
            self.assertIn("SAFELINE_DIR", str(raised.exception))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            adapter, opts, state = self._prepare(tmp_path)
            env_path = Path(state["artifacts"]["env_path"])
            original = env_path.read_text(encoding="utf-8")
            outside = tmp_path / "outside"
            outside.mkdir()
            env_path.write_text(
                original.replace(
                    f"SAFELINE_DIR={state['artifacts']['safeline_dir']}",
                    f"SAFELINE_DIR={outside}",
                ),
                encoding="utf-8",
            )
            with mock.patch.object(
                docker_utils,
                "run_docker",
                side_effect=AssertionError("docker must not run"),
            ):
                with self.assertRaises(PerfFailure) as raised:
                    adapter._start(opts, state)
            self.assertIn("does not match", str(raised.exception))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            adapter, opts, state = self._prepare(tmp_path)
            env_path = Path(state["artifacts"]["env_path"])
            lines = env_path.read_text(encoding="utf-8").splitlines()
            tampered = [
                "IMAGE_TAG=latest\r\nEVIL=1"
                if line.startswith("IMAGE_TAG=")
                else line
                for line in lines
            ]
            env_path.write_text("\n".join(tampered) + "\n", encoding="utf-8")
            with mock.patch.object(
                docker_utils,
                "run_docker",
                side_effect=AssertionError("docker must not run"),
            ):
                with self.assertRaises(PerfFailure) as raised:
                    adapter._start(opts, state)
            self.assertIn("control", str(raised.exception))


class SafeLineConsoleTlsTests(unittest.TestCase):
    def test_console_client_defaults_to_verified_loopback_without_proxies(
        self,
    ) -> None:
        with self.assertRaises(PerfFailure):
            _ConsoleClient("https://example.org:9443")
        with self.assertRaises(PerfFailure):
            _ConsoleClient("http://127.0.0.1:9443")
        with self.assertRaises(PerfFailure):
            _ConsoleClient("https://user:pass@127.0.0.1:9443")
        client = _ConsoleClient("https://127.0.0.1:9443")
        self.assertTrue(client._context.check_hostname)
        self.assertEqual(client._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertIsNone(client._pin)
        self.assertFalse(
            any(
                isinstance(handler, urllib.request.ProxyHandler)
                for handler in client.opener.handlers
            )
        )
        with mock.patch.dict(
            os.environ,
            {
                "HTTP_PROXY": "http://proxy.invalid:8080",
                "HTTPS_PROXY": "http://proxy.invalid:8080",
            },
        ):
            proxied = _ConsoleClient("https://127.0.0.1:9443")
        self.assertFalse(
            any(
                isinstance(handler, urllib.request.ProxyHandler)
                for handler in proxied.opener.handlers
            )
        )

    def test_console_client_pin_insecure_and_fingerprint_check(self) -> None:
        pin = "a" * 64
        client = _ConsoleClient(
            "https://127.0.0.1:9443", cert_sha256="sha256:" + pin
        )
        self.assertEqual(client._pin, pin)
        self.assertEqual(client._context.verify_mode, ssl.CERT_NONE)
        self.assertFalse(client._context.check_hostname)
        self.assertTrue(
            any(
                isinstance(handler, safeline_module._PinnedHTTPSHandler)
                for handler in client.opener.handlers
            )
        )
        with self.assertRaises(PerfFailure):
            _ConsoleClient("https://127.0.0.1:9443", cert_sha256="not-hex")
        with self.assertRaises(PerfFailure):
            _ConsoleClient(
                "https://127.0.0.1:9443",
                ca_file="/nonexistent/safeline-ca.pem",
            )
        insecure = _ConsoleClient("https://[::1]:9443", allow_insecure=True)
        self.assertEqual(insecure._context.verify_mode, ssl.CERT_NONE)
        options = options_for(
            Path("."),
            env={"WAF_BENCH_SAFELINE_TLS_CERT_SHA256": pin},
        )
        env_client = _console_client_from_options(options, 9443)
        self.assertEqual(env_client._pin, pin)

        class FakeSock:
            def __init__(self, der: bytes) -> None:
                self.der = der

            def getpeercert(self, binary_form: bool = False) -> bytes | dict[str, object]:
                return self.der if binary_form else {}

            def close(self) -> None:
                return None

        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        def fake_connect(connection: http.client.HTTPSConnection) -> None:
            connection.sock = FakeSock(b"cert-der")  # type: ignore[assignment]

        mismatch = _PinnedHTTPSConnection(
            "127.0.0.1",
            9443,
            context=context,
            expected_sha256="0" * 64,
        )
        with mock.patch.object(
            http.client.HTTPSConnection, "connect", fake_connect
        ):
            with self.assertRaises(ssl.SSLError):
                mismatch.connect()
        matching = _PinnedHTTPSConnection(
            "127.0.0.1",
            9443,
            context=context,
            expected_sha256=hashlib.sha256(b"cert-der").hexdigest(),
        )
        with mock.patch.object(
            http.client.HTTPSConnection, "connect", fake_connect
        ):
            matching.connect()
        self.assertIsNotNone(matching.sock)
        matching.close()


class NetTlsTests(unittest.TestCase):
    def test_https_connection_uses_verified_default_context_and_hostname(
        self,
    ) -> None:
        fake_raw = mock.Mock()
        wrapped = mock.Mock()
        wrapped.getpeercert.return_value = b"der"
        context = mock.Mock()
        context.wrap_socket.return_value = wrapped
        with mock.patch.object(
            net_utils.socket, "create_connection", return_value=fake_raw
        ) as create_connection, mock.patch.object(
            net_utils.ssl,
            "create_default_context",
            return_value=context,
        ) as make_context, mock.patch.object(
            net_utils.ssl,
            "_create_unverified_context",
            side_effect=AssertionError("unverified TLS context used"),
        ):
            conn, peer = net_utils._http_connection(
                "127.0.0.1",
                443,
                timeout=2.0,
                tls_server_name="console.example",
            )
        create_connection.assert_called_once_with(("127.0.0.1", 443), timeout=2.0)
        make_context.assert_called_once_with()
        context.wrap_socket.assert_called_once_with(
            fake_raw, server_hostname="console.example"
        )
        self.assertEqual(peer, b"der")
        self.assertIs(conn.sock, wrapped)


class AaWafAdapterTests(unittest.TestCase):
    def test_set_client_header_buffers_normalizes_nginx_conf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            program_dir = Path(tmp)
            conf_dir = program_dir / "nginx" / "conf"
            conf_dir.mkdir(parents=True)
            conf = conf_dir / "nginx.conf"
            conf.write_text(
                "http {\n"
                "    client_header_buffer_size 32k;\n"
                "    large_client_header_buffers 4 32k;\n"
                "}\n",
                encoding="utf-8",
            )
            set_client_header_buffers(program_dir)
            text = conf.read_text(encoding="utf-8")
            self.assertIn("client_header_buffer_size 8k;", text)
            self.assertIn("large_client_header_buffers 4 64k;", text)
            self.assertNotIn("client_header_buffer_size 32k;", text)

    def test_set_client_body_buffer_size_normalizes_nginx_conf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            program_dir = Path(tmp)
            conf_dir = program_dir / "nginx" / "conf"
            conf_dir.mkdir(parents=True)
            conf = conf_dir / "nginx.conf"
            conf.write_text(
                "http {\n    client_body_buffer_size 10240K;\n}\n",
                encoding="utf-8",
            )
            set_client_body_buffer_size(program_dir)
            text = conf.read_text(encoding="utf-8")
            self.assertIn("client_body_buffer_size 20m;", text)
            self.assertNotIn("client_body_buffer_size 10240K;", text)

    def test_set_worker_processes_pins_nginx_conf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            program_dir = Path(tmp)
            conf_dir = program_dir / "nginx" / "conf"
            conf_dir.mkdir(parents=True)
            conf = conf_dir / "nginx.conf"
            conf.write_text(
                "events { worker_connections 51200; }\n"
                "worker_processes auto;\n",
                encoding="utf-8",
            )
            set_worker_processes(program_dir, 8)
            text = conf.read_text(encoding="utf-8")
            self.assertIn("worker_processes 8;", text)
            self.assertNotIn("worker_processes auto;", text)

    def test_resolve_local_packages_reads_ver_and_image_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            program, images = make_aawaf_packages(tmp_path)
            opts = options_for(
                tmp_path,
                local_packages={"cloudwaf": program, "images": images},
            )
            resolution = AaWafAdapter().resolve(opts)
            program_sha = hashlib.sha256(program.read_bytes()).hexdigest()
            images_sha = hashlib.sha256(images.read_bytes()).hexdigest()
        self.assertEqual(resolution["version"], "7.9-test")
        self.assertEqual(resolution["resident"]["engine_version"], "5.4-test")
        self.assertEqual(
            resolution["digest"],
            "sha256:" + program_sha,
        )
        self.assertEqual(resolution["digest_kind"], "package_sha256")
        self.assertEqual(
            resolution["packages"]["cloudwaf"]["sha256"],
            program_sha,
        )
        self.assertEqual(
            resolution["packages"]["images"]["sha256"],
            images_sha,
        )
        self.assertEqual(resolution["version_file"]["path"], "console/.ver")
        self.assertEqual(resolution["rules"]["version"], "5.4-test")
        self.assertEqual(
            [item["repo_tags"] for item in resolution["images"]],
            [["btwaf-openresty:latest"], ["btwaf-mysql:latest"]],
        )
        for item in resolution["images"]:
            self.assertRegex(item["image_id"], r"^sha256:[a-f0-9]{64}$")
            self.assertEqual(item["digest"], item["image_id"])
            self.assertTrue(item["ref"])
        self.assertEqual(resolution["missing_evidence"], [])
        self.assertEqual(resolution["source"]["kind"], "local-package")

    def test_online_download_cache_and_offline_use(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            program_bytes_path, images_bytes_path = make_aawaf_packages(tmp_path)
            program_bytes = program_bytes_path.read_bytes()
            images_bytes = images_bytes_path.read_bytes()
            downloaded: list[str] = []

            def fake_download(url, destination, **kwargs):
                downloaded.append(url)
                destination = Path(destination)
                data = (
                    program_bytes
                    if "cloudwaf" in url
                    else images_bytes
                )
                destination.write_bytes(data)
                return {
                    "url": url,
                    "path": destination,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size_bytes": len(data),
                    "etag": None,
                    "last_modified": None,
                }

            opts = options_for(
                tmp_path,
                urls={
                    "cloudwaf": "https://example.org/cloudwaf-latest.tar.gz",
                    "images": "https://example.org/images-latest.tar.gz",
                },
            )
            with mock.patch.object(
                http_utils, "download_file", side_effect=fake_download
            ) as download_mock:
                resolution = AaWafAdapter().resolve(opts)
            self.assertEqual(download_mock.call_count, 2)
            self.assertEqual(
                downloaded,
                [
                    "https://example.org/cloudwaf-latest.tar.gz",
                    "https://example.org/images-latest.tar.gz",
                ],
            )
            self.assertEqual(resolution["source"]["kind"], "official-package")
            self.assertTrue(
                (tmp_path / "cache" / "packages" / "cloudwaf-latest.tar.gz").is_file()
            )

            offline_opts = options_for(
                tmp_path,
                urls={
                    "cloudwaf": "https://example.org/cloudwaf-latest.tar.gz",
                    "images": "https://example.org/images-latest.tar.gz",
                },
                offline=True,
            )
            with mock.patch.object(
                http_utils,
                "download_file",
                side_effect=AssertionError("network used"),
            ):
                cached = AaWafAdapter().resolve(offline_opts)
            self.assertEqual(cached["source"]["kind"], "cached-package")
            self.assertEqual(cached["version"], "7.9-test")

            with tempfile.TemporaryDirectory() as empty:
                with self.assertRaises(PerfSkip):
                    AaWafAdapter().resolve(options_for(Path(empty), offline=True))

    def test_prepare_extracts_program_and_nested_images(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            program, images = make_aawaf_packages(tmp_path)
            opts = options_for(
                tmp_path,
                local_packages={"cloudwaf": program, "images": images},
            )
            adapter = AaWafAdapter()
            state = adapter.prepare(opts)
            artifacts = state["artifacts"]
            program_dir = Path(artifacts["program_dir"])
            self.assertEqual(
                (program_dir / "console" / ".ver").read_text(encoding="utf-8").strip(),
                "7.9-test",
            )
            self.assertTrue((program_dir / "mysql" / "conf" / "conf.d" / "my.cnf").is_file())
            benchmark = artifacts["benchmark_profile"]
            self.assertEqual(
                benchmark["name"], "single-ip-blazehttp-profile"
            )
            self.assertFalse(benchmark["persistent_ip_ban"])
            config = json.loads(
                (
                    program_dir
                    / "nginx"
                    / "conf.d"
                    / "waf"
                    / "config"
                    / "config.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(config["black_status"], 403)
            self.assertFalse(config["cc"]["open"])
            self.assertEqual(config["cc"]["status"], 403)
            self.assertEqual(config["number_attacks"]["retry"], 100000000)
            self.assertEqual(config["file_upload"]["status"], 403)
            waf_conf = (program_dir / "nginx" / "conf.d" / "waf.conf").read_text(
                encoding="utf-8"
            )
            self.assertNotIn("init_worker_by_lua_file", waf_conf)
            self.assertIn("init_worker_by_lua_block", waf_conf)
            self.assertIn("_G.IpInfo.drop", waf_conf)
            self.assertIn('loadfile("/etc/nginx/waf/worker.lua")', waf_conf)
            nested = artifacts["nested_images"]
            self.assertEqual(len(nested), 2)
            for item in nested:
                self.assertTrue(Path(item["path"]).is_file())
                self.assertRegex(item["sha256"], r"^[a-f0-9]{64}$")

    def test_configure_benchmark_runtime_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            program_dir = Path(tmp)
            config_dir = (
                program_dir / "nginx" / "conf.d" / "waf" / "config"
            )
            config_dir.mkdir(parents=True)
            (config_dir / "config.json").write_text(
                json.dumps(
                    {
                        "black_status": 444,
                        "cc": {"open": True, "status": 444},
                        "number_attacks": {"retry": 10},
                        "file_upload": {"status": 444},
                    }
                ),
                encoding="utf-8",
            )
            waf_conf = program_dir / "nginx" / "conf.d" / "waf.conf"
            waf_conf.write_text(
                "init_by_lua_file /etc/nginx/waf/init.lua;\n"
                "init_worker_by_lua_file /etc/nginx/waf/worker.lua;\n"
                "access_by_lua_file /etc/nginx/waf/access.lua;\n",
                encoding="utf-8",
            )
            first = configure_benchmark_runtime(program_dir)
            second = configure_benchmark_runtime(program_dir)
            self.assertEqual(first, second)
            config = json.loads(
                (config_dir / "config.json").read_text(encoding="utf-8")
            )
            self.assertEqual(config["black_status"], 403)
            self.assertEqual(config["file_upload"]["status"], 403)
            text = waf_conf.read_text(encoding="utf-8")
            self.assertEqual(text.count("init_worker_by_lua_block"), 1)
            self.assertNotIn("init_worker_by_lua_file", text)

    def test_extraction_and_config_digest_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_program = tmp_path / "bad.tar.gz"
            make_gzip_tar(bad_program, {"../escape.txt": b"evil"})
            with self.assertRaises(PerfFailure):
                extract_program_archive(bad_program, tmp_path / "out")
            self.assertFalse((tmp_path / "escape.txt").exists())

            config_bytes = b'{"architecture":"amd64","os":"linux"}'
            wrong_hex = "0" * 64
            inner = io.BytesIO()
            with tarfile.open(fileobj=inner, mode="w") as archive:
                manifest = [
                    {
                        "Config": f"blobs/sha256/{wrong_hex}",
                        "RepoTags": ["btwaf-openresty:latest"],
                        "Layers": [],
                    }
                ]
                add_tar_file(
                    archive,
                    "manifest.json",
                    json.dumps(manifest).encode("utf-8"),
                )
                add_tar_file(archive, f"blobs/sha256/{wrong_hex}", config_bytes)
            images = tmp_path / "bad-images.tar.gz"
            make_gzip_tar(images, {"btwaf-openresty:latest.tar": inner.getvalue()})
            with self.assertRaises(PerfFailure) as raised:
                inspect_image_archive(images)
            self.assertIn("digest mismatch", str(raised.exception))

    def test_lifecycle_start_lock_stop_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            program, images = make_aawaf_packages(tmp_path)
            opts = options_for(
                tmp_path,
                local_packages={"cloudwaf": program, "images": images},
                target_port=18081,
                upstream_port=18082,
                ssl_port=18443,
                extra={"mysql_port": 33061},
            )
            run_calls: list[list[object]] = []

            def run_docker(args, *, timeout=120.0):
                run_calls.append(list(args))
                return completed(0)

            with mock.patch.object(
                docker_utils, "run_docker", side_effect=run_docker
            ), mock.patch.object(
                docker_utils, "container_running", return_value=True
            ):
                adapter = AaWafAdapter()
                adapter.prepare(opts)
                started = adapter.start(opts)
                self.assertEqual(started["state"], "running")
                self.assertEqual(len(started["runtime"]["containers"]), 2)
                self.assertEqual(started["ports"]["mysql"], 33061)
                self.assertTrue(
                    any(call and call[0] == "load" for call in run_calls),
                    run_calls,
                )
                with self.assertRaises(TargetBusyError):
                    ZeroWafAdapter().start(opts)
                status = adapter.status(opts, check_runtime=False)
                self.assertTrue(status["is_active"])
                stopped = adapter.stop(opts)
                self.assertEqual(stopped["state"], "stopped")
                self.assertIsNone(TargetRunLock(opts.state_dir).read_owner())
                cleaned = adapter.cleanup(opts)
                self.assertTrue(cleaned["cleanup"]["runtime_removed"])
                self.assertFalse(opts.runtime_dir.exists())


class AaWafArchiveLimitTests(unittest.TestCase):
    def test_program_archive_member_count_depth_type_and_size_limits(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            many = tmp_path / "many.tar.gz"
            make_gzip_tar(many, {"a": b"1", "b": b"2", "c": b"3"})
            with mock.patch.object(aawaf_module, "_MAX_ARCHIVE_MEMBERS", 2):
                with self.assertRaises(PerfFailure) as raised:
                    extract_program_archive(many, tmp_path / "out-many")
            self.assertIn("member count", str(raised.exception))

            deep = tmp_path / "deep.tar.gz"
            make_gzip_tar(deep, {"a/b/c/d/e": b"1"})
            with mock.patch.object(aawaf_module, "_MAX_ARCHIVE_DEPTH", 4):
                with self.assertRaises(PerfFailure) as raised:
                    extract_program_archive(deep, tmp_path / "out-deep")
            self.assertIn("depth", str(raised.exception))

            large = tmp_path / "large.tar.gz"
            make_gzip_tar(large, {"a": b"1234567890"})
            with mock.patch.object(
                aawaf_module, "_MAX_EXTRACT_MEMBER_BYTES", 5
            ):
                with self.assertRaises(PerfFailure) as raised:
                    extract_program_archive(large, tmp_path / "out-member")
            self.assertIn("single-member", str(raised.exception))

            with mock.patch.object(
                aawaf_module, "_MAX_EXTRACT_BYTES", 5
            ), mock.patch.object(
                aawaf_module, "_MAX_EXTRACT_MEMBER_BYTES", 100
            ):
                with self.assertRaises(PerfFailure) as raised:
                    extract_program_archive(large, tmp_path / "out-total")
            self.assertIn("total size", str(raised.exception))

            special = tmp_path / "special.tar.gz"
            with tarfile.open(special, "w:gz") as archive:
                add_tar_file(archive, "console/.ver", b"7.9-test\n")
                symlink = tarfile.TarInfo("escape-link")
                symlink.type = tarfile.SYMTYPE
                symlink.linkname = "/etc/passwd"
                archive.addfile(symlink)
            with self.assertRaises(PerfFailure) as raised:
                inspect_program_archive(special)
            self.assertIn("member type", str(raised.exception))
            with self.assertRaises(PerfFailure) as raised:
                extract_program_archive(special, tmp_path / "out-special")
            self.assertIn("member type", str(raised.exception))

    def test_nested_archive_temp_quota_members_time_and_symlink_limits(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            program = tmp_path / "program.tar.gz"
            make_gzip_tar(program, {"console/.ver": b"7.9-test\n"})
            with mock.patch.object(
                aawaf_module, "_MAX_EXTRACT_MEMBER_BYTES", 4
            ):
                with self.assertRaises(PerfFailure):
                    inspect_program_archive(program)
            with mock.patch.object(
                aawaf_module, "_MAX_ARCHIVE_SECONDS", 1.0
            ), mock.patch.object(
                aawaf_module.time,
                "monotonic",
                side_effect=[100.0, 1000.0],
            ):
                with self.assertRaises(PerfFailure) as raised:
                    inspect_program_archive(program)
            self.assertIn("time limit", str(raised.exception))

            config = b'{"architecture":"amd64","os":"linux"}'
            inner = make_image_tar("btwaf-openresty:latest", config)
            images = tmp_path / "images.tar.gz"
            make_gzip_tar(images, {"btwaf-openresty:latest.tar": inner})
            with mock.patch.object(aawaf_module, "_MAX_TMP_BYTES", 10):
                with self.assertRaises(PerfFailure) as raised:
                    inspect_image_archive(images)
            self.assertIn("temporary directory", str(raised.exception))
            with mock.patch.object(aawaf_module, "_MAX_TMP_BYTES", 10):
                with self.assertRaises(PerfFailure):
                    extract_image_archives(images, tmp_path / "images-out")
            with mock.patch.object(aawaf_module, "_MAX_NESTED_MEMBERS", 1):
                with self.assertRaises(PerfFailure) as raised:
                    inspect_image_archive(images)
            self.assertIn("member count", str(raised.exception))

            inner_buffer = io.BytesIO()
            with tarfile.open(fileobj=inner_buffer, mode="w") as archive:
                add_tar_file(archive, "manifest.json", b"[]")
                symlink = tarfile.TarInfo("inner-link")
                symlink.type = tarfile.SYMTYPE
                symlink.linkname = "/etc/passwd"
                archive.addfile(symlink)
            bad_images = tmp_path / "bad-images.tar.gz"
            make_gzip_tar(
                bad_images, {"bad.tar": inner_buffer.getvalue()}
            )
            with self.assertRaises(PerfFailure) as raised:
                inspect_image_archive(bad_images)
            self.assertIn("member type", str(raised.exception))


class ModSecurityAdapterTests(unittest.TestCase):
    PROBE = "\n".join(
        [
            "CRS_VERSION=4.99.0",
            "MODSECURITY_VERSION=3.0.99",
            "NGINX_VERSION=1.99.0",
            "RULE_FILES=12",
            "RULE_COUNT=345",
        ]
    )

    def test_parse_probe_output_and_resolve(self) -> None:
        parsed = parse_probe_output(self.PROBE)
        self.assertEqual(parsed["crs_version"], "4.99.0")
        self.assertEqual(parsed["modsecurity_version"], "3.0.99")
        self.assertEqual(parsed["rule_count"], 345)
        self.assertEqual(parsed["rule_files"], 12)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ensure_calls: list[tuple[str, bool, bool]] = []

            def ensure(ref, *, pull=True, refresh=False, offline=False):
                ensure_calls.append((ref, refresh, offline))
                return fake_image(ref, image_id=SHA_1, digest=SHA_2)

            opts = options_for(tmp_path)
            with mock.patch.object(
                docker_utils, "ensure_image", side_effect=ensure
            ), mock.patch.object(
                docker_utils, "probe_image", return_value=self.PROBE
            ):
                resolution = ModSecurityAdapter().resolve(opts)
        self.assertEqual(
            ensure_calls,
            [("owasp/modsecurity-crs:nginx", True, False)],
        )
        self.assertEqual(resolution["version"], "4.99.0")
        self.assertEqual(resolution["digest"], SHA_2)
        self.assertEqual(resolution["resident"]["version"], "3.0.99")
        self.assertEqual(resolution["resident"]["nginx_version"], "1.99.0")
        self.assertEqual(resolution["rules"]["version"], "4.99.0")
        self.assertEqual(resolution["rules"]["count"], 345)
        self.assertEqual(resolution["missing_evidence"], [])

    def test_patch_proxy_backend_template_clears_connection(self) -> None:
        template = (
            "proxy_http_version 1.1;\n"
            "proxy_set_header Connection $connection_upgrade;\n"
            "proxy_pass ${BACKEND};\n"
        )
        patched = patch_proxy_backend_template(template)
        self.assertIn('proxy_set_header Connection "";', patched)
        self.assertNotIn("$connection_upgrade", patched)
        with self.assertRaises(PerfFailure):
            patch_proxy_backend_template("proxy_pass ${BACKEND};\n")

    def test_probe_failure_pinned_tag_fallback_and_partial_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ref = "owasp/modsecurity-crs:5.0.0-nginx-202601010000-test"
            opts = options_for(
                tmp_path,
                env={"WAF_BENCH_MODSECURITY_IMAGE": ref},
            )
            ensure_calls: list[tuple[str, bool, bool]] = []

            def ensure(image_ref, *, pull=True, refresh=False, offline=False):
                ensure_calls.append((image_ref, refresh, offline))
                return fake_image(image_ref, digest=None)

            with mock.patch.object(
                docker_utils, "ensure_image", side_effect=ensure
            ), mock.patch.object(
                docker_utils,
                "probe_image",
                side_effect=PerfFailure("probe failed"),
            ):
                resolution = ModSecurityAdapter().resolve(opts)
            self.assertEqual(ensure_calls, [(ref, False, False)])
            self.assertEqual(resolution["version"], "5.0.0")
            self.assertIn("tag:crs:5.0.0", resolution["version_evidence"])
            self.assertIsNone(resolution["resident"]["version"])
            self.assertIsNone(resolution["rules"]["count"])
            self.assertIn("resident.version", resolution["missing_evidence"])
            self.assertIn("rules.count", resolution["missing_evidence"])
            self.assertEqual(resolution["digest"], SHA_1)
            self.assertEqual(resolution["digest_kind"], "image_id")

    def test_prepare_start_stop_and_single_target_lease(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            opts = options_for(
                tmp_path,
                target_port=18091,
                upstream_port=18092,
                ssl_port=18444,
                env={"WAF_BENCH_MODSECURITY_REQ_BODY_NOFILES_LIMIT": "2097152"},
                extra={"nginx_workers": 8},
            )
            run_calls: list[list[object]] = []

            def run_docker(args, *, timeout=120.0):
                run_calls.append(list(args))
                return completed(0)

            backend_template = (
                "proxy_http_version 1.1;\n"
                "proxy_set_header Connection $connection_upgrade;\n"
                "proxy_pass ${BACKEND};\n"
            )

            def probe(image, script, *, timeout=90.0):
                if "proxy_backend.conf.template" in script:
                    return backend_template
                return self.PROBE

            with mock.patch.object(
                docker_utils,
                "ensure_image",
                return_value=fake_image(
                    "owasp/modsecurity-crs:nginx", image_id=SHA_1, digest=SHA_2
                ),
            ), mock.patch.object(
                docker_utils, "probe_image", side_effect=probe
            ), mock.patch.object(
                docker_utils, "run_docker", side_effect=run_docker
            ), mock.patch.object(
                docker_utils, "container_running", return_value=True
            ):
                adapter = ModSecurityAdapter()
                prepared = adapter.prepare(opts)
                launch_path = Path(prepared["artifacts"]["launch_path"])
                self.assertTrue(launch_path.is_file())
                launch = json.loads(launch_path.read_text(encoding="utf-8"))
                self.assertEqual(launch["env"]["PORT"], "18091")
                self.assertEqual(
                    launch["env"]["BACKEND"], "http://waf_bench_backend"
                )
                self.assertTrue(launch["keepalive_upstream"])
                self.assertEqual(launch["env"]["NGINX_WORKER_PROCESSES"], "8")
                self.assertEqual(
                    launch["env"]["MODSEC_REQ_BODY_NOFILES_LIMIT"], "2097152"
                )
                started = adapter.start(opts)
                self.assertEqual(started["state"], "running")
                self.assertEqual(started["ports"]["target"], 18091)
                self.assertEqual(len(started["runtime"]["containers"]), 1)
                run_call = run_calls[-1]
                self.assertIn("PORT=18091", run_call)
                self.assertIn("BACKEND=http://waf_bench_backend", run_call)
                self.assertIn("NGINX_WORKER_PROCESSES=8", run_call)
                self.assertIn("MODSEC_REQ_BODY_NOFILES_LIMIT=2097152", run_call)
                self.assertIn("--network", run_call)
                self.assertTrue(
                    any(
                        "99-waf-bench-body-buffer.conf" in str(item)
                        for item in run_call
                    )
                )
                self.assertTrue(
                    any(
                        "proxy_backend.conf.template" in str(item)
                        for item in run_call
                    )
                )
                buffer_conf = Path(prepared["artifacts"]["body_buffer_conf"]).read_text(
                    encoding="utf-8"
                )
                self.assertIn("client_body_buffer_size 20m;", buffer_conf)
                self.assertIn("client_header_buffer_size 8k;", buffer_conf)
                self.assertIn("large_client_header_buffers 4 64k;", buffer_conf)
                with self.assertRaises(TargetBusyError):
                    AaWafAdapter().start(options_for(tmp_path))
                status = adapter.status(opts, check_runtime=False)
                self.assertTrue(status["is_active"])
                stopped = adapter.stop(opts)
                self.assertEqual(stopped["state"], "stopped")
                self.assertIsNone(TargetRunLock(opts.state_dir).read_owner())
                cleaned = adapter.cleanup(opts)
                self.assertTrue(cleaned["cleanup"]["runtime_removed"])
                self.assertFalse(opts.runtime_dir.exists())


class LifecycleContractTests(unittest.TestCase):
    def test_workspace_path_guard_keeps_cache_out_of_tracked_repo(self) -> None:
        with self.assertRaises(UsageError):
            ensure_workspace_path(REPO_ROOT / "cache", label="cache")
        self.assertTrue(str(REPO_ROOT / ".data" / "x"))
        with tempfile.TemporaryDirectory() as tmp:
            resolved = ensure_workspace_path(Path(tmp) / "cache", label="cache")
            self.assertEqual(resolved, (Path(tmp) / "cache").resolve())

    def test_persistent_single_target_lease(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            lock = TargetRunLock(state_dir)
            owner = lock.acquire("0waf")
            self.assertEqual(owner["target"], "0waf")
            self.assertEqual(
                TargetRunLock.current_owner(state_dir)["target"], "0waf"
            )
            with self.assertRaises(TargetBusyError):
                TargetRunLock(state_dir).acquire("safeline")
            with self.assertRaises(PerfFailure):
                TargetRunLock(state_dir).acquire("0waf")
            with self.assertRaises(TargetBusyError):
                TargetRunLock(state_dir).release("safeline")
            released = TargetRunLock(state_dir).release("0waf")
            self.assertEqual(released["target"], "0waf")
            self.assertIsNone(TargetRunLock.current_owner(state_dir))
            second = TargetRunLock(state_dir).acquire("safeline")
            self.assertEqual(second["target"], "safeline")
            TargetRunLock(state_dir).release("safeline")

    def test_targetctl_help_list_and_status_without_docker(self) -> None:
        script = REPO_ROOT / "scripts" / "targetctl.py"
        help_result = subprocess.run(
            [sys.executable, str(script), "--help"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        for command in ("resolve", "prepare", "start", "stop", "cleanup", "status"):
            self.assertIn(command, help_result.stdout)
        prepare_help = subprocess.run(
            [sys.executable, str(script), "prepare", "--help"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(prepare_help.returncode, 0, prepare_help.stderr)
        self.assertIn("--compose-sha256", prepare_help.stdout)
        self.assertIn("--trust-compose", prepare_help.stdout)

        list_result = subprocess.run(
            [sys.executable, str(script), "list", "--json"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(list_result.returncode, 0, list_result.stderr)
        items = json.loads(list_result.stdout)
        self.assertEqual([item["name"] for item in items], list(TARGET_ORDER))

        with tempfile.TemporaryDirectory() as tmp:
            status_result = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "status",
                    "--skip-runtime",
                    "--json",
                    "--state-dir",
                    tmp,
                ],
                cwd=str(REPO_ROOT),
                text=True,
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(status_result.returncode, 0, status_result.stderr)
            statuses = json.loads(status_result.stdout)
            self.assertEqual(len(statuses), 4)
            for item in statuses:
                self.assertEqual(item["state"], "not_initialized")
                self.assertFalse(item["is_active"])
                self.assertIsNone(item["active_target"])

        invalid = subprocess.run(
            [sys.executable, str(script), "resolve", "not-a-target"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(invalid.returncode, 2)


if __name__ == "__main__":
    unittest.main()
