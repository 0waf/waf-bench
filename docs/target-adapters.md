# Target adapters and version resolution

All four target manifests live under `targets/<id>/target.json` and are served
by `harness/adapters/`. The shared CLI is `scripts/targetctl.py`:

```sh
python3 scripts/targetctl.py list
python3 scripts/targetctl.py resolve TARGET
python3 scripts/targetctl.py prepare TARGET
python3 scripts/targetctl.py start TARGET
python3 scripts/targetctl.py status [TARGET]
python3 scripts/targetctl.py stop TARGET
python3 scripts/targetctl.py cleanup TARGET
```

## Shared lifecycle contract

Each adapter implements:

| Method | Behavior |
| --- | --- |
| `resolve` | Resolve latest or overridden official artifact; record version, image ID/digest or package SHA-256, source, timestamp, and evidence. |
| `prepare` | Resolve and create target-owned runtime files under an external or `.data/` path. |
| `start` | Acquire the persistent single-target lease, prepare if needed, start target-owned processes/containers, and record state. |
| `stop` | Stop/remove target-owned containers and release the lease. |
| `cleanup` | Stop plus remove adapter-owned runtime files; keep shared caches/images. |
| `status` | Report state, active lease, ports, runtime container checks, and last resolution. |

Cache/runtime/state paths must be outside the repository or under the
git-ignored `.data/` directory. Starting any target while another is active
raises a busy error. The lease (`active-target.json`) persists between CLI
invocations until `stop` or `cleanup`.

All adapters support `--offline` (no network calls; local images/packages or
cache only), `--no-pull`, `--use-cache`, `--cache-dir`, `--state-dir`, and
`--runtime-dir`. Errors are reported as `SKIP:` (exit 0 unless `--require`) or
`FAIL:` (exit 1).

## 0waf

- Manifest: `targets/0waf/target.json`
- Adapter: `harness/adapters/zero_waf.py`
- Default image: `0waf/0waf:latest` (rolling; refreshed online)
- Overrides: `WAF_BENCH_0WAF_IMAGE`, `--image`, `WAF_BENCH_OFFLINE=1`
- Image evidence: Docker inspect image ID, repo digest (or image ID fallback
  with `digest_kind=image_id`), architecture, created time.
- Version evidence: OCI version labels, image probe files `/app/version`,
  `/etc/waf/version`, `/usr/share/libwaf/contract.json`, or an explicit pinned
  tag. A floating image with no exact version evidence leaves `version: null`
  and makes the report partial.
- Rules: external catalog required for a complete report via `--rules` or
  `WAF_BENCH_RULES`; optional `WAF_BENCH_RULES_SOURCE`; record source,
  version (content-addressed if absent), count, and SHA-256. No rules are
  bundled.
- Pack: live 0waf benchmark runs use `scripts/bench-blazehttp.py` or
  `scripts/bench-performance.py`. `targetctl start 0waf --pack PATH` starts
  NGINX from a prepared Pack for lifecycle smoke checks.
- Host requirements: Linux amd64, Docker, `/proc`, Go for live benchmark
  builds, loopback ports allocated at runtime (avoiding 8080/8443/18080).

## SafeLine CE

- Manifest: `targets/safeline/target.json`
- Adapter: `harness/adapters/safeline.py`
- Official source: `https://waf-ce.chaitin.cn/release/latest/compose.yaml`
  fetched at runtime over HTTPS (never copied into this repository). Downloads
  reject non-HTTPS schemes, embedded credentials, and redirects outside the
  official host/suffix policy (for the default source) or the override host.
- Integrity and trust: `resolve`, `prepare`, and `start` require either a
  SHA-256 pin (`--compose-sha256` / `WAF_BENCH_SAFELINE_COMPOSE_SHA256`) or an
  explicit unpinned opt-in (`--trust-compose` /
  `WAF_BENCH_SAFELINE_TRUST_COMPOSE=1`). A pin mismatch fails before image
  resolution or Compose execution. Cached compose files are checked against
  their recorded metadata hash and the active pin when present.
- Defaults: `IMAGE_PREFIX=chaitin`, `IMAGE_TAG=latest`, official Postgres
  component image from the manifest. Every image reference in the compose file
  is expanded from the explicit SafeLine variable whitelist and resolved.
  Unknown `${...}` references (including host variables) fail immediately, and
  host environment variables are never copied into the expansion table.
- Compose policy: before resolution and again before `start`, the adapter
  parses the compose file and rejects `privileged`, disallowed `cap_add`
  values (only `NET_BIND_SERVICE` is permitted), `devices`, host bind mounts
  outside `SAFELINE_DIR`, Docker socket/sensitive host mounts, host
  namespace/cgroup settings (`pid`/`ipc`/`uts`/`userns_mode`/`cgroup`),
  `network_mode: container:*`, custom `runtime`, `build`, `extends`,
  `include`, `env_file`, `configs`/`secrets`, `seccomp`/AppArmor
  `unconfined`, and equivalent escape configurations. `/etc/localtime` and
  `/etc/timezone` are allowed only as read-only mounts. The prepared compose
  hash is re-verified before `docker compose up`.
- Env/runtime file safety: every generated `.env` value rejects CR/LF and
  control characters and is encoded using Compose env-file quoting rules
  (single-quoted literals or escaped double quotes). `.env`, compose,
  compose-cache, and launch files are created atomically with `0600`
  permissions through unpredictable exclusive temporary files; cache reads
  reject symlinks or non-regular files. `SAFELINE_DIR` must remain a real
  directory inside the SafeLine runtime directory.
- Overrides: `WAF_BENCH_SAFELINE_COMPOSE_URL`,
  `WAF_BENCH_SAFELINE_COMPOSE` (local file),
  `WAF_BENCH_SAFELINE_IMAGE_PREFIX`, `WAF_BENCH_SAFELINE_IMAGE_TAG`,
  `WAF_BENCH_SAFELINE_POSTGRES_IMAGE`, `WAF_BENCH_SAFELINE_COMPOSE_SHA256`,
  `WAF_BENCH_SAFELINE_TRUST_COMPOSE`, plus matching CLI flags.
- Redaction: URL userinfo/query values and credential-like or invalid image
  references are redacted from errors, logs, resolution evidence, and
  generated reports.
- Version evidence: `/app/version` and `/app/build-metadata.json` inside the
  `safeline-mgt` image; each component image records its own image ID, repo
  digest, version, role, and architecture.
- Rules: bundled in the official detector image; the image digest and release
  version are recorded, not redistributed.
- Start: downloads compose to an external runtime directory, creates data/log
  directories, generates a 0600 env file with ephemeral secrets, and runs
  `docker compose -f ... --env-file ... up -d` with a minimal environment that
  excludes host secrets after re-validating the prepared compose hash and
  security policy.
- Console TLS: the local console client connects only to a loopback IP,
  disables environment proxies and redirects, and verifies certificates with
  `ssl.create_default_context()` by default. For the local self-signed
  console, configure an explicit CA (`WAF_BENCH_SAFELINE_TLS_CA`), leaf
  certificate SHA-256 pin (`WAF_BENCH_SAFELINE_TLS_CERT_SHA256`), or an
  explicit controlled opt-in (`WAF_BENCH_SAFELINE_TLS_INSECURE=1`); TLS
  verification is never disabled silently.
- Stop/cleanup: `docker compose down --remove-orphans`; cleanup also removes
  the adapter-owned runtime directory. Shared images/cache remain.
- Host requirements: Linux amd64, Docker Engine + Compose v2, host network for
  Tengine (default 80/443), management console port 9443 (`MGT_PORT`),
  bridge subnet `172.22.222.0/24`, disk for seven component images.
- Exposure: the official Tengine/console layout can listen on host-network
  interfaces; run on an isolated workstation or restrict non-loopback access
  to 80/443/9443 (see `docs/limitations.md`).
- Live site bootstrap: when the four-target suite passes `site_port` and
  `upstream_url`, the adapter runs compose, waits for the local management
  console, resets the disposable admin password via `safeline-mgt resetadmin`,
  logs in through the console API, creates a wildcard protected site on the
  allocated port forwarding to the disposable upstream, and waits for the site
  port. The suite selects an unused private `/24` for the compose bridge
  unless `WAF_BENCH_SAFELINE_SUBNET_PREFIX` is set.

## 宝塔 aaWAF

- Manifest: `targets/baota-aawaf/target.json`
- Adapter: `harness/adapters/aawaf.py`
- Official defaults:
  - `https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz`
  - `https://download.bt.cn/cloudwaf/package/btwaf_mysql_openresty-latest.tar.gz`
- Overrides: `WAF_BENCH_AAWAF_CLOUDWAF_URL`, `WAF_BENCH_AAWAF_IMAGES_URL`,
  `WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE`, `WAF_BENCH_AAWAF_IMAGES_PACKAGE`,
  `WAF_BENCH_AAWAF_CACHE_DIR`, plus CLI flags.
- Cache: `.data/cache/baota-aawaf/packages/` by default (git-ignored); online
  runs refresh latest package URLs. `--offline`/`--use-cache` use local
  packages or the existing cache.
- Version evidence:
  - SHA-256 and size for both packages;
  - `console/.ver` from the program archive;
  - `nginx/conf.d/waf/version` when present;
  - each nested image archive's member SHA-256, `manifest.json` repo tags,
    config blob SHA-256 verification, and resulting image ID.
- Canonical target digest: program package SHA-256 (`sha256:...`). All image
  IDs and both package hashes are recorded separately.
- Prepare: safely extracts the program tree and nested image tars into an
  external runtime directory; rejects absolute paths, `..`, escaping paths,
  and any archive member that is not a regular file or directory. Archive
  handling enforces hard limits on total and per-member bytes, member count,
  path depth, nested archive count, temporary-directory bytes, and total
  processing time.
- Start: `docker load` on nested image tars, then starts MySQL (loopback
  published port) and OpenResty (host network) using dynamically discovered
  repo tags and external runtime mounts.
- Stop/cleanup: remove adapter-owned containers and runtime workspace; package
  cache is preserved and can be removed manually.
- Host requirements: Linux amd64, Docker, host-network ports 80/443, management
  console 8379, roughly 1.5 GiB cache/extracted space plus loaded images,
  at least 2 GiB RAM. Run on an isolated workstation or restrict non-loopback
  access to host-network ports; MySQL is published only on loopback.
- Live site bootstrap: when the four-target suite passes `site_port` and
  `upstream_url`, the adapter moves the package's default 80/443 vhost
  templates aside and writes a benchmark vhost that listens on
  `127.0.0.1:<site_port>` forwarding to the loopback disposable upstream
  before starting OpenResty.
- Benchmark runtime profile: the suite replays the corpus from one loopback
  client, so `prepare` patches the extracted runtime copy to disable basic CC
  and repeated-attack IP bans (`cc.open=false`, high
  `number_attacks.retry`), neutralize persistent `drop_ip` bans, and map
  aaWAF's silent-drop `ngx.exit(444)` transport to its configured 403 block
  response (`black_status` 403). Detection rules remain enabled; the profile
  is recorded in `artifacts.benchmark_profile` and in generated report notes.

## ModSecurity + OWASP CRS

- Manifest: `targets/nginx-modsecurity/target.json`
- Adapter: `harness/adapters/modsecurity.py`
- Default image: `owasp/modsecurity-crs:nginx` (official rolling nginx variant,
  refreshed online)
- Overrides: `WAF_BENCH_MODSECURITY_IMAGE`, `--image`, `--offline`
- Version evidence: Docker inspect image ID/repo digest plus a read-only
  no-network container probe:
  - CRS version from `/opt/owasp-crs/crs-setup.conf`;
  - ModSecurity version from `libmodsecurity.so.*`;
  - nginx version from `nginx -v`;
  - unique rule IDs and active `*.conf` count under `/opt/owasp-crs/rules`.
- Rules: bundled in the official image; no rules are copied into this
  repository.
- Prepare: writes launch metadata with target/SSL/upstream ports and ModSecurity
  environment settings under the external runtime directory.
- Start: runs a host-network container with `PORT`, `SSL_PORT`, `BACKEND`,
  `SERVER_NAME`, `MODSEC_RULE_ENGINE=on`, and configurable paranoia/anomaly
  thresholds. Stop removes the container; cleanup also removes runtime files.
- Host requirements: Linux amd64, Docker, host-network ports (allocated free
  loopback ports by default or explicit flags), disposable upstream listener on
  the configured `BACKEND`. The official nginx image may listen on all host
  interfaces; run on an isolated workstation or restrict non-loopback access
  to the allocated ports.
- Live container startup and benchmark measurement are exercised by
  `scripts/bench-four-targets.py`.

## Environment overrides summary

| Target | Image/package override | URL/local source override | Cache/state |
| --- | --- | --- | --- |
| 0waf | `WAF_BENCH_0WAF_IMAGE` | `WAF_BENCH_RULES`, `WAF_BENCH_RULES_SOURCE` | `WAF_BENCH_0WAF_CACHE_DIR`, `--state-dir` |
| SafeLine | `WAF_BENCH_SAFELINE_IMAGE_PREFIX`, `..._IMAGE_TAG`, `..._POSTGRES_IMAGE` | `WAF_BENCH_SAFELINE_COMPOSE_URL`, `..._COMPOSE`, `..._COMPOSE_SHA256`, `..._TRUST_COMPOSE` | `WAF_BENCH_SAFELINE_CACHE_DIR`, `--state-dir` |
| aaWAF | `WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE`, `..._IMAGES_PACKAGE` | `WAF_BENCH_AAWAF_CLOUDWAF_URL`, `..._IMAGES_URL` | `WAF_BENCH_AAWAF_CACHE_DIR`, `--state-dir` |
| ModSecurity | `WAF_BENCH_MODSECURITY_IMAGE` | — | `WAF_BENCH_MODSECURITY_CACHE_DIR`, `--state-dir` |

`WAF_BENCH_CACHE_DIR` and `WAF_BENCH_STATE_DIR` override the shared roots.
