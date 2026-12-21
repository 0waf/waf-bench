# SafeLine CE target

This target resolves SafeLine Community Edition from its official public
compose file and official component images. It never builds SafeLine from
source and never copies or redistributes SafeLine's GPL source, compose file,
images, or rules into this repository.

## Resolution model

- **Compose input**: defaults to
  `https://waf-ce.chaitin.cn/release/latest/compose.yaml`. Override with
  `WAF_BENCH_SAFELINE_COMPOSE_URL`, `WAF_BENCH_SAFELINE_COMPOSE` (local file),
  or the corresponding `targetctl.py` flags.
- **Compose integrity and trust**: the compose source is never executed
  silently. Pin its expected digest with `--compose-sha256` (or
  `WAF_BENCH_SAFELINE_COMPOSE_SHA256`), or explicitly accept an unpinned
  official/local/override source with `--trust-compose` (or
  `WAF_BENCH_SAFELINE_TRUST_COMPOSE=1`). A mismatched pin fails before any
  image resolution or Compose startup. Compose downloads require HTTPS without
  embedded credentials and follow at most three validated HTTPS redirects;
  the default official source is restricted to the official host.
- **Compose policy**: before resolution and again before `start` runs
  `docker compose up`, the adapter parses the compose YAML and rejects
  `privileged`, disallowed `cap_add` values (only `NET_BIND_SERVICE` is
  accepted), devices, host bind mounts outside `SAFELINE_DIR`, Docker socket or
  sensitive host mounts, host namespace/cgroup settings, custom runtimes,
  `build`/`extends`/`include`, host `env_file`/`configs`/`secrets`,
  `seccomp`/AppArmor `unconfined`, and equivalent escape configurations. The
  prepared compose hash is re-verified before startup.
- **Env and temp-file safety**: `.env` values reject CR/LF and control
  characters and use Compose env-file quoting; `.env`, compose, cache, and
  launch files are created atomically with `0600` permissions via
  unpredictable temporary files, cache reads reject symlinks, and
  `SAFELINE_DIR` must remain inside the runtime directory.
- **Variables**: only explicit SafeLine compose variables
  (`IMAGE_PREFIX`, `IMAGE_TAG`, `ARCH_SUFFIX`, `REGION`, `RELEASE`,
  `POSTGRES_IMAGE`, `SAFELINE_DIR`, `MGT_PORT`, `POSTGRES_PASSWORD`,
  `SUBNET_PREFIX`, and the generated internal token/key names) are allowed.
  Host environment variables are not copied into expansion, and unknown
  `${...}` references fail immediately. URL query/userinfo and credential-like
  image references are redacted from errors, logs, and reports.
- **Images**: compose expressions are expanded with official defaults
  (`IMAGE_PREFIX=chaitin`, `IMAGE_TAG=latest`, the official Postgres tag) and
  then resolved through Docker. Every component image is recorded with its
  role, reference, exact version, image ID, repo digest, architecture, and
  creation time.
- **Overrides**: `WAF_BENCH_SAFELINE_IMAGE_PREFIX`,
  `WAF_BENCH_SAFELINE_IMAGE_TAG`, `WAF_BENCH_SAFELINE_POSTGRES_IMAGE`, and
  `--image-prefix`/`--image-tag` support pinned or mirrored evaluation.
- **Exact version**: read from `/app/version` inside the `safeline-mgt` image
  (with `/app/build-metadata.json` commit recorded when present). The compose
  SHA-256, source, resolution timestamp, and override origin are recorded in
  the report.
- Floating images are refreshed on online runs. For offline runs, point the
  compose path at a local file and provide local pinned images with
  `WAF_BENCH_SAFELINE_IMAGE_TAG`, then pass `--offline`.

## Lifecycle

```sh
python3 scripts/targetctl.py resolve safeline --trust-compose
python3 scripts/targetctl.py prepare safeline \
  --cache-dir /path/to/cache --trust-compose
python3 scripts/targetctl.py start safeline
python3 scripts/targetctl.py status safeline
python3 scripts/targetctl.py stop safeline
python3 scripts/targetctl.py cleanup safeline
```

For an integrity-pinned run, pass
`--compose-sha256 <64-hex-sha256>` (or set
`WAF_BENCH_SAFELINE_COMPOSE_SHA256`) to `resolve` and `prepare` instead of
`--trust-compose`. `start` reuses the recorded integrity mode from the
prepared state (or accepts an explicit pin for a fresh prepare).

`prepare` downloads the official compose into the local external runtime
directory (not the repository), resolves/pulls component images, reads the
exact version, creates the Safeline data/log directories, and atomically
writes a 0600 env file containing randomly generated secrets. `start` runs
Docker Compose against that downloaded compose file only after re-checking
its recorded hash and security policy. Docker Compose is invoked with a
minimal process environment that omits host secrets. `stop` runs compose down
and releases the single-target lease. `cleanup` also removes the
adapter-owned runtime directory, while leaving pulled images and the local
compose cache.

## Host requirements and ports

- Linux amd64 host with Docker Engine and Compose v2.
- Host networking for the SafeLine Tengine proxy: default ports 80/443 must be
  free (or the site listen ports changed through the SafeLine console).
- Management console port 9443 (`MGT_PORT` in the generated env).
- Bridge subnet `172.22.222.0/24` by default.
- Disk space for seven official component images and Safeline data.
- Outbound HTTPS to the official compose URL and image registry for online
  resolution (unless using offline overrides).
- Host-network exposure: Tengine/console ports can be reachable from other
  hosts; run on an isolated workstation or restrict non-loopback access to
  80/443/9443 with the host firewall.

Only one benchmark target may be active at a time; a persistent lease in the
ignored run-state directory rejects starting another target until `stop` or
`cleanup`.

## Live site bootstrap

`scripts/bench-four-targets.py` passes an allocated `site_port` and a
disposable `upstream_url` to the adapter. The adapter starts the official
compose stack, waits for the local management console, resets the disposable
administrator password with `safeline-mgt resetadmin`, logs in through the
console API, creates a wildcard protected site on the allocated port, and
waits for that port before measuring. It selects an unused private `/24` for
the compose bridge unless `WAF_BENCH_SAFELINE_SUBNET_PREFIX` is set. Do not
commit SafeLine images, downloaded compose content, rules, or generated
secrets.

The local console client connects only to a loopback IP, ignores environment
proxies and redirects, and verifies TLS with `ssl.create_default_context()`
by default. For a self-signed local console, provide an explicit CA
(`WAF_BENCH_SAFELINE_TLS_CA`), a leaf certificate SHA-256 pin
(`WAF_BENCH_SAFELINE_TLS_CERT_SHA256`), or the explicit controlled opt-in
`WAF_BENCH_SAFELINE_TLS_INSECURE=1`.
