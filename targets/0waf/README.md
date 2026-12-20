# 0waf target

This directory holds the self-contained policy fixture and manifest for the
`0waf` benchmark target. The benchmark runs NGINX from a publicly available
0waf appliance image and never builds 0waf or C tools from local source.

## Image and version resolution

- Default image: `0waf/0waf:latest` (resolved on every online run).
- Override for offline or pinned review: `WAF_BENCH_0WAF_IMAGE` or
  `scripts/targetctl.py --image`. A digest or pinned tag can be supplied.
- Docker inspect records the actual image ID, repo digest (falling back to the
  immutable image ID with `digest_kind=image_id`), architecture, and creation
  time.
- The exact product version is read from OCI version labels, image version
  files/contract metadata, or an explicit pinned tag. If a floating `latest`
  image exposes no exact version evidence, the adapter leaves `version` null
  and the report remains partial rather than inventing a version.
- The image is never built locally. If an online pull is not possible, provide
  a local pinned override and use `--offline`.

## External rules

- Rules are never bundled in this repository.
- Provide the catalog with `--rules PATH` or `WAF_BENCH_RULES`.
- Record the optional human-readable source with `WAF_BENCH_RULES_SOURCE`.
- The adapter records the catalog SHA-256 and, when present in the JSON,
  `ruleset_version`/`version` and rule count. If no version field exists, the
  report uses a content-addressed `sha256:<digest>` rules version instead of a
  fabricated release number.
- The catalog is passed to `/usr/local/bin/wafd pack --policy ... --rules ...
  --out ...` inside the 0waf image with `--network none` and a temporary
  mounted directory.

## `waf-pack-check`

`waf-pack-check` is resolved in this order:

1. `WAF_PACK_CHECK_BIN`: path to an executable binary.
2. `LIBWAF_TOOLS_DIR`: directory containing `waf-pack-check`.
3. An executable extracted from `0waf/libwaf-tools:v0.1.0` (override with
   `WAF_BENCH_LIBWAF_TOOLS_IMAGE`).

The tool is never compiled from C sources.

## Lifecycle

`harness/adapters/zero_waf.py` and `scripts/targetctl.py` expose
`resolve`, `prepare`, `start`, `stop`, `cleanup`, and `status`:

```sh
python3 scripts/targetctl.py resolve 0waf
python3 scripts/targetctl.py prepare 0waf --rules /path/to/rules.json
python3 scripts/targetctl.py status 0waf
```

`targetctl start 0waf` starts NGINX from the prepared image when a ready Pack
is supplied with `--pack PATH`. Full BlazeHTTP and performance measurements
are driven by `scripts/bench-blazehttp.py` and `scripts/bench-performance.py`,
which build a temporary Pack, configure NGINX, run the measurement, verify
cleanup, and remove their temporary workspace.

Only one benchmark target may be active at a time. Starting another target
while the 0waf lease is active is rejected.

## Fixtures and limits

- `fixtures/policy.json`: self-contained BlazeHTTP policy fixture for
  `site_waf`, used by `harness/bench_blazehttp.py` through
  `tools/prepare_policy.py`.
- `harness/policy.py`: self-contained generator for the synthetic performance
  policy used by `harness/bench_performance.py`.
- Live measurements require Docker, Go, `/proc`, the 0waf image, external
  rules, and (for BlazeHTTP) an external corpus. Unit tests use mocks and
  temporary files only.
- Real four-target benchmark numbers are intentionally not present in this
  repository stage; they must be produced on a self-hosted workstation and
  submitted as audited, sanitized reports.
