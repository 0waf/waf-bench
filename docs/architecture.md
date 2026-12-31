# Architecture

`waf-bench` is a standalone benchmark harness and reporting contract for four
WAF targets: 0waf, SafeLine CE, Baota aaWAF, and ModSecurity + OWASP CRS.
It never builds 0waf or C tools from local source and never stores third-party
images, packages, rules, or corpora in the repository.

## Layers

```text
targets/<id>/target.json      machine-readable defaults, overrides, host requirements
harness/adapters/             resolve/prepare/start/stop/cleanup/status + version evidence
harness/targets.py            legacy 0waf image/rules/Pack helpers used by bench scripts
harness/runtime.py            container, process, port, and measurement helpers
harness/report_schema.py      report validation, completeness, site index mapping
harness/report.py             environment capture, corpus hashing, Markdown, bundle I/O
harness/corpus_pack.py        compact .wbcorpus writer/reader for large corpora
harness/secvec_target.py      supplementary SecVec HTTP/1.1 target build/lifecycle
harness/test_sets.py          pinned WCP, SecVec, GoTestWAF fetchers and converters
harness/test_set_runner.py    standalone external test-set and SecVec target runner
tools/secvec_http_server.go.tmpl
                              wrapper exposing pinned SecVec HTTPWorker over TCP
tools/validate_report.py      strict CLI for summary/manifest/report.md/site-entry
tools/generate_report.py      recomputes completeness and writes the report bundle
scripts/targetctl.py          shared lifecycle CLI for all four targets
scripts/fetch-test-sets.py    fetch/build/verify WCP, SecVec, GoTestWAF packs
scripts/bench-test-sets.py    run external test sets against WAF or SecVec targets
schema/                       JSON Schema documents for reports and site import
reports/                      README + reviewed reports (data added only after audit)
```

The Go services (`replay/`, `loadgen/`, `upstream/`, `banstate/`) remain
independent of the Python adapter and report layers.

## Target adapter contract

All four adapters subclass `harness.adapters.base.BaseAdapter` and expose:

- `resolve(options)` — resolve the latest or overridden official artifact,
  inspect/pull it, extract exact versions and hashes, and return a target
  evidence object matching the report schema.
- `prepare(options)` — resolve plus create target-owned runtime files under an
  external or `.data/` directory.
- `start(options)` — acquire the persistent single-target lease, prepare if
  needed, start target-owned processes/containers, and record state.
- `stop(options)` — stop/remove target-owned processes/containers and release
  the active-target lease.
- `cleanup(options)` — stop plus remove the adapter-owned runtime directory
  while preserving shared caches/images.
- `status(options)` — report lifecycle state, active-target lease, ports,
  container state, and the last resolved evidence.

Only one target may be active at a time. The lease marker is stored in the
ignored run-state directory (`WAF_BENCH_STATE_DIR`, default
`.data/run-state/`) and persists across CLI invocations until `stop` or
`cleanup`. Cache and runtime paths are rejected if they point into tracked
repository paths outside `.data/`.

The supplementary SecVec target is not a `BaseAdapter` and is not part of the
four-target completeness contract. `harness/secvec_target.py` builds the
pinned `github.com/yaklang/secvec@v0.4.2` module into a temporary Go HTTP/1.1
reverse proxy, starts it on a loopback port for the supplementary test-set
runner, verifies its configured worker lanes and `GOMAXPROCS`, and samples
its RSS from `/proc`. It is never selected by the formal four-target BlazeHTTP
suite.

## Version resolution without hardcoded upstream versions

Adapters never hardcode competitor release tags or package versions. Defaults
resolve latest:

- 0waf: `0waf/0waf:latest` image (refreshed online) plus external rules.
- SafeLine: official latest compose file and official `IMAGE_TAG=latest`.
- aaWAF: official `*-latest.tar.gz` package URLs, downloaded to ignored cache.
- ModSecurity: rolling `owasp/modsecurity-crs:nginx` image.

Each adapter records source, resolution timestamp, override origin, exact
version, image ID/repo digest or package SHA-256, and the evidence used to
derive the version. Floating images without exact version evidence remain
partial instead of inventing a version.

## Report flow

1. Each target adapter resolves into a structured target evidence object.
2. A real measurement run (on a self-hosted workstation) collects environment,
   dataset, ruleset, provenance/hash, and metric records.
3. `tools/generate_report.py` recomputes completeness from evidence, writes
   `summary.json`, `report.md`, and `manifest.json`; only a complete report
   receives `site-entry.json`.
4. `tools/validate_report.py` enforces the schema, file hashes, four-target
   completeness, metric null/not-run semantics, and private-URL boundary.
5. A reviewed complete report can be imported into `0waf-site` using the
   generated one-element `site-entry.json` array.

## Go module and local validation

The repository is a single Go module:

```text
module github.com/0waf/waf-bench
go 1.26.0
require github.com/0waf/0waf v0.1.13
```

`banstate` imports `github.com/0waf/0waf/pkg/ban` and
`github.com/0waf/0waf/pkg/banadmin`. `replay`, `loadgen`, and `upstream` do
not depend on 0waf source trees.

For local validation against an unreleased 0waf checkout, create a temporary
`go.work` outside this repository with a version-specific replace; see
[running.md](running.md). Do not commit `go.work` or replace directives.

## Dependency decoupling

The harness never builds 0waf or C tools from local source:

- **0waf image**: `0waf/0waf:latest` by default; override with
  `WAF_BENCH_0WAF_IMAGE`; inspect records image ID and digest.
- **Pack build**: `/usr/local/bin/wafd pack --policy ... --rules ... --out ...`
  inside the 0waf image with `--network none` and a temporary mounted
  directory.
- **Rules**: external catalog required via `--rules` or `WAF_BENCH_RULES`; no
  rules are bundled.
- **`waf-pack-check`**: resolved from `WAF_PACK_CHECK_BIN`,
  `LIBWAF_TOOLS_DIR`, or extracted from `0waf/libwaf-tools:v0.1.5`
  (`WAF_BENCH_LIBWAF_TOOLS_IMAGE`). It is never compiled locally.
- **Third-party target content**: SafeLine compose/images, aaWAF packages, and
  ModSecurity images/CRS rules are fetched or read at runtime and never
  committed. SafeLine GPL source/compose is not copied into this
  Apache-2.0 repository.

## Tests

Run Python unit tests without Docker or network access:

```sh
python3 -m unittest discover -s tests -p 'test_*.py'
```

The suite covers duration/settings parsing, policy generation, Pack
validation, existing 0waf helpers, all four adapter resolves, archive
extraction safety, single-target leasing, report completeness/validation,
site mapping, and CLI positive/negative cases using temporary files and mocks.
