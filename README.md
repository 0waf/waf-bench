# waf-bench

`waf-bench` is an open-source comparison benchmark harness for six targets:
0waf, SecVec, SafeLine CE, Baota aaWAF, ModSecurity + OWASP CRS, and native
Nginx. The unified matrix covers BlazeHTTP v0.3.0, WCP, the SecVec wild
payload pack, GoTestWAF, and synthetic GET/POST requests with strict CPU
pinning and reusable non-0waf target results.

The repository resolves the latest official image/package for every target on
each online run, records exact versions, digests, package SHA-256 values, and
ruleset versions, and validates a unified `summary.json` / `manifest.json` /
`report.md` bundle. Only complete matrix reports (or legacy four-target
reports) with all required targets, datasets, and measured evidence can be
marked complete or imported into `0waf-site`.

## Repository layout

```text
replay/                 Raw HTTP replay tool for BlazeHTTP and .wbcorpus packs (Go)
loadgen/                Synthetic load generator (Go)
upstream/               Disposable HTTP upstream (Go)
banstate/               Ban-state tool using the public 0waf Go module
harness/                Python harness package and benchmark CLIs
harness/adapters/       Shared lifecycle and version adapters for WAF targets
harness/native_nginx.py Native Nginx (no WAF) baseline runner
harness/corpus_pack.py  Compact random-access .wbcorpus reader/writer
harness/secvec_target.py Build and lifecycle for the supplementary SecVec HTTP target
harness/test_sets.py    Pinned WCP, SecVec, and GoTestWAF fetchers/converters
harness/test_set_runner.py Standalone external test-set and SecVec target runner
targets/                0waf, safeline, baota-aawaf, nginx-modsecurity manifests
tools/                  Standalone Python helpers and report CLIs
scripts/                Executable entrypoints, targetctl, corpus fetchers
schema/                 JSON Schemas for report, manifest, and site index
reports/                README and reviewed, sanitized report bundles
tests/                  Mock-only Python unit tests
docs/                   Methodology, target adapters, report schema, running, limits
```

## Targets

| Target directory | Site target | Product | Default resolution |
| --- | --- | --- | --- |
| `targets/0waf/` | `0waf` | 0waf | Latest public `0waf/0waf:latest` image + external rules catalog |
| `harness/secvec_target.py` | `secvec` | SecVec HTTP detector | Pinned `github.com/yaklang/secvec@v0.4.2` Go module and HTTP proxy |
| `targets/safeline/` | `safeline` | SafeLine CE | Official public compose file + official component images (`IMAGE_TAG=latest`) |
| `targets/baota-aawaf/` | `aawaf` | 宝塔 aaWAF | Official `cloudwaf-latest.tar.gz` + `btwaf_mysql_openresty-latest.tar.gz` |
| `targets/nginx-modsecurity/` | `modsecurity` | ModSecurity + OWASP CRS | Official rolling `owasp/modsecurity-crs:nginx` image |
| `harness/native_nginx.py` | `nginx` | Nginx | Pinned public `nginx:1.30.9` baseline image |

Upstream versions are never hardcoded. Each adapter supports pinned/offline
overrides via environment variables and `scripts/targetctl.py`, while online
runs refresh floating tags/URLs and record the resolved source and timestamp.
See [docs/target-adapters.md](docs/target-adapters.md) and the per-target
READMEs.

## Native Nginx baseline

`scripts/bench-native-nginx.py` measures an unmodified official Nginx image
with the same disposable upstream, BlazeHTTP replay, synthetic loadgen,
concurrency, and explicit `worker_processes` count as the WAF targets. It
reports BlazeHTTP detection/FP/accuracy/RPS/latency/RSS and the synthetic
GET/POST body scenarios. Nginx has no WAF, so attack requests are forwarded
(HTTP 200) and detection is 0%; it is a performance reference only.

```sh
python3 scripts/bench-native-nginx.py \
  --corpus .data/blazehttp/testcases \
  --report-dir reports/<run-id> \
  --nginx-workers 12
```

The default image is the pinned stable image `nginx:1.30.9`; override it with
`--image` or `WAF_BENCH_NATIVE_NGINX_IMAGE`. Passing `--report-dir` attaches
the measured `native_nginx` baseline to an existing reviewed four-target
report and regenerates its validated bundle. Without `--report-dir`,
`--output PATH` writes the standalone baseline JSON. The native baseline is
optional in the legacy four-target schema; the unified six-target matrix
includes native Nginx as a required target.

## Requirements

- Go 1.26 or newer for the Go tools and tests.
- Python 3.11 or newer for the harness, adapters, tools, and unit tests.
- Docker Engine (and Docker Compose for SafeLine) for live target runs.
- Network access for latest image/package resolution unless offline overrides
  or caches are used.

Docker and network access are not required for unit tests. Live four-target
measurements are intentionally run on a self-hosted workstation; this
repository contains only real measurements from validated runs.

## Report bundle and validation

Formal report bundles contain:

```text
summary.json     # unified six-target matrix or legacy four-target evidence
manifest.json    # sizes and SHA-256 hashes of bundle files
report.md        # human-readable rendering (missing data shown as null/NOT RUN)
site-entry.json  # only when complete; 0waf-site reports.json-compatible array
```

Validation:

```sh
python3 tools/validate_report.py --help
python3 tools/validate_report.py reports/<run-id>
python3 tools/validate_report.py --allow-incomplete path/to/summary.json
```

Generation from a run input JSON:

```sh
python3 tools/generate_report.py --help
python3 tools/generate_report.py --input run-input.json --output-dir reports/<run-id>
```

Equivalent wrappers are available as `scripts/validate-report.py` and
`scripts/generate-report.py`.

Missing targets, missing exact version/digest evidence, missing ruleset or
dataset scope data, or unrun metrics (`status: not_run`, `value: null`) produce
a `partial` report. Partial reports cannot claim `complete` and cannot emit a
site import entry. See [docs/report-schema.md](docs/report-schema.md) and
[reports/README.md](reports/README.md).

## Target lifecycle CLI

```sh
python3 scripts/targetctl.py --help
python3 scripts/targetctl.py list
python3 scripts/targetctl.py resolve 0waf
python3 scripts/targetctl.py prepare safeline
python3 scripts/targetctl.py status
```

Each adapter exposes `resolve`, `prepare`, `start`, `stop`, `cleanup`, and
`status`, with target-specific host/port requirements documented in its
manifest and README. Only one target may be active at a time; a persistent
lease rejects starting another target until `stop` or `cleanup`.

## Go module

The Go module is `github.com/0waf/waf-bench` and pins the public
`github.com/0waf/0waf v0.1.13` module. `banstate` imports
`github.com/0waf/0waf/pkg/ban` and `github.com/0waf/0waf/pkg/banadmin`.

The repository pins the published `github.com/0waf/0waf v0.1.13` module. For
local module development you may use a temporary `go.work` outside this
repository that uses this checkout and a local 0waf checkout, plus a
version-specific replace in that temporary workspace file. See
[docs/running.md](docs/running.md). Do not commit `go.work` or temporary
`replace` directives.

## Python unit tests

```sh
python3 -m unittest discover -s tests -p 'test_*.py'
```

The suite uses mocks and temporary files only; it does not invoke Docker or
network operations.

## Existing 0waf measurement entrypoints

```sh
python3 scripts/bench-blazehttp.py --help
python3 scripts/bench-performance.py --help
python3 scripts/fetch-test-sets.py --help
python3 scripts/bench-test-sets.py --help
```

These entrypoints build a temporary Pack from external rules inside the 0waf
image and run the NGINX measurements. The 0waf image defaults to
`0waf/0waf:latest`; override with `WAF_BENCH_0WAF_IMAGE` (pinned tag/digest or
local image) and set `WAF_BENCH_OFFLINE=1` to inspect a local floating image
without pulling. External rules remain required through `--rules` or
`WAF_BENCH_RULES`, and no rules are bundled.

## Legacy four-target live suite

`scripts/bench-four-targets.py` runs the full four-target comparison in one
pass on a self-hosted Linux amd64 workstation and writes a validated report
bundle:

```sh
python3 scripts/bench-four-targets.py \
  --rules /path/to/rules.json \
  --rules-source "official rules catalog" \
  --0waf-image 0waf/0waf:v0.1.13 \
  --safeline-trust-compose \
  --output-dir reports/<run-id>
```

Pass `--safeline-compose-sha256 <64-hex-sha256>` instead of
`--safeline-trust-compose` to pin the official SafeLine compose digest.

For each target (sequentially, with the single-target lease) the suite:

- resolves the latest official SafeLine CE, Baota aaWAF, and ModSecurity +
  OWASP CRS artifacts online (or uses the documented overrides), and resolves
  0waf from its default image or `--0waf-image` / `WAF_BENCH_0WAF_IMAGE`; pass
  an exact published tag when a floating tag is not available;
- pins the same worker count for all targets, verifies the observed worker
  process count after start, and records it with normalized body/header
  buffers in report provenance;
- starts a resource-limited disposable loopback HTTP upstream (SafeLine only
  uses a non-loopback host IPv4 because its console rejects loopback upstream
  URLs), starts the target, checks benign forwarding (HTTP 200) and a SQLi
  block probe (HTTP 403), then runs the full BlazeHTTP corpus through the
  target with `replay`;
- runs the synthetic GET and 4 KiB / 64 KiB / 1 MiB POST scenarios with
  `loadgen` unless `--no-synthetic` is passed, recording RPS, latency, status
  counts, peak memory, and raw-result hashes;
- automates SafeLine CE site creation through its TLS-verified local console
  API and writes a loopback-only aaWAF benchmark vhost on an allocated port so
  default port 80/443 sites are not bound;
- samples Docker `MemUsage` for the target WAF container(s) during the replay
  and records peak RSS in KiB;
- cleans every target up, then assembles `summary.json`, `report.md`,
  `manifest.json`, and `site-entry.json` using `write_report_bundle`.

Metrics use the BlazeHTTP full scope with conservative classification (HTTP
403 = block; unresolved requests count as non-blocks). The report records the
exact concurrency, runs, warmup, and timeout and validates all four targets
before writing. It never fabricates missing values; any failed target or
missing evidence aborts the run. Use `--use-cache` only for an intentional
offline/review pass. Repeatable `--extra-corpus NAME=PATH` arguments add
supplementary `.wbcorpus` test sets; their per-target metrics are recorded in
`datasets[].results` while top-level metrics and site completeness remain
BlazeHTTP-primary. Add `--extra-limit N` for a deterministic proportional
local smoke run. See [docs/running.md](docs/running.md) for all overrides.

## Unified six-target matrix

`scripts/bench-matrix.py` runs the full comparison matrix with one consistent
workflow, CPU partition, worker count, and report bundle:

- **Targets**: `0waf`, `secvec`, `safeline`, `baota-aawaf`,
  `nginx-modsecurity`, and `nginx`.
- **Workloads**: BlazeHTTP v0.3.0, WCP, SecVec wild payload (a `waf-bench`
  projection, not SecVec's native detector benchmark), GoTestWAF, and the
  synthetic GET/POST scenarios.
- **Defaults**: strict 12-physical-core pinning for targets with complementary
  SMT/remaining CPUs for replay and upstream, 12 Nginx-family workers
  (SecVec is a single Go process with no worker count), concurrency 64
  for BlazeHTTP and synthetic replay, and concurrency 12 for external test
  sets.

```sh
python3 scripts/bench-matrix.py \
  --targets all --datasets all \
  --rules /path/to/rules.json \
  --0waf-image 0waf/0waf:latest \
  --safeline-compose-path .data/cache/safeline/compose.yaml \
  --safeline-compose-sha256 <64-hex-sha256> \
  --output-dir .data/matrix-runs/<run-id>
```

The matrix bundle uses `kind: "waf-bench-matrix-report"` and contains
`summary.json`, `report.md`, `manifest.json`, and — for complete runs —
`site-entry.json` compatible with `0waf-site`. A complete, unsampled run
covers all six targets and all five workloads and marks `site_importable:
true`; `--limit` runs are explicitly partial and do not write a site entry.
Use `python3 tools/validate_report.py <report-dir> --emit-site-entry PATH`
to validate either a matrix or legacy report bundle and regenerate the site
index entry.

Non-0waf targets are result-cached under `.data/matrix-cache` and reused when
their target version/digest, dataset version/hash, concurrencies/runs/timeouts,
tool binary hashes, target environment, host environment, and CPU partition
all match exactly. Reused results keep their source run metadata, raw-file
SHA-256 checks, and pinning evidence, and are marked `reused: true` in the
report. `0waf` is always rerun; pass `--no-reuse-cache` to force every target
to rerun.

Before a formal matrix run, check whether the five non-0waf targets changed
upstream:

```sh
python3 scripts/check-upstreams.py
```

The check compares SecVec tags, the official SafeLine compose SHA-256, Baota
aaWAF package headers against the local cache, the ModSecurity Docker Hub tag
digest, and the latest stable Nginx tag/digest. It exits with status 2 when an
update is detected, unless `--allow-updates` is passed. The same check can run
inside the matrix with `--check-upstreams`; by default the matrix stops before
measuring when an update is found, and `--allow-upstream-updates` records the
result and continues after review.

If a matrix run is interrupted, pass `--resume-run` with the same
`--output-dir`/`--run-id` and unchanged settings to reuse completed
target/dataset checkpoints. Resume state is stored in
`.resume-state.json`; a fingerprint change (target version, dataset, tools,
environment, or CPU partition) is rejected instead of mixing results. The
0waf target is never reused across independent runs, but an interrupted
same-run checkpoint can be resumed explicitly.

The replay, upstream, and synthetic loadgen binaries are built with
`-buildvcs=false`, so Python/report-only changes in `waf-bench` do not change
their hashes or invalidate third-party target caches. A real Go tool source,
Go toolchain, target version/digest, dataset, host, or CPU-partition change
still invalidates the cache.

## Supplementary SecVec HTTP target

`scripts/bench-test-sets.py` can also run **SecVec** (`yaklang/secvec`
`v0.4.2`, pinned commit `12ace4f4ad8f9eb1ce510e5861146fae7bc967d5`) as a
supplementary test target. The harness builds a small Go wrapper around the
pinned SecVec module with `CGO_ENABLED=0` and the `minirehs_regions` tag, then
starts a real TCP HTTP/1.1 reverse proxy:

- every complete raw HTTP request is scanned by a SecVec `HTTPWorker` using
  `HTTPWire1`; allowed requests are forwarded to the same disposable upstream
  as the WAF targets, and blocked requests return HTTP 403;
- the default decision is SecVec's native `DetectionResult.Alert` (`alert`);
  `--secvec-block-mode would_block` selects the stricter shadow
  `WOULD_BLOCK` policy instead;
- the run uses 8 client keep-alive connections and 12 Nginx-family workers by
  default. Nginx-based targets use 12 verified `worker_processes`; SecVec is a
  single Go process and has no `worker_processes` or worker-count setting.
  Its Go runtime automatically uses the CPUs available to the pinned process
  (`GOMAXPROCS=12` observed under 12-core pinning);
- targets are strictly pinned to 12 physical cores by default, with the
  replay client and disposable upstream pinned to complementary logical CPUs;
  replay runs under taskset and target/upstream affinity is verified before
  and after every corpus and recorded in report provenance. Use
  `--pin-cores N` to change the physical-core count or `--no-pin-cores` to
  disable pinning;
- the proxy mirrors the Nginx benchmark header limits: 64 KiB request line,
  64 KiB per header line, and 256 KiB total headers (a request line over
  64 KiB returns HTTP 414; invalid percent escapes in the URI path return
  HTTP 400 before forwarding);
- requests larger than the configurable `--secvec-max-request-bytes` (16 MiB
  by default) return HTTP 413 before scanning; SecVec RSS is sampled from
  `/proc/<pid>/status` (`VmRSS`).

SecVec is a first-class target in the unified six-target matrix while remaining
outside the legacy four-target BlazeHTTP-only report gate. No SecVec source,
model data, corpus, or binary is committed.

```sh
python3 scripts/bench-test-sets.py \
  --targets 0waf,secvec \
  --datasets wcp,gotestwaf \
  --rules /path/to/rules.json \
  --concurrency 12 \
  --nginx-workers 12 \
  --output-dir .data/test-set-runs/local-0waf-secvec
```

## External test sets (WCP and GoTestWAF)

The harness can fetch and normalize public WAF evaluation projects into
deterministic local `.wbcorpus` packs without committing their corpora or
source code. The default external comparison runs WCP and GoTestWAF; the
SecVec wild payload pack is also available explicitly with `--dataset secvec`
and is separate from the SecVec target:

- **WCP** (`openappsec/waf-comparison-project`): 1,040,242 legitimate and
  73,924 malicious HTTP requests from the pinned WCP archives.
- **GoTestWAF** (`wallarm/gotestwaf`): 141 false-positive and 679 attack
  requests materialized through GoTestWAF's own loader, encoders, and
  placeholders.
- **Optional SecVec wild payload pack** (`yaklang/secvec`): the public
  `wild_github_benchmark.jsonl` `wild_holdout` split (1,845 benign / 1,709
  attack payloads), projected into canonical form requests for HTTP replay.

```sh
python3 scripts/fetch-test-sets.py list
python3 scripts/fetch-test-sets.py fetch wcp
python3 scripts/fetch-test-sets.py build wcp
python3 scripts/fetch-test-sets.py verify .data/corpora/wcp.wbcorpus --full
python3 scripts/fetch-test-sets.py build wcp --max-per-label 1000 \
  --out .data/corpora/wcp-smoke.wbcorpus --replace

python3 scripts/bench-test-sets.py \
  --datasets wcp,gotestwaf \
  --targets 0waf \
  --rules /path/to/rules.json \
  --limit 500 \
  --output-dir .data/test-set-runs/local-0waf
```

The standalone `bench-test-sets.py` report is explicitly supplementary
(`formal_report: false`, `site_importable: false`). Use
`scripts/bench-four-targets.py --extra-corpus NAME=PATH` to attach the same
test sets to a formal four-target report. See
[docs/test-sets.md](docs/test-sets.md) for exact pins, projections, licenses,
conversion rules, and limitations.

## Live benchmark inputs and hygiene

The repository intentionally does not contain corpora, vulnerability rules,
third-party WAF images/packages, generated Packs, secrets, or benchmark
results. Downloads and extracted runtime trees live in git-ignored `.data/` or
external paths.

- **BlazeHTTP corpus**: fetch the pinned upstream corpus into the ignored
  local cache with `scripts/fetch-blazehttp-corpus.sh`, then point
  `WAF_CORPUS_DIR` at it.
- **WCP / GoTestWAF / optional SecVec wild pack**: fetch and build pinned
  `.wbcorpus` packs under ignored `.data/` with
  `scripts/fetch-test-sets.py`; no upstream corpus or source checkout is
  committed. The SecVec target's Go module and wrapper build stay in the local
  Go module cache and temporary work directory.
- **0waf external rules**: required via `--rules PATH` or `WAF_BENCH_RULES`;
  reports record source, version, and SHA-256.
- **SafeLine**: official public compose and images; the compose file is
  fetched over HTTPS at runtime, never copied into this repository, and
  requires an explicit `--compose-sha256` pin or `--trust-compose` opt-in plus
  compose policy validation before startup.
- **aaWAF**: official public packages are downloaded to ignored cache; reports
  record package SHA-256, `.ver`, and embedded image IDs.
- **ModSecurity**: official rolling image is inspected and probed for CRS and
  ModSecurity versions and rule counts.

## Documentation

- [docs/methodology.md](docs/methodology.md) — benchmark methodology,
  matrix semantics, and completeness rules
- [docs/test-sets.md](docs/test-sets.md) — WCP/GoTestWAF test sets, the
  supplementary SecVec full-HTTP target, projections, corpus pack format, and
  local run commands
- [docs/target-adapters.md](docs/target-adapters.md) — target version
  resolution, overrides, lifecycle, and host requirements
- [docs/report-schema.md](docs/report-schema.md) — report schema,
  completeness, metrics semantics, and site mapping
- [docs/running.md](docs/running.md) — test commands, live workstation steps,
  and validation workflow
- [docs/limitations.md](docs/limitations.md) — known limits and pending work

## Verification and CI

GitHub CI runs only hermetic unit/schema/config checks and the public-boundary
link check: Go tests against a sibling checkout of the public `0waf` module,
Python unit tests, CLI `--help` checks, and `bash scripts/check-public-boundary.sh`.
Live Docker measurements and corpus/target downloads remain manual workstation
steps documented in [docs/running.md](docs/running.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
