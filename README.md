# waf-bench

`waf-bench` is an open-source comparison benchmark harness for four WAF
targets: 0waf, SafeLine CE, Baota aaWAF, and ModSecurity + OWASP CRS. It also
provides an optional native Nginx no-WAF performance baseline.

The repository resolves the latest official image/package for every target on
each online run, records exact versions, digests, package SHA-256 values, and
ruleset versions, and validates a unified `summary.json` / `manifest.json` /
`report.md` bundle. Only reports with all four targets and complete evidence
can be marked complete or imported into `0waf-site`.

## Repository layout

```text
replay/                 BlazeHTTP replay tool (Go)
loadgen/                Synthetic load generator (Go)
upstream/               Disposable HTTP upstream (Go)
banstate/               Ban-state tool using the public 0waf Go module
harness/                Python harness package and benchmark CLIs
harness/adapters/       Shared lifecycle and version adapters for four targets
harness/native_nginx.py Native Nginx (no WAF) baseline runner
targets/                0waf, safeline, baota-aawaf, nginx-modsecurity manifests
tools/                  Standalone Python helpers and report CLIs
scripts/                Executable entrypoints, targetctl, corpus fetcher
schema/                 JSON Schemas for report, manifest, and site index
reports/                README and reviewed, sanitized report bundles
tests/                  Mock-only Python unit tests
docs/                   Methodology, target adapters, report schema, running, limits
```

## Four targets

| Target directory | Site target | Product | Default resolution |
| --- | --- | --- | --- |
| `targets/0waf/` | `0waf` | 0waf | Latest public `0waf/0waf:latest` image + external rules catalog |
| `targets/safeline/` | `safeline` | SafeLine CE | Official public compose file + official component images (`IMAGE_TAG=latest`) |
| `targets/baota-aawaf/` | `aawaf` | 宝塔 aaWAF | Official `cloudwaf-latest.tar.gz` + `btwaf_mysql_openresty-latest.tar.gz` |
| `targets/nginx-modsecurity/` | `modsecurity` | ModSecurity + OWASP CRS | Official rolling `owasp/modsecurity-crs:nginx` image |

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
  --nginx-workers 8
```

The default image is the pinned stable image `nginx:1.30.6`; override it with
`--image` or `WAF_BENCH_NATIVE_NGINX_IMAGE`. Passing `--report-dir` attaches
the measured `native_nginx` baseline to an existing reviewed four-target
report and regenerates its validated bundle. Without `--report-dir`,
`--output PATH` writes the standalone baseline JSON. The native baseline is
optional; the four WAF targets remain required for `complete` status.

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
summary.json     # unified four-target evidence and metrics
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
`github.com/0waf/0waf v0.1.10` module. `banstate` imports
`github.com/0waf/0waf/pkg/ban` and `github.com/0waf/0waf/pkg/banadmin`.

The repository pins the published `github.com/0waf/0waf v0.1.10` module. For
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
```

These entrypoints build a temporary Pack from external rules inside the 0waf
image and run the NGINX measurements. The 0waf image defaults to
`0waf/0waf:latest`; override with `WAF_BENCH_0WAF_IMAGE` (pinned tag/digest or
local image) and set `WAF_BENCH_OFFLINE=1` to inspect a local floating image
without pulling. External rules remain required through `--rules` or
`WAF_BENCH_RULES`, and no rules are bundled.

## Full four-target live suite

`scripts/bench-four-targets.py` runs the full four-target comparison in one
pass on a self-hosted Linux amd64 workstation and writes a validated report
bundle:

```sh
python3 scripts/bench-four-targets.py \
  --rules /path/to/rules.json \
  --rules-source "official rules catalog" \
  --0waf-image 0waf/0waf:v0.1.10 \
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
offline/review pass. See [docs/running.md](docs/running.md) for all overrides.

## Live benchmark inputs and hygiene

The repository intentionally does not contain corpora, vulnerability rules,
third-party WAF images/packages, generated Packs, secrets, or benchmark
results. Downloads and extracted runtime trees live in git-ignored `.data/` or
external paths.

- **BlazeHTTP corpus**: fetch the pinned upstream corpus into the ignored
  local cache with `scripts/fetch-blazehttp-corpus.sh`, then point
  `WAF_CORPUS_DIR` at it.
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

- [docs/methodology.md](docs/methodology.md) — benchmark methodology and
  four-target completeness rules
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
