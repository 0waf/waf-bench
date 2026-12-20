# waf-bench

`waf-bench` is an open-source comparison benchmark harness for four WAF
targets: 0waf, SafeLine CE, Baota aaWAF, and ModSecurity + OWASP CRS.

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
targets/                0waf, safeline, baota-aawaf, nginx-modsecurity manifests
tools/                  Standalone Python helpers and report CLIs
scripts/                Executable entrypoints, targetctl, corpus fetcher
schema/                 JSON Schemas for report, manifest, and site index
reports/                README and reviewed report bundles (data not committed yet)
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

## Requirements

- Go 1.26 or newer for the Go tools and tests.
- Python 3.11 or newer for the harness, adapters, tools, and unit tests.
- Docker Engine (and Docker Compose for SafeLine) for live target runs.
- Network access for latest image/package resolution unless offline overrides
  or caches are used.

Docker and network access are not required for unit tests. Live four-target
measurements are intentionally run on a self-hosted workstation; this
repository stage does not contain fabricated benchmark numbers.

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
`github.com/0waf/0waf v0.1.0` module. `banstate` imports
`github.com/0waf/0waf/pkg/ban` and `github.com/0waf/0waf/pkg/banadmin`.

While the 0waf `v0.1.0` tag is not yet published, validate locally with a
temporary `go.work` outside this repository that uses this checkout and a local
0waf checkout, plus a version-specific replace in that temporary workspace
file. See [docs/running.md](docs/running.md). Do not commit `go.work` or
temporary `replace` directives.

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
  fetched at runtime, never copied into this repository.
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
