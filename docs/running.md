# Running tests, resolution, and reports

## Unit tests (no Docker or network)

```sh
python3 -m unittest discover -s tests -p 'test_*.py'
```

The suite uses mocks and temporary files for Docker, HTTP downloads, image
probes, aaWAF tar archives, report bundles, and CLI checks. It does not pull
images, download packages, or require Docker.

## Proposed report CLI checks

```sh
python3 tools/validate_report.py --help
python3 tools/generate_report.py --help
python3 scripts/targetctl.py --help
python3 scripts/targetctl.py list
```

Without a configured state directory, `status` reads the default ignored
`.data/run-state/` and performs no Docker calls when no target is running:

```sh
python3 scripts/targetctl.py status --skip-runtime
```

## Go checks

Run inside this worktree with a temporary `go.work` outside the repository:

```text
go 1.26.0

use (
    /path/to/waf-bench-worktree
    /path/to/0waf
)

replace github.com/0waf/0waf v0.1.0 => /path/to/0waf
```

```sh
GOFLAGS=-mod=readonly GOWORK=/tmp/waf-bench-go.work go test -count=1 ./...
GOFLAGS=-mod=readonly GOWORK=/tmp/waf-bench-go.work go vet ./...
GOFLAGS=-mod=readonly GOWORK=/tmp/waf-bench-go.work go build ./...
```

Do not commit `go.work`, `go.work.sum`, or local replace directives.

## Live target resolution (self-hosted workstation)

Run on a Linux amd64 workstation with Docker, network access, and sufficient
disk. Defaults refresh latest artifacts; overrides support fixed/offline review.

```sh
# 0waf: latest public image plus external rules metadata
python3 scripts/targetctl.py resolve 0waf \
  --rules /path/to/rules.json --rules-source local-rules

# SafeLine: fetch official compose and resolve every component image
python3 scripts/targetctl.py resolve safeline

# aaWAF: download latest official packages into ignored cache, inspect .ver/images
python3 scripts/targetctl.py resolve baota-aawaf

# ModSecurity: pull rolling official image and probe CRS/ModSecurity/rules
python3 scripts/targetctl.py resolve nginx-modsecurity
```

Pinned/offline examples:

```sh
python3 scripts/targetctl.py resolve 0waf \
  --image 0waf/0waf:<exact-tag> --offline

python3 scripts/targetctl.py resolve safeline \
  --compose-path /path/to/local-compose.yaml \
  --image-prefix local-mirror --image-tag <exact-tag> --offline

python3 scripts/targetctl.py resolve baota-aawaf \
  --cloudwaf-package /path/to/cloudwaf-latest.tar.gz \
  --images-package /path/to/btwaf_mysql_openresty-latest.tar.gz

python3 scripts/targetctl.py resolve nginx-modsecurity \
  --image owasp/modsecurity-crs:<pinned-tag> --offline
```

## Lifecycle smoke commands

```sh
python3 scripts/targetctl.py prepare 0waf --rules /path/to/rules.json
python3 scripts/targetctl.py start 0waf --pack /path/to/site_waf.pack
python3 scripts/targetctl.py status 0waf
python3 scripts/targetctl.py stop 0waf
python3 scripts/targetctl.py cleanup 0waf
```

The same commands work for `safeline`, `baota-aawaf`, and
`nginx-modsecurity`. Only one target can be active at a time. Before measuring
SafeLine or aaWAF, configure a protected site to forward to the disposable
upstream; those console/API bootstrap steps are documented pending live
validation rather than automated.

## Full 0waf measurements

```sh
bash scripts/fetch-blazehttp-corpus.sh

python3 scripts/bench-performance.py \
  --rules /path/to/rules.json \
  --keep-output /path/outside/repo/perf-0waf

WAF_CORPUS_DIR=.data/blazehttp/testcases \
python3 scripts/bench-blazehttp.py \
  --rules /path/to/rules.json \
  --keep-output /path/outside/repo/blazehttp-0waf
```

These existing scripts build a temporary Pack inside the 0waf image, run the
measurement, verify cleanup, and keep selected raw artifacts outside the
repository. Equivalent live runs for the other three targets still require
workstation execution and raw-result assembly.

## Generating and validating a formal report

Assemble a raw input JSON from actual adapter resolutions, actual environment
capture, actual dataset metadata, actual ruleset metadata, and actual measured
results. Never hand-write or reuse placeholder benchmark numbers.

The expected input shape is the `summary.json` schema in
[report-schema.md](report-schema.md). Helpful helper functions:

- `harness.report.collect_environment(...)` — host/kernel/Docker/CPU/cpuset/origin/upstream
- `harness.report.inspect_blazehttp_corpus(...)` — full/effective counts and tree hashes
- `harness.adapters.get_adapter(target).resolve(options)` — target evidence

Each adapter's `resolve` result is directly usable as an item in the
`targets` array. The top-level `ruleset` is the 0waf external rules
(`source`, `version`, `sha256`, optional `count`), and every unrun metric must
be represented with `status: not_run`, `value: null`, and a reason rather than
zero.

Generate the bundle:

```sh
python3 tools/generate_report.py \
  --input /path/to/run-input.json \
  --output-dir /path/to/report-dir \
  --require-complete
```

Validate it:

```sh
python3 tools/validate_report.py /path/to/report-dir
```

For a complete report, validate and emit a site-import array:

```sh
python3 tools/validate_report.py /path/to/report-dir \
  --emit-site-entry /tmp/site-entry.json
```

For a partial draft during development:

```sh
python3 tools/validate_report.py --allow-incomplete /path/to/report-dir
```

Partial reports exit non-zero in default strict mode and cannot emit a site
entry. After review, place the report under `reports/<run-id>/` (only that
directory is curated; generated report directories are ignored by default).

## What is still pending

This repository stage does not run live Docker comparisons or commit benchmark
numbers. Real four-target runs, SafeLine/aaWAF site bootstrap, live container
validation for aaWAF/ModSecurity, and audited report submission remain for a
self-hosted workstation.

CI (`.github/workflows/ci.yml`) runs only hermetic Go/Python unit tests, CLI
entrypoint checks, schema validation, and the public-boundary link scan. It
does not download corpora, target images, or third-party packages, and never
marks a report complete without real four-target evidence.
