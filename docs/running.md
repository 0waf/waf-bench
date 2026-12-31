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

replace github.com/0waf/0waf v0.1.11 => /path/to/0waf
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

# SafeLine: fetch official compose explicitly trusted as unpinned, resolve images
python3 scripts/targetctl.py resolve safeline --trust-compose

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
  --compose-sha256 <64-hex-sha256> \
  --image-prefix local-mirror --image-tag <exact-tag> --offline

python3 scripts/targetctl.py resolve baota-aawaf \
  --cloudwaf-package /path/to/cloudwaf-latest.tar.gz \
  --images-package /path/to/btwaf_mysql_openresty-latest.tar.gz

python3 scripts/targetctl.py resolve nginx-modsecurity \
  --image owasp/modsecurity-crs:<pinned-tag> --offline
```

SafeLine Compose inputs require an explicit trust or integrity decision:
provide `--compose-sha256` / `WAF_BENCH_SAFELINE_COMPOSE_SHA256` to verify a
pinned digest, or pass `--trust-compose` /
`WAF_BENCH_SAFELINE_TRUST_COMPOSE=1` to accept an unpinned official, cached,
or local/override source. Security-policy validation always runs and rejects
privileged containers, dangerous capabilities, devices, and host mounts
outside `SAFELINE_DIR`.

## Lifecycle smoke commands

```sh
python3 scripts/targetctl.py prepare 0waf --rules /path/to/rules.json
python3 scripts/targetctl.py start 0waf --pack /path/to/site_waf.pack
python3 scripts/targetctl.py status 0waf
python3 scripts/targetctl.py stop 0waf
python3 scripts/targetctl.py cleanup 0waf
```

The same commands work for `safeline`, `baota-aawaf`, and
`nginx-modsecurity`. Only one target can be active at a time. The four-target
suite automates the benchmark site bootstrap for SafeLine and aaWAF; see
[Full four-target live suite](#full-four-target-live-suite) below.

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
repository. `scripts/bench-four-targets.py` below runs the full four-target
comparison and assembles the unified report.

## Release benchmark wrapper (recommended)

For a formal release report, use the wrapper to run the four-target suite,
attach the native Nginx baseline, validate the report, and reject anomalous
values in one command:

```sh
bash scripts/fetch-blazehttp-corpus.sh   # once, when corpus is absent
python3 scripts/bench-release.py \
  --0waf-image 0waf/0waf:vX.Y.Z \
  --rules /path/outside/repo/rules.json \
  --rules-source "<official rules source and version>"
```

The wrapper defaults to a local cached SafeLine compose file
(`.data/cache/safeline/compose.yaml`) and pins its SHA-256 automatically, passes
`--use-cache`, sets the SafeLine TLS and ModSecurity 2 MiB body benchmark
overrides, runs `scripts/bench-native-nginx.py` after the four-target run,
executes `tools/validate_report.py`, checks all four WAF targets have measured
non-zero detection/valid FP/RPS (`--min-detection`, default `0.01`), and writes
`.data/manifests/<run-id>.json` with report hashes and target digests. Use
`--refresh-cache` only when intentionally refreshing cached compose/packages,
`--skip-native` only for non-release experiments, and `--dry-run` to inspect
the exact commands. After validation, the wrapper also compares target
metrics against the latest complete report by default (`--max-deviation 0.35`,
or `--baseline-report PATH`) and fails on large relative deviations; pass
`--allow-deviation` when a change is intentional. If the pinned SafeLine
compose cache is absent, use `--prewarm-cache` to resolve it automatically or
follow the printed `targetctl resolve safeline` hint.

Dependency pins can be updated with:

```sh
python3 scripts/update-deps.py --0waf-version vX.Y.Z --libwaf-tools-version vX.Y.Z
```

This updates `go.mod`/`go.sum` and the documented defaults across harness,
target manifests, docs, and CI; use `--dry-run` first.

## Unified six-target matrix

For the current six-target × five-workload report, use
`scripts/bench-matrix.py`. Check upstream target freshness first, then run the
matrix with an exact 0waf image and rules catalog:

```sh
python3 scripts/check-upstreams.py
python3 scripts/bench-matrix.py \
  --targets all --datasets all \
  --rules /path/outside/repo/rules.json \
  --rules-source "<official rules source and version>" \
  --0waf-image 0waf/0waf:vX.Y.Z \
  --run-id "$(date +%Y-%m-%d)-vX.Y.Z-six-target" \
  --output-dir ".data/matrix-runs/$(date +%Y-%m-%d)-vX.Y.Z-six-target" \
  --report-path "reports/$(date +%Y-%m-%d)-vX.Y.Z-six-target/summary.json"
```

`--check-upstreams` runs the same freshness check inside the matrix and stops
before measuring on updates unless `--allow-upstream-updates` is supplied.
To continue an interrupted run, reuse the same output directory and run ID
with `--resume-run`; completed target/dataset checkpoints are reused only
when the fingerprint matches. The legacy four-target wrapper above remains
available for historical four-target reports.

## Full four-target live suite

```sh
bash scripts/fetch-blazehttp-corpus.sh

python3 scripts/bench-four-targets.py \
  --corpus .data/blazehttp/testcases \
  --rules /path/outside/repo/rules.json \
  --rules-source "official rules catalog" \
  --0waf-image 0waf/0waf:v0.1.11 \
  --safeline-trust-compose \
  --output-dir reports/<run-id>
```

Use `--safeline-compose-sha256 <64-hex-sha256>` instead of
`--safeline-trust-compose` when verifying a pinned SafeLine compose digest.

The suite resolves SafeLine CE, ModSecurity, and aaWAF from their official
latest sources online (or uses the same environment overrides as
`targetctl.py`) and resolves 0waf from `WAF_BENCH_0WAF_IMAGE` /
`--0waf-image` or its default image. Pin the published 0waf tag when the
floating `0waf/0waf:latest` tag does not exist in the registry.

For each target it allocates free loopback ports, starts a disposable upstream,
starts the target, runs allow/block smoke checks, replays the full BlazeHTTP
corpus with `replay`, runs the synthetic GET/POST scenarios with `loadgen`,
samples target container memory with `docker stats`, and cleans up. SafeLine
CE site bootstrap uses the local console API; aaWAF moves the package's
default 80/443 vhosts aside and writes a benchmark vhost that listens only on
`127.0.0.1:<site-port>`. 0waf, ModSecurity, and aaWAF use loopback upstreams;
SafeLine receives a non-loopback host IPv4 upstream only because its console
rejects loopback upstream addresses. The SafeLine compose subnet is selected
automatically unless `WAF_BENCH_SAFELINE_SUBNET_PREFIX` is set.

The disposable Go upstream enforces connection and body limits by default
(256 connections, 4 MiB per request, 4 GiB per connection, 1 TiB process
budget, 15s idle timeout; the four-target and native-Nginx runners pass
`-idle-timeout 5m` to avoid stale keepalive connections on slow targets).
Host-network targets (SafeLine Tengine, aaWAF
OpenResty/console, and the official ModSecurity nginx image) can still bind
all interfaces from their upstream templates; run the benchmark on an
isolated workstation/namespace or apply the firewall guidance in
[limitations.md](limitations.md#host-network-exposure-and-isolation).

SafeLine's local console client verifies TLS by default, connects directly to
a loopback IP (no environment proxies/redirects), and accepts explicit
self-signed console configuration through `WAF_BENCH_SAFELINE_TLS_CA`,
`WAF_BENCH_SAFELINE_TLS_CERT_SHA256`, or the controlled
`WAF_BENCH_SAFELINE_TLS_INSECURE=1` opt-in.

Useful options:

- `--concurrency` (default 64 for this four-target BlazeHTTP suite; the
  supplementary `bench-test-sets.py` runner defaults to 12 for its 12-connection
  comparison), `--runs` (default 1), `--warmup` (default 0), `--timeout`
  (default 30s), `--nginx-workers` (default 12; applied to Nginx-family
  targets only; SecVec is a single Go process without a worker count;
  the run aborts if observed worker counts are unreadable or do not match,
  and the observed counts are recorded in report provenance).
- Benchmarks normalize `client_body_buffer_size=20m`,
  `client_header_buffer_size=8k`, and `large_client_header_buffers=4 64k`
  across targets (and keep upstream keep-alive pools of 128 where target
  configs are benchmark-controlled), so Nginx's 16 KiB default temp-file path
  or inconsistent header limits do not dominate or reject requests
  differently across targets.
- `--synthetic-concurrency` (default 64), `--synthetic-warmup` (default 2s),
  `--synthetic-duration` (default 10s), and `--synthetic-timeout` (default
  60s) control the five synthetic scenarios; `--no-synthetic` skips them and
  omits the `synthetic` section.
- `--use-cache` reuses cached SafeLine compose / aaWAF packages without
  refreshing; do not use it for a latest-version audit.
- `--safeline-compose-sha256` pins the SafeLine compose digest, or
  `--safeline-trust-compose` explicitly accepts the unpinned official compose
  (sets `WAF_BENCH_SAFELINE_TRUST_COMPOSE=1`); the same security-policy
  validation runs either way.
- `--raw-dir DIR` keeps raw replay and synthetic JSON files outside the
  repository (or under `.data/`) for review (`<target>.json`,
  `<target>-<extra-name>.json`, and `<target>-synthetic.json`).
- `--extra-corpus NAME=PATH` (repeatable) adds a supplementary `.wbcorpus`
  test set. Each target replays it after BlazeHTTP; metrics are recorded in
  `datasets[].results`, while top-level metrics and completeness remain
  BlazeHTTP-primary.
- `--extra-limit N` applies a deterministic proportional sample limit to every
  extra corpus per target for local smoke runs; the limit and selected counts
  are recorded in the report.
- `--output-dir DIR` and `--report-path REL` control the bundle location and
  the `reportPath` embedded in `site-entry.json`.

The suite writes a complete report only after all four targets pass smoke,
replay, and memory sampling. If a target fails or resolution evidence is
missing, it exits non-zero and does not claim a complete report. Generated
report directories stay git-ignored until reviewed and deliberately added.

## External test sets and SecVec target

Fetch the pinned upstream inputs into ignored `.data/sources/` and build local
`.wbcorpus` packs under `.data/corpora/`:

```sh
python3 scripts/fetch-test-sets.py list
python3 scripts/fetch-test-sets.py fetch all
python3 scripts/fetch-test-sets.py build gotestwaf
python3 scripts/fetch-test-sets.py build wcp
python3 scripts/fetch-test-sets.py build secvec
python3 scripts/fetch-test-sets.py verify .data/corpora/wcp.wbcorpus --full
```

For a fast local iteration, build a sampled WCP pack (`--max-per-label 1000`)
or use `--limit N` in the runner. Sampling is deterministic and recorded in
the report. WCP and GoTestWAF are the default test sets; the SecVec wild
payload pack is optional and separate from the SecVec target.

Run WCP and GoTestWAF against 0waf and the SecVec full-HTTP target with 12
client connections and 12 Nginx-family workers. Nginx-based targets use 12
verified `worker_processes`; SecVec is a single Go process without a
`worker_processes` or worker-count setting (`GOMAXPROCS` follows the pinned
CPU affinity):

```sh
python3 scripts/bench-test-sets.py \
  --datasets wcp,gotestwaf \
  --targets 0waf,secvec \
  --rules /path/to/rules.json \
  --concurrency 12 \
  --nginx-workers 12 \
  --output-dir .data/test-set-runs/2026-01-01-local-0waf-secvec
```

SecVec-only runs do not need `--rules`:

```sh
python3 scripts/bench-test-sets.py \
  --datasets wcp,gotestwaf \
  --targets secvec \
  --concurrency 12 \
  --output-dir .data/test-set-runs/2026-01-01-local-secvec
```

Use `--targets all` for 0waf, SafeLine CE, Baota aaWAF, ModSecurity + OWASP
CRS, and SecVec. Use `--limit N` for a deterministic proportional sample.
By default targets are strictly pinned to 12 physical cores and the replay
client plus disposable upstream are pinned to complementary logical CPUs;
use `--pin-cores N` or `--no-pin-cores` to override. The runner records the
partition, launches replay under `taskset`, and verifies target/upstream
affinity before and after every corpus.
`--secvec-block-mode alert` (default) blocks on SecVec's native
`DetectionResult.Alert`; `--secvec-block-mode would_block` selects the
stricter shadow policy. `--secvec-max-request-bytes` defaults to 16 MiB and
returns 413 for larger requests. The SecVec proxy mirrors the Nginx benchmark
header limits (64 KiB request line/header line, 256 KiB total); an oversized
request line returns 414 and an invalid URI-path percent escape returns 400.

To include external packs in the formal four-target report instead, pass
repeatable `--extra-corpus NAME=PATH` to `scripts/bench-four-targets.py` (or
`scripts/bench-release.py`):

```sh
python3 scripts/bench-four-targets.py \
  --corpus .data/blazehttp/testcases \
  --extra-corpus wcp=.data/corpora/wcp.wbcorpus \
  --extra-corpus gotestwaf=.data/corpora/gotestwaf.wbcorpus \
  --extra-limit 2000 \
  --rules /path/to/rules.json \
  --output-dir reports/<run-id>
```

`scripts/bench-test-sets.py` writes a separate `summary.json` / `report.md` /
`manifest.json` bundle with `formal_report: false` and
`site_importable: false`; it is not a substitute for a complete BlazeHTTP
four-target report. The SecVec target is built from the pinned
`github.com/yaklang/secvec@v0.4.2` module at run time; no SecVec source,
models, or binary is copied into the repository. See
[test-sets.md](test-sets.md) for pins, licenses, projections, fairness
details, and limitations.

## Native Nginx baseline

`scripts/bench-native-nginx.py` runs an unmodified official Nginx image
through the same BlazeHTTP replay and synthetic GET/POST scenarios:

```sh
python3 scripts/bench-native-nginx.py \
  --corpus .data/blazehttp/testcases \
  --concurrency 64 \
  --runs 1 \
  --nginx-workers 12 \
  --synthetic-concurrency 64 \
  --synthetic-warmup 2s \
  --synthetic-duration 10s \
  --report-dir reports/<run-id>
```

The default image is `nginx:1.30.9`; override with `--image` or
`WAF_BENCH_NATIVE_NGINX_IMAGE`. The runner verifies the observed worker count
with `docker top`, samples RSS with `docker stats`, measures the full
BlazeHTTP corpus (conservative basis), and records the synthetic scenarios
`benign_get`, `attack_get`, `body_4k_allow`, `body_64k_allow`, and
`body_1m_allow`. Because native Nginx has no WAF, the attack GET returns 200
and detection is measured as 0%. Nginx uses the same pinned header/body
buffers and upstream keepalive pool as the WAF targets. `--raw-dir DIR`
retains `native-nginx-blazehttp.json` and `native-nginx-synthetic.json`
outside the repository. `--report-dir` attaches the measured `native_nginx`
object to the existing report and regenerates and validates `summary.json`,
`report.md`, `manifest.json`, and `site-entry.json`; the four-target
completeness rules are unchanged. Use `--output PATH` alone to write the
baseline JSON without merging it into a report.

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

## Review and pending work

`scripts/bench-four-targets.py` executes one real four-target pass; benchmark
numbers are committed only after review of a generated bundle. Continued
periodic reruns and any future report automation remain operational work.

CI (`.github/workflows/ci.yml`) runs only hermetic Go/Python unit tests, CLI
entrypoint checks, schema validation, and the public-boundary link scan. It
does not download corpora, target images, or third-party packages, and never
marks a report complete without real four-target evidence.
