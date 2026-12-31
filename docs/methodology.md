# Benchmark methodology

## Comparison targets

The benchmark compares four targets in the same report:

| Site target | Product | Adapter directory |
| --- | --- | --- |
| `0waf` | 0waf | `targets/0waf/` |
| `safeline` | SafeLine CE | `targets/safeline/` |
| `aawaf` | 宝塔 aaWAF | `targets/baota-aawaf/` |
| `modsecurity` | ModSecurity + OWASP CRS | `targets/nginx-modsecurity/` |

All four must be present in the same report. A report with fewer than four
targets, missing exact version/digest evidence, missing ruleset/dataset
metadata, or unrun metrics is partial and cannot be imported into
`0waf-site`.

An optional `native_nginx` object may accompany a complete four-target report
as a no-WAF performance reference. It is measured with the same disposable
upstream, client concurrency, BlazeHTTP corpus, synthetic scenarios, and
pinned worker count (default 12), using the official `nginx:1.30.9` image.
Because Nginx has no WAF, attack requests are forwarded and measured
detection is 0%; the baseline never substitutes for any required WAF target.

## Latest-version resolution and reproducible evidence

Formal runs resolve the latest official artifact for every target and record
exact, immutable evidence:

- **0waf**: latest public image (`0waf/0waf:latest` by default), actual image
  ID/digest, resident NGINX version, and the external rules catalog source,
  version, and SHA-256.
- **SafeLine CE**: official public compose file, every component image's image
  ID/digest and version, and the exact version read from the
  `safeline-mgt` image.
- **宝塔 aaWAF**: official latest program and image packages, each package
  SHA-256, `console/.ver`, bundled engine/rules version, and every embedded
  image's config-verified image ID and repo tags.
- **ModSecurity + OWASP CRS**: latest rolling official image, image digest,
  probed ModSecurity version, CRS version, nginx version, and rule count.

Online runs refresh floating tags/URLs. For offline or pinned review, the
operator can set an explicit image/URL/local package override; the report
records the original source, override origin, and resolution timestamp.
Upstream release versions are not hardcoded in manifests or adapters.
Before formal six-target runs, `scripts/check-upstreams.py` (or
`bench-matrix.py --check-upstreams`) checks SecVec tags, SafeLine compose
SHA-256, aaWAF package metadata, the ModSecurity image digest, and the latest
stable Nginx tag against the reference report. An interrupted matrix may be
resumed with `--resume-run` only when the target, dataset, tool, environment,
and CPU-partition fingerprint is unchanged; completed checkpoints are recorded
in report provenance.

## Single-host measurement model

- Client load generator, WAF target, and disposable HTTP upstream run on the
  same self-hosted workstation on loopback or host-network ports.
- Only one comparison target may be active at a time. A persistent lease
  blocks starting a second target until the first is stopped or cleaned up.
- The target is configured to forward allowed traffic to the disposable
  upstream; direct baseline/allow/block smoke checks validate that traffic
  reaches the WAF before corpus/performance measurement.
- All four Nginx-family targets use the same pinned `worker_processes` value
  (`--nginx-workers`, default 12). The suite observes worker process counts
  after start, aborts the run if the count cannot be read or differs from the
  configured value, and records the observed counts in report provenance.
  CPU affinity/cpuset limits alone are not used to control Nginx
  `worker_processes auto`, because these Nginx/Tengine/OpenResty images count
  online host CPUs rather than the container cpuset.
- Benchmark configurations normalize `client_body_buffer_size` to `20m`,
  `client_header_buffer_size` to `8k`, and `large_client_header_buffers` to
  `4 64k` for 0waf, SafeLine CE, aaWAF, ModSecurity, and the native Nginx
  baseline. Without body-buffer normalization, Nginx's default 16 KiB client
  body buffer causes 64 KiB and larger bodies to spill to temp files, adding a
  fixed latency that dominates the 64 KiB synthetic scenario and differs
  across products' package defaults (aaWAF ships a 10 MiB buffer). Without
  header-buffer normalization, products with different package header limits
  reject different corpus requests before reaching detection logic. This is a
  benchmark profile, not a product default recommendation.
- Upstream keep-alive pools of 128 connections are used for 0waf, aaWAF,
  ModSecurity, and native Nginx in the benchmark profile. SafeLine uses its
  packaged detector/upstream path.
- All samples are replayed from the same loopback client. Stateful single-IP
  rate limits and persistent IP bans that assume distinct client addresses are
  disabled for aaWAF, and aaWAF's silent-drop `444` block transport is mapped
  to its configured HTTP 403 block response so block decisions are observable
  and comparable across targets. Detection rules themselves are unchanged.
- Results are machine-specific descriptive baselines, not an SLO or general
  product ranking.

## Synthetic GET/POST scenarios

The live suite runs five `loadgen` scenarios by default (`--no-synthetic`
disables them): `benign_get` (`GET /`, expects 200), `attack_get` (SQL
injection GET, expects 403 for WAF targets and 200 for the native Nginx
baseline, which has no WAF), and `body_4k_allow`, `body_64k_allow`, and
`body_1m_allow` (benign `application/x-www-form-urlencoded` POST bodies of
4 KiB, 64 KiB, and 1 MiB, expecting 200). By default all targets use 64
concurrent keep-alive connections, a 2-second warmup per target, and a
10-second run per scenario; `--synthetic-concurrency`,
`--synthetic-warmup`, `--synthetic-duration`, and `--synthetic-timeout`
override these values.

Each scenario records requests per second, elapsed seconds, total/completed/
error request counts, HTTP status counts, and latency mean/p50/p95/p99 for all
four targets. Peak RSS is sampled across all synthetic scenarios. The
normalized record is stored in `summary.json` as `synthetic` and pinned by a
canonical JSON `sha256`; individual raw scenario files are retained outside
the repository (for example with `--raw-dir`) and their SHA-256 hashes are
recorded in `synthetic.rawResults`.

## Environment capture

Every report records host identity, CPU model/count, memory, kernel, Docker
server version, CPU affinity/cpuset, benchmark origin, and upstream
description. Host paths, credentials, internal network addresses, and
third-party secrets must not appear in reviewed reports.

## BlazeHTTP dataset and scopes

- **Dataset**: BlazeHTTP, pinned to a public release (currently `v0.3.0`,
  fetched by `scripts/fetch-blazehttp-corpus.sh` into ignored `.data/`).
- **Full scope**: every valid corpus sample (`.black`/`.white`), no
  exclusions. This is the primary scope.
- **Effective scope**: full scope minus only explicitly documented exclusions
  (for example malformed body framing or URL fragments that cannot be replayed
  faithfully). Exclusions are listed and never removed from full scope.
- **Dataset hash**: deterministic SHA-256 over sorted per-file hashes and
  relative paths of corpus samples; full and effective scopes each record
  sample counts and hashes.
- **Classification**: black samples are expected to be blocked; white samples
  are expected to be allowed. Report true positive, false negative, false
  positive, true negative, detection rate, false positive rate, and accuracy.
- **Conservative errors**: timeouts, resets, and protocol errors in the primary
  metric are treated as non-blocks, so unresolved malicious samples count as
  misses rather than passes. Valid-response-only figures may be reported as a
  secondary view but must not replace the conservative metric silently.
- **No-WAF native baseline**: native Nginx forwards both benign and attack
  requests, so its recorded detection rate is 0% and its accuracy equals the
  white-sample share. It is a throughput/latency/memory reference, not a
  protection-capability result.

No corpus data is committed to this repository. Reviewed, sanitized formal
reports under `reports/` contain measurements from real runs only.

## Supplementary external test sets and SecVec target

In addition to the primary BlazeHTTP dataset, `waf-bench` can ingest pinned
public test sets into deterministic `.wbcorpus` packs. WCP and GoTestWAF are
the default external test sets; the public SecVec wild payload pack is also
available explicitly. All are supplementary: the four-target completeness
gate and `0waf-site` import stay BlazeHTTP-primary, while per-set results are
recorded separately.

- **WCP** (`openappsec/waf-comparison-project`) combines 1,040,242 legitimate
  white requests and 73,924 malicious black requests from the pinned
  `legitimate.zip` and `malicious.zip` archives. JSON request objects are
  serialized as raw HTTP/1.1; `Host` is normalized to `waf-bench.invalid`
  (matching WCP's Host stripping), URLs are requoted like
  `requests.utils.requote_uri`, and `Content-Length` is recomputed from the
  UTF-8 body.
- **Optional SecVec wild pack** (`yaklang/secvec`) uses the public
  `examples/datasets/wild_github_benchmark.jsonl` `wild_holdout` split
  (1,709 `Atk*` black / 1,845 `Benign*` white). Because SecVec's native
  benchmark is payload-level, each payload is projected into a canonical HTTP
  form request (`POST /` with `input=<percent-encoded payload>`) for WAF
  replay. This is a `waf-bench` projection, not SecVec's detector benchmark;
  the separate `secvec-corpus` evaluation panels referenced by SecVec tooling
  are not part of the pinned repository or reconstructed here. Selecting
  `--dataset secvec` does not add the SecVec target.
- **GoTestWAF** (`wallarm/gotestwaf`) materializes 679 attack and 141
  legitimate HTTP requests using GoTestWAF's own loader, encoders,
  placeholders, and `config.yaml` headers. GraphQL tests assume availability at
  `/` (matching `--skipGraphQLCheck`); two gRPC combinations are excluded
  because no gRPC endpoint is configured. Crypto-random parameter, header,
  SOAP element, and multipart-boundary tokens are replaced with fixed
  same-length tokens so repeated builds are byte-identical.

All external packs use the same raw HTTP replay, conservative HTTP 403 block
classification, unresolved-as-non-block accounting, pinned worker count,
disposable upstream, and RSS sampling as BlazeHTTP. Full and effective scopes
are recorded with deterministic record hashes. When attached to a formal
four-target report with `--extra-corpus NAME=PATH`, their metrics are stored
under `datasets[].results`; top-level `metrics` remain the BlazeHTTP primary
metrics. A standalone `scripts/bench-test-sets.py` bundle is explicitly marked
`formal_report: false` / `site_importable: false`.

The supplementary **SecVec target** (`--targets secvec`) is a separate
integration of the pinned `github.com/yaklang/secvec@v0.4.2` module. The
harness compiles a small HTTP/1.1 reverse proxy with `CGO_ENABLED=0` and
`-tags minirehs_regions`, reads complete raw wire requests over TCP, scans
them with SecVec `HTTPWorker` (`HTTPWire1`), returns HTTP 403 when the
configured decision fires, and forwards allowed requests to the same
disposable upstream as the WAF targets. The default block decision is
SecVec's native `DetectionResult.Alert`; `--secvec-block-mode would_block`
selects the shadow `WOULD_BLOCK` policy. SecVec is a single Go process and
does not define Nginx `worker_processes` or a worker count. Under 12-core
pinning the Go runtime observes the affinity and reports `GOMAXPROCS=12`.
SecVec v0.4.2's default detector admits at most 128 KiB of field payload and
128 KiB of
decoded data per request; a 1 MiB single form field is omitted and marked
`Review/Incomplete` (not `Alert`) in the default `alert` mode, so its 1 MiB
POST result does not represent full-body inspection. Its HTTP parser matches the
Nginx benchmark header limits (64 KiB request line, 64 KiB per header line,
256 KiB total headers; 414 for an oversized request line, 400 for invalid
percent escapes in the URI path). SecVec RSS is measured from
`/proc/<pid>/status` (`VmRSS`) and labeled accordingly. The SecVec target is
supplementary and never substitutes for an official four-target BlazeHTTP
report.

## Performance metrics

For each target, the unified report records:

- **Detection / false positive rate / accuracy** from BlazeHTTP.
- **RPS** for a clearly identified keep-alive scenario.
- **Latency** in milliseconds: mean, p50, p95, p99.
- **RSS** in KiB for the target process/container.

The scenario, request concurrency, duration, and target image/version are part
of the run provenance or raw result metadata. Different measurement
methodologies must not be mixed silently into one metric field.

## Null and unrun semantics

A metric is represented as an object:

```json
{
  "status": "measured",
  "value": 0.75
}
```

or, when not executed:

```json
{
  "status": "not_run",
  "value": null,
  "reason": "performance scenario not executed"
}
```

- `status` is one of `measured`, `not_run`, `error`, `not_applicable`.
- Only `measured` may have a numeric value; all other statuses require
  `value: null` and a reason for `not_run`/`error`.
- Unrun or missing data is never represented as `0`, never treated as a pass,
  and prevents the report from being marked complete.

## Completeness gate

A report is complete only when all four targets, ruleset, BlazeHTTP
full/effective scopes, environment, provenance/hashes, and measured metrics
are present and valid. The generator recomputes completeness and cannot be
forced to write an incomplete report as complete. The validator rejects a
report that claims completion without complete evidence, and site-entry
generation refuses incomplete reports.
