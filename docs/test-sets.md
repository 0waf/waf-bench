# External test sets and the SecVec HTTP target

`waf-bench` distinguishes two public evaluation inputs:

- **Test sets**: WCP and GoTestWAF are the default external HTTP corpora.
  The public SecVec wild payload benchmark is also available as an optional
  `.wbcorpus` pack, separate from the SecVec target.
- **SecVec target**: `yaklang/secvec` is also built and run as a supplementary
  full-HTTP/1.1 target alongside 0waf and the other WAF products.

| Pack ID | Kind | Upstream | Pinned revision | Local inputs | Default samples | Upstream license |
| --- | --- | --- | --- | --- | --- | --- |
| `wcp` | test set | [openappsec/waf-comparison-project](https://github.com/openappsec/waf-comparison-project) | `8ec8263eebba76816601f7c7052f8ffb83e31312` | `legitimate.zip` + `malicious.zip` | 1,040,242 white / 73,924 black | Apache-2.0 (legitimate dataset and tooling); malicious collection assembled by MGM, mostly MIT |
| `gotestwaf` | test set | [wallarm/gotestwaf](https://github.com/wallarm/gotestwaf) | `v0.5.11` (`5daeba073823a57e79ba922beef0c2d92a8dd776`) | `testcases/` + `config.yaml` | 141 white / 679 black | MIT |
| `secvec` | optional wild payload pack | [yaklang/secvec](https://github.com/yaklang/secvec) | `v0.4.2` (`12ace4f4ad8f9eb1ce510e5861146fae7bc967d5`) | `examples/datasets/wild_github_benchmark.jsonl` | 1,845 white / 1,709 black (`wild_holdout`) | AGPL-3.0-only OR Yaklang commercial; third-party fixtures retain upstream terms |

The upstream code, corpora, and rules are never committed to this repository.
All downloads and generated packs stay under ignored `.data/` paths or another
external directory. Public-boundary checks treat the repository contents only;
operators are responsible for complying with each upstream license for local
use.

## SecVec full-HTTP target

The supplementary `secvec` target uses the pinned Go module
`github.com/yaklang/secvec@v0.4.2` (commit
`12ace4f4ad8f9eb1ce510e5861146fae7bc967d5`). At run time `waf-bench` writes a
small Go wrapper from `tools/secvec_http_server.go.tmpl` into a temporary
directory, verifies the module checksum, and builds it with `CGO_ENABLED=0`
and `-tags minirehs_regions`. Neither SecVec source, model data, nor the
compiled binary is committed.

The wrapper is a real TCP HTTP/1.1 reverse proxy, not a function-level
detector benchmark:

- it reads one complete HTTP/1.1 wire request at a time, including
  `Content-Length`, chunked bodies, trailers, keep-alive, and `HEAD`
  semantics;
- it feeds the complete raw wire bytes to SecVec `HTTPWorker.Inspect` with
  `Representation=HTTPWire1` and `HTTPInputComplete`, using one workspace per
  lane and a shared immutable `HTTPPlan`;
- the default `--secvec-block-mode alert` returns HTTP 403 when SecVec's
  native `DetectionResult.Alert` is true; `would_block` selects the stricter
  shadow `WOULD_BLOCK` policy, and reviews alone do not block;
- blocked requests are not forwarded; allowed requests are proxied to the
  same disposable loopback upstream used by the other targets;
- the parser mirrors the Nginx benchmark header limits: 64 KiB request line,
  64 KiB per header line, and 256 KiB total headers; an oversized request line
  returns HTTP 414, and invalid percent escapes in the URI path return HTTP
  400 before forwarding;
- requests larger than `--secvec-max-request-bytes` (16 MiB by default) return
  HTTP 413 before scanning.

For a fair comparison, `scripts/bench-test-sets.py` defaults to 12 client
keep-alive connections (`--concurrency 12`) and 12 Nginx-family workers
(`--nginx-workers 12`). Nginx-based targets run 12 verified
`worker_processes`; SecVec is a single Go process without a
`worker_processes` or worker-count setting (`GOMAXPROCS` follows the pinned
CPU affinity). SecVec v0.4.2's default detector has a 128 KiB field/decode
budget; a 1 MiB single form field is omitted and reported as
`Review/Incomplete` rather than `Alert` in the default `alert` mode.
Targets are also strictly pinned to 12 physical cores by default, while the
replay client and disposable upstream use complementary logical CPUs. The
replay client runs under `taskset`, and the runner verifies container cgroup
cpusets and all target/upstream thread affinities before and after every
corpus. Use `--pin-cores N` to choose a different physical-core count or
`--no-pin-cores` to disable strict pinning; on hosts with SMT, assigning all
physical cores to targets leaves the client on the sibling logical CPUs.
Every target in a run uses the same corpus selection, upstream, timeout,
replay tool, and conservative HTTP 403 classification; the values and
semantics are written to `provenance.scenario`.

SecVec RSS is sampled from `/proc/<pid>/status` (`VmRSS`), while containerized
WAF targets use Docker `MemUsage`; the method is recorded per metric. The
SecVec target is supplementary: it never relaxes the four-target BlazeHTTP
completeness gate and its results are not importable into `0waf-site`.

## What each corpus represents

### WCP

The WAF Comparison Project publishes two JSON request archives:

- `legitimate.zip`: SHA-256
  `58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778`
  (1,203,983,791 bytes; 692 JSON files; 1,040,242 requests).
- `malicious.zip`: SHA-256
  `131314e5c13b07ec686e6b16b8010008063d977b5ff8eb552819c138c00b7b2b`
  (452,537 bytes; 7 JSON files; 73,924 requests).

Each JSON object has `method`, `url`, `headers`, and `data`. The harness
serializes it to raw HTTP/1.1 while mirroring the upstream tool's request
semantics:

- the dataset `Host` header is dropped and replaced with
  `Host: waf-bench.invalid`, matching WCP's `send_request` behavior of removing
  the recorded Host before sending to a WAF URL.
- URL fragments are stripped and request targets are requoted with the same
  semantics as `requests.utils.requote_uri`.
- `Content-Length` is recomputed from the UTF-8 body and any recorded
  `Transfer-Encoding` is removed, producing well-framed requests.
- header values use Latin-1 when representable (matching Python
  `http.client`/`requests`) and UTF-8 otherwise.
- Only recorded headers are serialized; `requests` client defaults such as its
  own `User-Agent`, `Accept`, or `Accept-Encoding` are not synthesized.

The pack version string `wcp-2024-12-01+8ec8263` records the legitimate
archive's HTTP `Last-Modified` date (`2024-12-01`) together with the pinned
tooling revision; the malicious archive is `Last-Modified` `2023-07-17`. Both
archive byte streams are independently pinned by size and SHA-256.

The combined corpus contains 1,114,166 requests. A few legitimate upload
requests (including a `PUT`) have very large bodies (up to about 108 MB),
below the 128 MiB per-record pack/replay limit; WAF configurations with
smaller body limits may return 413. Because only HTTP 403 is classified as a
block, those white samples count as non-blocks in the conservative metrics.

WCP's own `send_request` helper retries a failed request up to three times and
also treats one vendor-specific rejection phrase as a block. `waf-bench`
replays each request once and classifies only HTTP 403 as a block, with
unresolved requests counted as non-blocks on the conservative basis.

### Optional SecVec wild payload pack

The public `wild_github_benchmark.jsonl` file is pinned by SHA-256
`9f0fc525b8ef02851bccc9555a4c6bf362cfe8199b360dfe5876816ba671d2c9`
(42,902,877 bytes). `build` defaults to the `wild_holdout` split (3,554
records: 1,709 `Atk*` and 1,845 `Benign*`); `wild_train` and `all` are also
available explicitly.

SecVec's native evaluation operates on payload text. Because `waf-bench`
replays HTTP against WAF products, each payload is projected into a canonical
HTTP request:

- default `--projection form`: `POST /` with
  `Content-Type: application/x-www-form-urlencoded` and
  `input=<percent-encoded UTF-8 payload>`;
- optional `--projection query`: `GET /?input=<percent-encoded payload>`.

This is a `waf-bench` projection, not SecVec's own detector benchmark, and it
should be reported as such. The separate `secvec-corpus` evaluation panels
referenced by SecVec tooling are not part of the pinned repository and are
not fetched or reconstructed here. SecVec's README also notes that
`wild_holdout` has since been used for development regression, so treat it as
a public regression panel rather than an untouched final holdout. This pack
is selected only with `--dataset secvec` or `--dataset all`; it is not the
SecVec target described above.

### GoTestWAF

GoTestWAF's default test cases are loaded through GoTestWAF's own loader,
encoders, placeholders, and `config.yaml` headers. A small helper
(`tools/gotestwaf_export.go.tmpl`) is copied into the pinned local checkout and
run with `go run`; it does not send network traffic. It materializes:

- 679 attack requests (`black`) across `owasp`, `owasp-api`, and `community`;
- 141 legitimate requests (`white`) from `false-pos`;
- 2 skipped gRPC combinations because no gRPC port/endpoint is configured.

GraphQL requests assume the endpoint is available at `/`, matching
GoTestWAF's `--skipGraphQLCheck` behavior. GoTestWAF uses fresh crypto-random
parameter names, header names, SOAP element names, and multipart boundaries
per run; the exporter replaces those tokens with fixed same-length tokens so
repeated corpus builds are byte-identical. Payloads, encoders, placement,
headers, and request framing otherwise come from GoTestWAF.

## Corpus pack format

Large test sets are stored as a single `.wbcorpus` file (format
`waf-bench-corpus-v1`) to avoid one file per request in WCP's million-request
case. Layout:

- 8-byte magic `WBCORP01` and a 4-byte big-endian header length (4096);
- space-padded UTF-8 JSON header containing dataset identity, counts, source
  and archive hashes, projection metadata, and section offsets;
- concatenated raw HTTP request bytes;
- concatenated UTF-8 record IDs;
- fixed 24-byte big-endian index entries:
  `uint64 data_offset`, `uint32 data_length`, `uint32 id_offset`,
  `uint32 id_length`, `uint8 label` (`0` white, `1` black), 3 reserved bytes.

The `records_sha256` field is computed over the write-order records using the
canonical framing `uint8 label`, `uint32 id_length`, `uint32 data_length`,
ID bytes, then raw request bytes. No timestamps or host paths are included, so
repeated builds from the same inputs are byte-identical. The replay tool loads
the pack index and IDs and uses `ReadAt` for request bodies, avoiding loading
the entire corpus data into memory.

## Commands

Fetch pinned upstream inputs into `.data/sources/<id>/`:

```sh
python3 scripts/fetch-test-sets.py list
python3 scripts/fetch-test-sets.py fetch wcp
python3 scripts/fetch-test-sets.py fetch gotestwaf
python3 scripts/fetch-test-sets.py fetch secvec
```

Build deterministic packs into `.data/corpora/<id>.wbcorpus`:

```sh
python3 scripts/fetch-test-sets.py build wcp
python3 scripts/fetch-test-sets.py build gotestwaf
python3 scripts/fetch-test-sets.py build secvec
python3 scripts/fetch-test-sets.py verify .data/corpora/wcp.wbcorpus --full
```

Fast local smoke packs without changing the full upstream inputs:

```sh
python3 scripts/fetch-test-sets.py build wcp --max-per-label 1000 \
  --out .data/corpora/wcp-smoke.wbcorpus --replace
python3 scripts/fetch-test-sets.py build secvec --max-per-label 500 \
  --out .data/corpora/secvec-smoke.wbcorpus --replace
```

Run WCP and GoTestWAF against 0waf and the SecVec full-HTTP target with 12
client connections and 12 Nginx-family workers:

```sh
python3 scripts/bench-test-sets.py \
  --targets 0waf,secvec \
  --datasets wcp,gotestwaf \
  --rules /path/to/rules.json \
  --concurrency 12 \
  --nginx-workers 12 \
  --output-dir .data/test-set-runs/local-0waf-secvec
```

SecVec-only runs do not require a 0waf rules catalog:

```sh
python3 scripts/bench-test-sets.py \
  --targets secvec \
  --datasets wcp,gotestwaf \
  --concurrency 12 \
  --output-dir .data/test-set-runs/local-secvec
```

Run a fast local sample or the full five-target supplementary comparison:

```sh
# quick local run with a proportional sample per corpus and target
python3 scripts/bench-test-sets.py \
  --targets 0waf,secvec \
  --datasets wcp,gotestwaf \
  --rules /path/to/rules.json \
  --limit 500 \
  --output-dir .data/test-set-runs/local-smoke

# full supplementary comparison: four WAF targets plus SecVec
python3 scripts/bench-test-sets.py \
  --datasets wcp,gotestwaf \
  --targets all \
  --rules /path/to/rules.json \
  --output-dir .data/test-set-runs/five-target
```

`--targets all` means 0waf, SafeLine CE, Baota aaWAF, ModSecurity + OWASP CRS,
and SecVec. `--datasets` defaults to `wcp,gotestwaf`; pass
`--datasets all` to also run the optional SecVec wild payload pack, or use
`--secvec-block-mode would_block` to test SecVec's stricter shadow policy.

The standalone runner writes `summary.json`, `report.md`, and `manifest.json`
with `formal_report: false` and `site_importable: false`. These results are
supplementary; they do not replace the four-target BlazeHTTP completeness
requirements and must not be imported into `0waf-site`.

To add external test sets to a formal four-target report, pass repeatable
`--extra-corpus NAME=PATH` arguments to `scripts/bench-four-targets.py` (or
`scripts/bench-release.py`). Each extra pack's per-target metrics are stored
under `datasets[].results` / `hashes.raw_results`; the top-level `metrics` and
four-target completeness rules remain BlazeHTTP-primary:

```sh
python3 scripts/bench-four-targets.py \
  --corpus .data/blazehttp/testcases \
  --extra-corpus wcp=.data/corpora/wcp.wbcorpus \
  --extra-corpus gotestwaf=.data/corpora/gotestwaf.wbcorpus \
  --extra-limit 2000 \
  --rules /path/to/rules.json \
  --output-dir reports/<run-id>
```

Omit `--extra-limit` for full external-corpus replay. When a limit is used,
the report records `sampling.limit` and per-target selected counts on each
supplementary dataset. The optional SecVec wild payload pack can also be
attached as `--extra-corpus secvec=.data/corpora/secvec.wbcorpus`, but the
SecVec engine itself is a supplementary target and is not added to the formal
four-target completeness gate.

## Updating pins

All test-set source URLs, revisions, expected archive hashes/sizes, split
counts, and generated-record counts live in `harness/test_sets.py`. The SecVec
target module version, commit, checksums, model verification, and wrapper
configuration live in `harness/secvec_target.py` and
`tools/secvec_http_server.go.tmpl`. When intentionally refreshing a pin:

1. update the revision/hash/size constants and any expected counts;
2. rebuild with `--replace`, and run `verify ... --full`;
3. run `python3 -m unittest discover -s tests -p 'test_*.py'`;
4. run `bash scripts/check-public-boundary.sh` before committing;
5. never commit `.data/`, `.wbcorpus`, upstream source checkouts, or raw
   results.
