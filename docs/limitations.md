# Limitations and pending work

## Benchmark execution

- Real Docker comparison runs, performance measurements, and BlazeHTTP
  full-corpus measurements must be executed on a self-hosted workstation with
  network access, Docker, Go, external rules, and an external BlazeHTTP corpus.
  Unit tests and CI never fabricate benchmark numbers.
- `scripts/bench-four-targets.py` automates the four-target live run, including
  SafeLine console site bootstrap, aaWAF benchmark vhost generation, allow/block
  smoke checks, RSS sampling, cleanup, and report validation. Report bundles
  still require operator review before publication.
- The harness allocates target/management/SSL ports on loopback and binds the
  disposable upstream to loopback for 0waf, ModSecurity, and aaWAF; aaWAF's
  generated benchmark vhost listens only on `127.0.0.1`. SafeLine's console
  rejects loopback upstream addresses, so only SafeLine uses an ephemeral
  upstream listener on a non-loopback host IPv4 and selects an unused private
  compose subnet.

## Host-network exposure and isolation

- SafeLine Tengine, aaWAF OpenResty/management console (default 8379), and
  the official ModSecurity nginx image may still listen on host-network
  interfaces because their upstream templates bind all addresses. Treat the
  benchmark workstation as a disposable, isolated host during a run.
- Prefer a dedicated VM, network namespace, or host firewall policy that
  rejects non-loopback inbound traffic to target, management, and upstream
  ports. For example, review and adapt a targeted nftables rule before use:

  ```sh
  # Drop external access to common WAF/console ports; keep loopback allowed.
  nft add rule inet filter input iif != "lo" tcp dport { 80, 443, 8379, 9443 } drop
  ```

  Allocated ephemeral target/upstream ports vary per run; restrict the host's
  inbound default policy or use a namespace/VM instead of relying only on
  fixed-port rules. Do not expose these ports to untrusted networks.
- The disposable Go `upstream` defaults to 256 concurrent connections, 4 MiB
  per request body, 4 GiB cumulative body per connection, 1 TiB cumulative
  process body budget, and a 15-second idle timeout. The limits are flags
  (`-max-connections`, `-max-request-bytes`, `-max-connection-bytes`,
  `-max-total-bytes`, `-idle-timeout`) rather than benchmark profile knobs.
  The four-target and native-Nginx runners pass `-idle-timeout 5m` so slow
  high-latency targets do not fail with spurious 502 responses when reusing
  an upstream keepalive connection.

## Version evidence

- The 0waf default image is the rolling `latest` tag. If an image exposes no
  version label, version file, or contract metadata, the adapter reports
  `version: null` and the report remains partial rather than guessing.
- SafeLine uses the official compose file's latest image tag and reads the
  exact version from the `safeline-mgt` image. The official compose layout uses
  host networking for Tengine; operators must avoid 80/443 conflicts.
- SafeLine's GPL compose/source is fetched at runtime and never copied into
  this repository. Any future changes to the official compose variable layout
  may require updating the adapter's explicit variable whitelist. The default
  compose URL is rolling `latest`; online runs must provide a pinned SHA-256
  or explicitly opt in to trusting the unpinned source, and compose policy
  validation rejects privileged containers, dangerous capabilities, devices,
  and host mounts outside the adapter runtime directory.
- SafeLine `.env` values reject CR/LF and control characters and are quoted
  using Compose env-file rules; `.env`, compose, compose cache, and launch
  metadata are created atomically with `0600` permissions through
  unpredictable temporary files. `SAFELINE_DIR` must stay inside the adapter
  runtime directory and may not be a symlink. The local console client uses
  TLS verification by default and connects only to a loopback IP without
  environment proxies or redirects; self-signed consoles require an explicit
  CA (`WAF_BENCH_SAFELINE_TLS_CA`), certificate SHA-256 pin
  (`WAF_BENCH_SAFELINE_TLS_CERT_SHA256`), or explicit controlled opt-in
  (`WAF_BENCH_SAFELINE_TLS_INSECURE=1`).
- aaWAF's official packages are large (hundreds of megabytes) and are cached
  only under ignored/external paths. Package layout changes could require
  updating archive inspection. Archive inspection/extraction rejects
  non-regular/non-directory members and enforces hard limits on total bytes,
  single-member size, member count, path depth, nested-archive count,
  temporary-directory bytes, and total processing time.
- aaWAF is evaluated with its runtime benchmark profile (CC and single-IP
  attack-count/drop bans disabled; silent `444` blocks mapped to its
  configured 403 block response) because the corpus is replayed from one
  loopback IP. Results describe per-request detection with that profile, not
  aaWAF's default stateful IP-ban behavior.
- ModSecurity's official `nginx` tag is rolling; reproducibility relies on
  recording the resolved image digest, ModSecurity version, CRS version, and
  rule count. The adapter does not compute a separate CRS rules tree hash.

## External test sets

- WCP, GoTestWAF, and optional SecVec wild-pack inputs are fetched only into
  ignored `.data/` or external paths. Upstream corpora, source checkouts,
  generated `.wbcorpus` packs, and raw results are never committed. Operators
  must comply with each upstream license, including SecVec's
  AGPL-3.0-only/commercial terms.
- WCP requests are reconstructed from JSON (`method`, `url`, `headers`,
  `data`), not captured wire bytes. `Host` is normalized to
  `waf-bench.invalid`, URLs are requoted, and `Content-Length` is recomputed.
  Only recorded headers are serialized; `requests` client defaults (such as
  its own `User-Agent`, `Accept`, or `Accept-Encoding`) are not synthesized.
  Large legitimate bodies (up to about 108 MB) may exceed a target's body
  limit and return 413; those white samples remain non-blocks in conservative
  metrics.
- The optional SecVec wild payload pack is not the SecVec target. SecVec's
  native payload evaluation operates on payload text, so the public
  `wild_github_benchmark.jsonl` holdout is projected into HTTP form or query
  requests by `waf-bench`; it is not a replay of SecVec's native detector
  benchmark, and the separate `secvec-corpus` panels referenced by SecVec
  tooling are not part of the pinned repository or fetched here.
  Upstream notes that `wild_holdout` has been used for development regression,
  so it should not be treated as an untouched final holdout.
- GoTestWAF requests are materialized through GoTestWAF's own loader and
  request-generation code rather than sent by the GoTestWAF scanner. Crypto-
  random parameter names, header names, SOAP element names, and multipart
  boundaries are replaced with deterministic same-length tokens. GraphQL
  requests assume an endpoint at `/`; gRPC combinations are excluded because
  no gRPC endpoint/port is configured. GoTestWAF's own scanner may apply
  different session, delay, and unresolved-test handling than the replay
  metrics.
- External test-set results attached with `--extra-corpus` are supplementary.
  They do not change the BlazeHTTP-primary completeness gate or `0waf-site`
  import mapping; standalone `bench-test-sets.py` bundles are explicitly not
  site-importable.
- The supplementary SecVec target builds the pinned
  `github.com/yaklang/secvec@v0.4.2` Go module with `CGO_ENABLED=0` and
  `minirehs_regions`; it needs Go and either network access or a warm Go module
  cache. The wrapper uses the module's wire detector over a real loopback TCP
  HTTP/1.1 listener, proxies allowed requests to the disposable upstream, and
  returns 403 on native `Alert` by default. Automatic blocking is outside
  SecVec's own validation scope, so the benchmark decision is an explicit
  harness policy rather than a vendor-recommended production threshold;
  `would_block` is available for the stricter shadow policy. Reviews are not
  counted as blocks.
- SecVec is a single Go process and does not use Nginx `worker_processes`.
  Under 12-core pinning the Go runtime observes the affinity and reports
  `GOMAXPROCS=12`; Go may use additional runtime/syscall threads. SecVec
  reports no worker count. SecVec v0.4.2's default detector admits at most
  128 KiB of field payload and 128 KiB of decoded data per request. A 1 MiB
  single form field is omitted, marked `Review/Incomplete` with
  `HTTPPayloadLimit`, and does not set native `Alert` in `alert` mode, so a
  1 MiB POST throughput result is not full-body detection. SecVec RSS is
  measured from `/proc/<pid>/status`
  (`VmRSS`), whereas containerized WAFs use Docker `MemUsage`. Requests over
  the default 16 MiB limit return 413 before scanning. The proxy mirrors the
  Nginx benchmark header limits (64 KiB request line/header line, 256 KiB
  total) and returns 414 for an oversized request line and 400 for invalid
  percent escapes in the URI path. SecVec results are supplementary and never
  enter the formal four-target completeness gate or `0waf-site` import.

## Report completeness

- A complete report requires measured values for every required metric for
  every target. Unrun metrics must use `status: not_run` with `value: null` and
  make the report partial; partial reports cannot be imported into
  `0waf-site`.
- The validator enforces structure and completeness, but it cannot determine
  whether externally supplied raw results were genuinely produced. Operators
  must retain raw results and review them before publishing a report.
- Cross-field validation binds target versions/digests to the primary image,
  package, and version-evidence records, requires SafeLine's seven component
  roles to be present exactly once, and checks synthetic `status_counts`
  totals and worker counts against request counters and provenance.
- Dataset `effective` exclusions are explicit inputs from the replay analysis;
  the report helper computes counts/hashes for a given exclusion list but does
  not autonomously decide which corpus samples are invalid.

## Repository and licensing boundaries

- This repository never commits corpora, vulnerability rules, third-party
  images, downloaded SafeLine/aaWAF packages, generated Packs, or secrets.
  Reviewed, sanitized formal report bundles under `reports/` are committed
  after validation and contain measurements from real runs only.
- No GPL-3.0-or-later analysis workspace code or documentation is copied into
  this Apache-2.0 repository. Public benchmark facts and interfaces are
  implemented independently.
- Official public sources are fetched or resolved at runtime; public docs and
  reports must not link private repositories or non-public 0waf repository
  paths.
- Public-boundary URL checks normalize host case, trailing DNS dots, default
  ports, percent-encoded paths, duplicate slashes, and GitHub raw/API/SSH URL
  forms before applying the public 0waf repository allowlist; the checker also
  scans binary files and symlink targets. Generated `report.md` fields escape
  Markdown/HTML metacharacters, and public `reportUrl` values reject userinfo,
  private/loopback/link-local/multicast/reserved addresses, and IPv4-mapped
  IPv6 addresses.
- Benchmark NGINX/container runtime directories are private to the host
  harness (`0700`), container-managed error logs are read without following
  symlinks, and host-managed `container.log` diagnostics are written to a
  separate host-only directory using atomic replacement.

## Go tooling

- The repository pins the published `github.com/0waf/0waf v0.1.13` module. For
  local module development, use a temporary `go.work` outside the repository
  with a version-specific local replace if needed.
