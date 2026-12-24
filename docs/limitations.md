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

- The repository pins the published `github.com/0waf/0waf v0.1.10` module. For
  local module development, use a temporary `go.work` outside the repository
  with a version-specific local replace if needed.
