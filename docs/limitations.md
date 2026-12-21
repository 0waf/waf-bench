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
- SafeLine's official compose layout uses host networking and rejects loopback
  upstream addresses; the suite therefore uses a non-loopback host IPv4 for
  SafeLine/aaWAF upstreams and selects an unused private compose subnet.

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
- aaWAF's official packages are large (hundreds of megabytes) and are cached
  only under ignored/external paths. Package layout changes could require
  updating archive inspection.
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
- Benchmark NGINX/container runtime directories are private to the host
  harness (`0700`), container-managed error logs are read without following
  symlinks, and host-managed `container.log` diagnostics are written to a
  separate host-only directory using atomic replacement.

## Go tooling

- The repository pins the published `github.com/0waf/0waf v0.1.0` module. For
  local module development, use a temporary `go.work` outside the repository
  with a version-specific local replace if needed.
