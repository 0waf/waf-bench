# Limitations and pending work

## Benchmark execution

- No live four-target measurement has been executed as part of this stage and
  no real benchmark numbers are committed.
- Real Docker comparison runs, performance measurements, and BlazeHTTP
  full-corpus measurements must be executed on a self-hosted workstation with
  network access, Docker, Go, external rules, and an external BlazeHTTP corpus.
- SafeLine and aaWAF require site/upstream configuration through their
  consoles/APIs before the proxy is a valid benchmark target; that bootstrap
  step is documented as pending workstation work.
- The aaWAF container start path and ModSecurity host-network configuration
  have not been validated end-to-end against live Docker in this stage. Treat
  their `start` paths as lifecycle skeletons until verified on a workstation.

## Version evidence

- The 0waf default image is the rolling `latest` tag. If an image exposes no
  version label, version file, or contract metadata, the adapter reports
  `version: null` and the report remains partial rather than guessing.
- SafeLine uses the official compose file's latest image tag and reads the
  exact version from the `safeline-mgt` image. The official compose layout uses
  host networking for Tengine; operators must avoid 80/443 conflicts.
- SafeLine's GPL compose/source is fetched at runtime and never copied into
  this repository. Any future changes to the official compose variable layout
  may require updating the adapter's variable defaults.
- aaWAF's official packages are large (hundreds of megabytes) and are cached
  only under ignored/external paths. Package layout changes could require
  updating archive inspection.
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
  images, downloaded SafeLine/aaWAF packages, generated Packs, secrets, or real
  benchmark results.
- No GPL-3.0-or-later analysis workspace code or documentation is copied into
  this Apache-2.0 repository. Public benchmark facts and interfaces are
  implemented independently.
- Official public sources are fetched or resolved at runtime; public docs and
  reports must not link private repositories or non-public 0waf repository
  paths.

## Go tooling

- The `github.com/0waf/0waf v0.1.0` module tag is not published yet; local
  validation requires a temporary `go.work` outside the repository with a
  version-specific local replace.
