# Reports

This directory holds reviewed, sanitized formal benchmark reports. Actual
measurements must be produced on a self-hosted workstation and reviewed before
being added; generated report directories remain ignored until then.

## Required report bundle

Each formal report directory contains three required files plus an optional
site import index:

```text
reports/<run-id>/
├── summary.json        # unified six-target matrix report (source of truth)
├── manifest.json       # file list, sizes, and SHA-256 hashes
├── report.md           # human-readable rendering
└── site-entry.json     # optional; complete reports only; 0waf-site-compatible array
```

`summary.json` is the source of truth. `manifest.json` pins the exact bytes of
`summary.json`, `report.md`, and (when present) `site-entry.json`.
`site-entry.json` is a one-element JSON array that can be imported into
`0waf-site/src/data/benchmarks/reports.json` after review.

## Complete report rules

A unified matrix report is **complete** only when all of the following are
true:

- `kind` is `waf-bench-matrix-report`, `schema_version` is `1`, `run_id` and
  `date` are valid, and `complete` / `site_importable` are both `true`.
- `targets` contains exactly the six targets `0waf`, `secvec`, `safeline`,
  `aawaf`, `modsecurity`, and `nginx`, each with exact version, immutable
  digest/SHA-256, execution model, cache-reuse state, and role. Nginx-family
  targets record `worker_processes`; SecVec is a single Go process and omits
  `worker_processes`.
- `datasets` contains exactly the four replay workloads `blazehttp`, `wcp`,
  `secvec`, and `gotestwaf`, each with version, source, sample counts,
  SHA-256, and complete measured metrics for all six targets.
- Every target result has measured detection, false-positive rate, accuracy,
  RPS, latency (mean/p50/p95/p99), and RSS; unrun or missing metrics are
  rejected for complete reports.
- `synthetic` contains the five scenarios `benign_get`, `attack_get`,
  `body_4k_allow`, `body_64k_allow`, and `body_1m_allow` for all six targets,
  plus Nginx-family observed workers, peak RSS, raw-result hashes,
  target-specific `limitations`, and a canonical JSON `sha256`. SecVec's
  limitations record its default 128 KiB payload/decode budget and mark the
  1 MiB POST scenario as incomplete (omitted field, `Review/Incomplete`,
  no native `Alert` in `alert` mode).
- `ruleset` records the external rules source, exact version, 64-hex SHA-256,
  and count; `0waf` always reruns while non-0waf targets may be reused only
  when their cache fingerprint matches exactly.
- `provenance` and `hashes` identify the command, CPU pinning, cache reuse,
  optional same-run resume state, optional upstream freshness results, inputs,
  and raw results with SHA-256 hashes.

Historical four-target report bundles remain valid under the legacy schema,
but the current comparison page and matrix importer consume complete
six-target matrix reports.

## Generating and validating

Generate a matrix bundle with the unified runner:

```sh
python3 scripts/bench-matrix.py \
  --targets all --datasets all \
  --rules /path/to/rules.json \
  --output-dir .data/matrix-runs/<run-id>
```

Validate an existing report directory or summary file:

```sh
python3 tools/validate_report.py --help
python3 tools/validate_report.py reports/<run-id>
python3 tools/validate_report.py --allow-incomplete /path/to/partial-summary.json
python3 tools/validate_report.py reports/<run-id> --emit-site-entry /tmp/site-entry.json
```

Validation checks the matrix or legacy schema, manifest hashes, Markdown
rendering, raw-result hashes, site-entry consistency, and public boundary
rules. `--allow-incomplete` validates a partial draft but still refuses site
import.

## 0waf-site field mapping

For a matrix report, `site-entry.json` maps `summary.json` as follows:

| `summary.json` | `site-entry.json` |
| --- | --- |
| `run_id` | `id` |
| `date` | `date` |
| relative path to `summary.json` | `reportPath` |
| SHA-256 of `summary.json` bytes | `sha256` |
| `targets[]` | `targets[]` with name, product, version, digest, process model, Nginx-family workers (omitted for SecVec), role, reuse |
| `datasets[]` | `datasets[]` with four replay workloads and six-target results |
| `synthetic` | `synthetic` with five scenarios, peak RSS, Nginx-family workers, inspection limitations, and hashes |
| `ruleset` | `ruleset` |
| `environment` | `environment` |
| `provenance` | `provenance` (command, CPU pinning, cache reuse) |

The generated site entry is validated against `0waf-site`'s schema rules:
six required targets, four replay datasets, five synthetic scenarios, exact
versions, valid hashes, safe relative paths, and no private or non-public
repository URLs.

## Repository hygiene

- Do not commit benchmark inputs, corpora, third-party images/packages,
  vulnerability rules, generated Packs, secrets, raw logs, or local absolute
  paths.
- `.gitignore` ignores generated report directories; only this README is
  tracked by default. A reviewed report must be added deliberately after
  validation.
