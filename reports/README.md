# Reports

This directory holds reviewed, sanitized formal benchmark reports. Actual
measurements must be produced on a self-hosted workstation and reviewed before
being added; generated report directories remain ignored until then.

## Required report bundle

Each formal report directory contains three required files plus an optional
site import index:

```text
reports/<run-id>/
├── summary.json        # unified four-target report (schema/report.schema.json)
├── manifest.json       # file list, sizes, and SHA-256 hashes (schema/manifest.schema.json)
├── report.md           # human-readable rendering; missing values are NOT RUN/null
└── site-entry.json     # optional; only for a complete report; 0waf-site-compatible array
```

`summary.json` is the source of truth. `manifest.json` pins the exact bytes of
`summary.json`, `report.md`, and (when present) `site-entry.json`.
`site-entry.json` is a one-element JSON array that can be merged into
`0waf-site/src/data/benchmarks/reports.json` after review.

## Complete report rules

A report is **complete** only when all of the following are true:

- `schema_version` is `1`, `run_id` and `date` are valid.
- `environment` records non-empty `host`, `cpu`, `memory`, `kernel`, `docker`,
  `cpuset`, `origin`, and `upstream`.
- `targets` contains exactly the four targets `0waf`, `safeline`,
  `baota-aawaf`, and `nginx-modsecurity`, each with product, exact version,
  immutable digest/SHA-256, image/package source evidence, resident version,
  rules version, version evidence, and resolution timestamp.
- `0waf` has an external `ruleset` source, exact version, and 64-hex SHA-256;
  `ruleset.sha256` matches the 0waf target rules hash.
- `datasets` includes BlazeHTTP with exact version, source, sample count,
  SHA-256, and both `full` and `effective` scope counts/hashes.
- `datasets` may include supplementary `.wbcorpus` entries with per-target
  `results` from `--extra-corpus NAME=PATH`; they are recorded for comparison
  only and do not replace the BlazeHTTP requirement or alter site import.
- `metrics` has measured values for all four targets for detection, false
  positive rate, accuracy, RPS, latency (mean/p50/p95/p99), and RSS.
  Unrun/absent metrics must use `status` (`not_run`, `error`, or
  `not_applicable`) with `value: null` and a reason; they make the report
  partial and are never treated as zero or as a pass.
- `provenance` and `hashes` identify inputs/raw results with SHA-256 hashes.
- `synthetic` may record the five GET/POST synthetic scenarios for all four
  targets with observed workers, peak RSS, raw-result hashes, and a canonical
  JSON `sha256`; it is omitted when `--no-synthetic` is used.
- `native_nginx` may optionally carry a measured no-WAF native Nginx baseline
  (version, digest, workers, BlazeHTTP metrics, synthetic GET/POST scenarios,
  and raw hashes). It is exported as `nativeNginx` in `site-entry.json` but
  never substitutes for any of the four required WAF targets.

An incomplete report is always marked `status: "partial"`, `complete: false`.
It cannot be marked complete, cannot be marked `importable`, and cannot be
converted to a site import entry.

## Generating and validating

Generate a bundle from a raw input JSON (built from actual adapter resolutions
and measured results; never hand-write numbers):

```sh
python3 tools/generate_report.py \
  --input /path/to/run-input.json \
  --output-dir /path/to/report-dir
```

Add `--require-complete` to fail when the input is incomplete. Add
`--collect-environment` to fill missing environment fields from the local host
and Docker (the recorded workstation values always take precedence).

Validate an existing report directory or summary file:

```sh
python3 tools/validate_report.py --help
python3 tools/validate_report.py reports/<run-id>
python3 tools/validate_report.py --allow-incomplete /path/to/partial-summary.json
python3 tools/validate_report.py reports/<run-id> --emit-site-entry /tmp/site-entry.json
```

By default validation requires a complete four-target report and exits 0 only
when the summary, manifest, Markdown report, hashes, and any present site entry
all pass. `--allow-incomplete` validates a partial draft but still refuses site
import.

## 0waf-site field mapping

| `summary.json` | `site-entry.json` (`reports.json` entry) |
| --- | --- |
| `run_id` | `id` |
| `date` | `date` |
| relative path to `summary.json` | `reportPath` |
| `targets[].product` | `versions[].name` |
| `targets[].version` | `versions[].version` |
| `targets[].digest` | `versions[].digest` |
| `targets[].name` / `.site_target` | `versions[].target` (`0waf`, `safeline`, `aawaf`, `modsecurity`) |
| `ruleset.source` / `.version` / `.sha256` | `ruleset.source` / `.version` / `.sha256` |
| `environment.host` / `cpu` / `memory` / `kernel` / `docker` / `cpuset` | `environment.*` (same six keys) |
| `metrics` (per target, minus container names/method) | `metrics` keyed by site target |
| `provenance.scenario.observed_worker_processes` | `workerProcesses` keyed by site target |
| `native_nginx` | `nativeNginx` (optional metrics, synthetic scenarios, workers, raw hashes) |
| `synthetic` | `synthetic` (same record and canonical `sha256`) |
| SHA-256 of `summary.json` bytes | `sha256` |

The generated site entry is validated against the same rules used by
`0waf-site/scripts/validate-benchmarks.mjs` (four targets in exact order,
exact versions, valid hashes, safe relative `reportPath`, and no links to
private or non-public 0waf repositories).

## Repository hygiene

- Do not commit benchmark inputs, corpora, third-party images/packages,
  vulnerability rules, generated Packs, secrets, or local absolute paths.
- `.gitignore` ignores generated report directories; only this README is
  tracked by default. A reviewed report must be added deliberately after
  review and validation.
