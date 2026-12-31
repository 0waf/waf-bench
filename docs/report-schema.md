# Report schema and completeness

The report contract is implemented in `harness/report_schema.py` and
`harness/report.py`, documented by `schema/report.schema.json`,
`schema/manifest.schema.json`, and `schema/site-index.schema.json`, and exposed
through two CLIs:

```sh
python3 tools/validate_report.py --help
python3 tools/generate_report.py --help
```

## Bundle files

```text
summary.json     unified four-target report (source of truth)
manifest.json    file list, sizes, and SHA-256 hashes for the bundle
report.md        Markdown rendering; missing/unrun values shown as null/NOT RUN
site-entry.json  optional, only for a complete report; one-element array for 0waf-site
```

`manifest.json` pins `summary.json`, `report.md`, and (when present)
`site-entry.json` by relative path, byte size, and SHA-256. It carries the same
`run_id`, `date`, `status`, and `complete` values as `summary.json`.

## summary.json top-level fields

| Field | Requirement |
| --- | --- |
| `schema_version` | `1` |
| `kind` | `waf-bench-report` |
| `status` | `complete` or `partial` (must match computed completeness) |
| `complete` | boolean (must match computed completeness) |
| `run_id` | 3–128 characters of letters/digits/dot/underscore/hyphen |
| `date` | valid `YYYY-MM-DD` |
| `generated_at` | optional ISO-8601 timestamp |
| `completeness` | required in generated reports; lists required/present/missing targets, evidence, metrics, and computed `complete` |
| `environment` | non-empty `host`, `cpu`, `memory`, `kernel`, `docker`, `cpuset`, `origin`, `upstream` |
| `targets` | four target evidence objects (0waf, safeline, baota-aawaf, nginx-modsecurity) |
| `ruleset` | 0waf external rules: `source`, exact `version`, 64-hex `sha256`, optional `count` |
| `datasets` | at least BlazeHTTP with source, exact version, samples, 64-hex `sha256`, `scopes.full`, `scopes.effective` |
| `metrics` | per-target detection, false positive rate, accuracy, RPS, latency, RSS |
| `synthetic` | optional five-scenario GET/POST results for all four targets, peak RSS, observed workers, raw hashes, and canonical `sha256` |
| `native_nginx` | optional no-WAF native Nginx baseline (version, digest, source, workers, six measured metrics, synthetic scenarios, raw hashes) |
| `provenance` | tool, command, and input records with SHA-256 |
| `hashes` | ruleset, dataset, and raw-result hashes |

## Target entries

Every target entry contains:

- `name`: one of `0waf`, `safeline`, `baota-aawaf`, `nginx-modsecurity`
- `site_target`: mapped site identifier (`0waf`, `safeline`, `aawaf`,
  `modsecurity`)
- `product`: display product name
- `version`: exact, non-placeholder version (not `latest`/`unknown`/`TBD`)
- `digest`: immutable image digest or package SHA-256 (`sha256:<64hex>` or
  `<64hex>`)
- `digest_kind`: describes what the digest represents (e.g. repo digest,
  image ID fallback, package SHA-256)
- `source`: kind, reference/URL/filename, override origin, latest flag,
  resolution timestamp, and compose/package hash when applicable
- target-specific evidence:
  - 0waf: `image`, `images`, `resident` nginx version, external `rules` with
    `source`/`version`/`sha256`
  - SafeLine: `images` array for every compose component (role, ref, version,
    image ID, digest), primary `image`, `resident`, bundled rules version
  - aaWAF: `packages.cloudwaf` and `packages.images` with SHA-256/source,
    `version_file` (`console/.ver`), `images` with repo tags and config-verified
    image IDs, `resident`, engine/rules version
  - ModSecurity: `image`, `resident` ModSecurity version, `rules` CRS version
    and positive rule count
- `version_evidence`: non-empty array of concrete evidence strings
- `missing_evidence`: must be empty for completion
- `resolved_at`: ISO-8601 timestamp

Cross-field invariants bind `version`/`digest` to their primary evidence:

- 0waf and ModSecurity `image` records must match the target digest/version;
- SafeLine `images` must contain each required role (`mgt`, `detector`,
  `tengine`, `luigi`, `fvm`, `chaos`, `postgres`) exactly once, with `mgt`
  matching the target digest/version and `detector` matching the rules
  version/digest; a supplied primary `image` must match the `mgt` record;
- aaWAF target digest must match `packages.cloudwaf.sha256`, target version
  must match `version_file.value` and `resident.version`, `rules.version` must
  match `resident.engine_version` / `rules.version_file.value`, and image
  records with
  `digest_kind=image_id` must match their image ID;
- `version_evidence` must mention the target version, and full image records
  must agree with any supplied `repo_digest`.

## Metrics semantics

Each target's metrics object contains:

`detection`, `false_positive_rate`, `accuracy`, `rps`, `latency_ms`,
`rss_kib`.

Each metric is an object with `status` and `value`:

- `measured`: numeric value (rates in `[0, 1]`; RPS/RSS positive finite;
  latency an object with non-negative `mean`, `p50`, `p95`, `p99`).
- `not_run`, `error`, `not_applicable`: `value` **must** be `null`; a non-empty
  `reason` is required for `not_run` and `error`.

Absent/unrun data must be `null` or omitted with a status marker. It is never
encoded as `0` and never passes the completeness gate. `report.md` renders such
values as `NOT RUN (value=null)` or `MISSING`.

### Native Nginx baseline

`native_nginx` is optional and does not change the four-target completeness
rule. When present, it records `product`, exact `version`, immutable `digest`,
`source`, `version_evidence`, configured/observed `worker_processes`, the six
measured BlazeHTTP metrics, synthetic GET/POST sections, and raw-result
SHA-256 hashes. Native Nginx runs without a WAF, so attack checks return HTTP
200 and the measured BlazeHTTP detection rate is 0%; it is a performance
reference, not a WAF capability claim.

### Supplementary external test sets

`datasets` may include additional self-describing `.wbcorpus` entries created
by `--extra-corpus NAME=PATH`. Each additional entry keeps the same required
dataset fields (`name`, exact `version`, `source`, `samples`, `black`, `white`,
`sha256`, `scopes.full`, `scopes.effective`) and adds:

- `id`, `revision`, `license`, `projection`, `pack_file`, `pack_sha256`, and
  `pack_size_bytes`;
- `results`, keyed by target name (`0waf`, `safeline`, `baota-aawaf`,
  `nginx-modsecurity`), each containing the six measured metric objects using
  the same `status`/`value` semantics as top-level `metrics`.

The corresponding raw replay files are pinned in `hashes.raw_results` as
`raw-results/<target>-<name>.json`, the dataset hashes are included in
`hashes.datasets`, and `provenance.scenario.extra_datasets` lists the
supplementary packs. Top-level `metrics` and four-target completeness remain
BlazeHTTP-primary; adding external test sets does not relax or replace the
BlazeHTTP completeness rule. A standalone `scripts/bench-test-sets.py` report
uses `kind: waf-bench-test-sets-report` with `formal_report: false` and
`site_importable: false` and is not accepted by the formal report validator.
That runner can target the four WAF products and the supplementary full-HTTP
SecVec target; its provenance records client concurrency, target worker
semantics, and SecVec module/binary/model evidence. Nginx-family targets
record `worker_processes`; SecVec is a single Go process with no worker count
(`GOMAXPROCS` follows pinned CPU affinity). SecVec RSS
uses `/proc/<pid>/status` VmRSS (`metrics.rss_kib.processes` and `method`)
rather than Docker `MemUsage`, and never changes the four-target completeness
rule.

### Synthetic summary

`synthetic` is present when the live suite runs its synthetic scenarios
(enabled by default; `--no-synthetic` omits it). It records `runId`, `date`,
`command`, `concurrency`, `warmup`, `duration`, `environment`, `scenarios`,
`peak_rss_kib`, `worker_processes`, `rawResults`, `notes`, and `sha256`.

- `scenarios` contains `benign_get`, `attack_get`, `body_4k_allow`,
  `body_64k_allow`, and `body_1m_allow`, each with `0waf`, `safeline`,
  `aawaf`, and `modsecurity` site targets.
- Each scenario target records `requests_per_sec`, `elapsed_seconds`,
  `total_requests`, `completed_requests`, `error_count`, `status_counts`,
  and `latency_ms` (`mean`, `p50`, `p95`, `p99`), and requires
  `total_requests == completed_requests + error_count`; the sum of
  `status_counts` must equal `completed_requests`.
- `worker_processes` records the observed worker count for all four targets;
  those counts must match `provenance.scenario.observed_worker_processes`,
  and `rawResults` records the SHA-256 of each target's raw synthetic file.
- `sha256` is the SHA-256 of the canonical JSON serialization of the
  `synthetic` object with `sha256` removed (sorted keys, compact separators,
  matching `0waf-site`'s `canonicalJson`).

## Four-target completeness rule

A report is `complete` only when all of these hold:

1. Structure and types are valid; no placeholder values (`latest`, `unknown`,
   `tbd`, etc.) appear in required version/environment fields.
2. All four targets are present exactly once, with product, exact version,
   immutable digest, source evidence, resident/rules versions, version
   evidence, and no `missing_evidence`.
3. Target-specific evidence is valid (0waf rules hash, SafeLine all component
   images and unique required roles, aaWAF package hashes/`.ver`/image IDs,
   ModSecurity version/count) and target `version`/`digest` values match their
   primary image/package/version evidence.
4. `ruleset` is present with a 64-hex SHA-256 matching the 0waf target rules.
5. BlazeHTTP dataset is present with exact version, source, samples, 64-hex
   SHA-256, and valid `full`/`effective` scopes (effective counts never exceed
   full; samples equal black + white).
6. Every target has all six required metrics in `measured` status with valid
   values.
7. `provenance` has tool, command, hashed inputs, configured `nginx_workers`,
   and observed worker counts for all four targets that are readable and equal
   to the configured value; `hashes` pins ruleset, datasets, and raw results
   with safe relative paths. When `synthetic` is present, its canonical
   `sha256`, status-count totals, and worker counts must be valid and
   consistent with provenance.
8. No string in the report links to a private or non-public `0waf` repository.

If any requirement fails, `complete` is false and `status` is `partial`.
Marking such a report complete is a validation error. `build_site_entry` and
`validate_report.py --emit-site-entry` refuse incomplete reports.

## Manifest validation

`manifest.json` must have `kind: waf-bench-report-manifest`, matching
`run_id`/`date`/`status`/`complete`, and `files.summary` and
`files.report_md` entries. When validating a directory, the validator checks
actual file existence, byte sizes, and SHA-256 values. A manifest may list
`files.site_entry` only when the report is complete; a `site-entry.json` file
present for a partial report is an error.

If `site-entry.json` is present, it is re-derived from `summary.json` and
expected to match the mapping below.

## 0waf-site import mapping

The generated `site-entry.json` is a one-element JSON array compatible with
`0waf-site/src/data/benchmarks/reports.json`:

| `summary.json` | Site entry |
| --- | --- |
| `run_id` | `id` |
| `date` | `date` |
| relative path to `summary.json` | `reportPath` |
| `targets[].product` | `versions[].name` |
| `targets[].version` | `versions[].version` |
| `targets[].digest` | `versions[].digest` |
| target mapping (`0waf`, `safeline`, `aawaf`, `modsecurity`) | `versions[].target` |
| `ruleset.source` / `.version` / `.sha256` | `ruleset.source` / `.version` / `.sha256` |
| `environment.host/cpu/memory/kernel/docker/cpuset` | `environment.*` |
| `metrics` (per target, minus container names/method) | `metrics` keyed by site target (`0waf`, `safeline`, `aawaf`, `modsecurity`) |
| `provenance.scenario.observed_worker_processes` | `workerProcesses` keyed by site target |
| `native_nginx` | `nativeNginx` (optional metrics, synthetic scenarios, workers, raw hashes) |
| `synthetic` | `synthetic` (same record and canonical `sha256`) |
| SHA-256 of the bytes of `summary.json` | `sha256` |

The site validator requires exactly four `versions` entries in order, exact
non-placeholder versions, valid SHA-256 digests/hashes, safe relative
`reportPath` or public HTTPS `reportUrl`, non-empty six environment fields, and
observed worker counts and synthetic canonical hashes when present, and no
private/non-public `0waf` repository URLs. `reportUrl` rejects embedded
userinfo, localhost/internal suffixes, and any loopback, private,
link-local, unspecified, multicast, reserved, or IPv4-mapped IPv6 address.
Public-boundary URL checks normalize host case, trailing DNS dots, default
ports, percent-encoding, and duplicate slashes before applying the public
repository allowlist. Generated `report.md` cells escape HTML and Markdown
metacharacters so untrusted versions, sources, and notes cannot inject links,
HTML, or table columns. `validate_site_index` in `harness/report_schema.py`
implements the same rules locally.

## CLI behavior

`tools/validate_report.py`:

- accepts a report directory, `summary.json`, or `manifest.json`;
- default mode requires a complete report (exit 0 only when valid + complete);
- `--allow-incomplete` accepts a structurally valid partial report (exit 0)
  but still refuses site import;
- `--format json` emits machine-readable validation details;
- `--emit-site-entry PATH` writes a validated one-element array only for a
  complete report.

`tools/generate_report.py`:

- reads a raw input JSON;
- recomputes `completeness`, `complete`, and `status` — an incomplete input
  can never be written as complete;
- writes `summary.json`, `report.md`, and `manifest.json`;
- writes `site-entry.json` only when complete and removes any stale site entry
  when writing a partial bundle;
- `--require-complete` turns a partial result into exit 1.

## Privacy and repository hygiene

Reviewed reports must use relative paths for raw results and avoid absolute
home directories, host secrets, private repository links, or internal network
addresses. The repository ignores `/reports/*` except `reports/README.md`;
official reports are added only after manual audit and validation.
