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

## Single-host measurement model

- Client load generator, WAF target, and disposable HTTP upstream run on the
  same self-hosted workstation on loopback or host-network ports.
- Only one comparison target may be active at a time. A persistent lease
  blocks starting a second target until the first is stopped or cleaned up.
- The target is configured to forward allowed traffic to the disposable
  upstream; direct baseline/allow/block smoke checks validate that traffic
  reaches the WAF before corpus/performance measurement.
- All samples are replayed from the same loopback client. Stateful single-IP
  rate limits and persistent IP bans that assume distinct client addresses are
  disabled for aaWAF, and aaWAF's silent-drop `444` block transport is mapped
  to its configured HTTP 403 block response so block decisions are observable
  and comparable across targets. Detection rules themselves are unchanged.
- Results are machine-specific descriptive baselines, not an SLO or general
  product ranking.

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

No corpus data or real benchmark numbers are committed in this stage.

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
