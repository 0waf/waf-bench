# Benchmark target manifests

Each directory contains a machine-readable `target.json` manifest, a target
README, and any self-contained public fixtures:

| Directory | Site target | Product | Version source |
| --- | --- | --- | --- |
| `0waf/` | `0waf` | 0waf | Latest public image (`0waf/0waf:latest` by default) + image version evidence; external rules catalog |
| `safeline/` | `safeline` | SafeLine CE | Official public compose file + official component images; `/app/version` in `safeline-mgt` |
| `baota-aawaf/` | `aawaf` | 宝塔 aaWAF | Official latest `cloudwaf-latest.tar.gz` and `btwaf_mysql_openresty-latest.tar.gz`; `.ver` + embedded image manifests |
| `nginx-modsecurity/` | `modsecurity` | ModSecurity + OWASP CRS | Official rolling `owasp/modsecurity-crs:nginx` image; CRS/ModSecurity version probe + rule count |

All four targets support offline/pinned overrides and record the source,
resolution timestamp, exact version, and immutable image digest or package
SHA-256. Upstream versions are never hardcoded in manifests or adapters.

Use `scripts/targetctl.py` for the shared prepare/resolve/start/stop/cleanup/
status lifecycle. Only one target may be active at a time. Real Docker
benchmark runs are performed on a self-hosted workstation through
`scripts/bench-four-targets.py`; see `docs/target-adapters.md` and
`docs/running.md`.
