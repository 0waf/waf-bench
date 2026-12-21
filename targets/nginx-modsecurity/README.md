# ModSecurity + OWASP CRS target

This target uses the official `owasp/modsecurity-crs` nginx image. It records
the exact image digest, ModSecurity version, OWASP CRS version, nginx version,
and rule counts by probing the resolved image. No image or CRS rule data is
copied into this repository.

## Resolution model

- Default reference: `owasp/modsecurity-crs:nginx` (the maintenance project's
  rolling nginx variant tag, not a pinned CRS version).
- Override for pinned or offline review: `WAF_BENCH_MODSECURITY_IMAGE` or
  `--image`. A digest or explicit versioned tag can be supplied.
- Online runs refresh the rolling tag and inspect the resolved image to record
  image ID and repo digest (falling back to the immutable image ID with
  `digest_kind=image_id`).
- A disposable `--network none` container probe reads:
  - OWASP CRS version from `/opt/owasp-crs/crs-setup.conf`;
  - ModSecurity version from `/usr/local/modsecurity/lib/libmodsecurity.so.*`;
  - nginx version from `nginx -v`;
  - unique CRS rule ID count and active `*.conf` file count under
    `/opt/owasp-crs/rules`.
- If a probe field cannot be read, it is left null and the report remains
  partial rather than inventing a version or rule count.

## Lifecycle and workflow skeleton

```sh
python3 scripts/targetctl.py resolve nginx-modsecurity
python3 scripts/targetctl.py prepare nginx-modsecurity \
  --target-port 18081 --upstream-port 18082 --ssl-port 18443
python3 scripts/targetctl.py start nginx-modsecurity
python3 scripts/targetctl.py status nginx-modsecurity
python3 scripts/targetctl.py stop nginx-modsecurity
python3 scripts/targetctl.py cleanup nginx-modsecurity
```

`prepare` resolves the image and writes launch metadata under the external
runtime directory. `start` runs a host-network container with:

- `PORT` = benchmark target port
- `SSL_PORT` = SSL port
- `BACKEND` = `http://127.0.0.1:<upstream-port>`
- `SERVER_NAME=_`
- `MODSEC_RULE_ENGINE=on`
- `BLOCKING_PARANOIA`, `ANOMALY_INBOUND`, `ANOMALY_OUTBOUND` at their official
  defaults unless overridden

The container name, ports, and resolved evidence are saved to state so
`status`, `stop`, and `cleanup` do not need to re-resolve the image. Only one
benchmark target may be active at a time.

For submission, keep raw replay/performance results and feed them to
`tools/generate_report.py`; never hand-enter or fabricate numbers for a
complete report.

## Host requirements and live usage

- Linux amd64 with Docker and outbound registry access (unless using an
  offline pinned image).
- Host network ports for target/SSL and a loopback upstream server passed via
  `BACKEND`. Ports are allocated on loopback, but the official nginx template
  can still bind all host interfaces; run on an isolated workstation or
  restrict non-loopback access to the allocated ports with the host firewall.
- Live startup and measurement are driven by `scripts/bench-four-targets.py`:
  the suite allocates target/SSL/upstream ports, starts the host-network
  container, verifies allow/block smoke requests, and runs the BlazeHTTP
  replay. Unit tests use mocked Docker/probe output and never require Docker
  or network.
