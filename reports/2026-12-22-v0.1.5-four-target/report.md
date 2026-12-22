# waf-bench report: 2026-12-22-v0.1.5-four-target

- Status: **complete** (complete four-target report: yes)
- Date: 2026-12-22
- Generated at: 2026-12-22T08:46:01Z

## Environment

| Field | Value |
| --- | --- |
| host | debian |
| cpu | AMD Ryzen 9 5900X 12-Core Processor |
| cpu_count | 24 |
| memory | 21.5 GiB |
| kernel | 6.18.33.1-microsoft-standard-WSL2 |
| docker | 29.5.3 |
| cpuset | 0-23 |
| origin | self-hosted-workstation |
| upstream | disposable Go HTTP upstream on loopback/host address (upstream/) |
| os | Linux 6.18.33.1-microsoft-standard-WSL2 x86\_64 |
| architecture | x86\_64 |
| python_version | 3.13.5 |

## Targets

| Target | Site target | Product | Version | Digest | Source | Resident version | Rules version |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0waf | 0waf | 0waf | v0.1.5 | sha256:4202228f520bbba1c5fa2664483cafe825961a357f82aed6f8900884b11e3784 | 0waf/0waf:v0.1.5 | 1.30.9 | sha256:d1a64ceb7c4b8f306d72d5770aa7e5a167d4403f542fd1dd9048f62e6040e85b |
| safeline | safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | compose.yaml | v9.4.7 | v9.4.7 |
| baota-aawaf | aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | cloudwaf-latest.tar.gz | 7.8 | 5.3 |
| nginx-modsecurity | modsecurity | ModSecurity + OWASP CRS | 4.31.0 | sha256:254e73f5add9a16a8a18b170da893bf7604619a0ef1bf4156f9c0a20c42cbcfd | owasp/modsecurity-crs:nginx | 3.0.18 | 4.31.0 |

## Images and packages

| Target | Role | Reference/tags | Version | Image ID | Digest | Digest kind |
| --- | --- | --- | --- | --- | --- | --- |
| 0waf | null | 0waf/0waf:v0.1.5 | v0.1.5 | sha256:4527e01eaa90dc774f1b9c175e6e1050045217c1c061e517c3919d97c2173c88 | sha256:4202228f520bbba1c5fa2664483cafe825961a357f82aed6f8900884b11e3784 | repo\_digest |
| safeline | mgt | chaitin/safeline-mgt:latest | v9.4.7 | sha256:fc7f0fbbe3db8b5c593ef9ea82bac309877357d08c2ef64cb45458aed5d08f91 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | repo\_digest |
| safeline | postgres | chaitin/safeline-postgres:15.18 | 15.18 | sha256:134ccb09933ba9cc7234bcfa743e8093ded7f5954108bf5e7279dfc5ca9192d8 | sha256:1f71da8c863b7f9bd17b081e8131a4b248144ff8c211753e088d86a1ffb11b79 | repo\_digest |
| safeline | detector | chaitin/safeline-detector:latest | v9.4.7 | sha256:cbd6e38511ef4d09aef65883abf5577e5a7ae6056993adad4fa0f79c95a9eece | sha256:eeaf36f3057657ebb9447e3465db1a4e785156a9817155c5b020b85edd028d15 | repo\_digest |
| safeline | tengine | chaitin/safeline-tengine:latest | v9.4.7 | sha256:238f20b498550ad57a5268bae9ffb725867bc210b4bd15c5ce3e3f407dcc882c | sha256:86d365ec90f8167f6ff6d14ae3cc1295ceec9b2061808bfb70289f5c1f87520c | repo\_digest |
| safeline | luigi | chaitin/safeline-luigi:latest | v9.4.7 | sha256:94259da0cb1a474e07c6ea98d636ec6c1394b1290693d9045e0026e9f53ae497 | sha256:7e59edc8e31b63e841b6e5f31284d8347030c50bbf7d77d1827cbaa813672bf1 | repo\_digest |
| safeline | fvm | chaitin/safeline-fvm:latest | v9.4.7 | sha256:0d4aca20bea8046325cefe27efb7044b6718dc4530d74d0a2c5016eac032406c | sha256:9e9972a3c2ccfaf8fb1a63987bbf4b92121ced38010d67ebd1d4579c0ebca1c5 | repo\_digest |
| safeline | chaos | chaitin/safeline-chaos:latest | v9.4.7 | sha256:2bcc70e8839f85dda283631eaed5e256c8552d6e20b85de87e0bc8a2a33fcdde | sha256:6d3b545ee7be759113d1b93f020553b37801f7d74740df3fb18c299c8a36b96d | repo\_digest |
| baota-aawaf | null | btwaf-openresty:latest | 1.31.9.1-restyrepo-amd64 | sha256:98a4b5e0d54d263e413edcc2d4709d72b8b12babc6e4d17c25527c13b39dc004 | sha256:98a4b5e0d54d263e413edcc2d4709d72b8b12babc6e4d17c25527c13b39dc004 | image\_id |
| baota-aawaf | null | btwaf-mysql:latest | null | sha256:0f1a0ccadda3a1734d1db557e203ec58621d56fa248525016e85fe4f631311ec | sha256:0f1a0ccadda3a1734d1db557e203ec58621d56fa248525016e85fe4f631311ec | image\_id |
| nginx-modsecurity | null | owasp/modsecurity-crs:nginx | 4.31.0 | sha256:6b140ddb0182eaa4996acc686a4b4e93b7c22bea34d15579cf320b6a743c0364 | sha256:254e73f5add9a16a8a18b170da893bf7604619a0ef1bf4156f9c0a20c42cbcfd | repo\_digest |

| Target | Package | Source | SHA-256 | Bytes |
| --- | --- | --- | --- | --- |
| baota-aawaf | cloudwaf | null | 1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | 52308106 |
| baota-aawaf | images | null | 91cc0d38e5efef9e22811fc7e460966a8b364f95886672c44aea8d9581bd7b99 | 525881806 |

## 0waf external ruleset

| Source | Version | SHA-256 | Count |
| --- | --- | --- | --- |
| 0waf official clean-room baseline catalog (101 rules, Apache-2.0) | sha256:d1a64ceb7c4b8f306d72d5770aa7e5a167d4403f542fd1dd9048f62e6040e85b | 2a5eebbb24f92585e36b5fa4159df2a15e270719e66151284f7636266e62df7e | 101 |

## Datasets

| Dataset | Version | Source | SHA-256 | Samples (B/W) | Full scope | Effective scope |
| --- | --- | --- | --- | --- | --- | --- |
| BlazeHTTP | v0.3.0 | https://github.com/chaitin/blazehttp | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 | 33877 (658/33219) | 33877 (658/33219) | 33857 (638/33219) |

## Metrics (descriptive, no SLO pass/fail claim)

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| 0waf | 96.81% | 0.00% | 99.94% | 10836.63 | mean=5.754, p50=4.365, p95=11.734, p99=26.524 | 224665.60 |
| safeline | 77.36% | 0.02% | 99.54% | 1969.90 | mean=32.375, p50=30.266, p95=50.372, p99=76.374 | 894668.80 |
| baota-aawaf | 79.03% | 0.08% | 99.52% | 2876.39 | mean=21.938, p50=10.499, p95=67.987, p99=231.914 | 499404.80 |
| nginx-modsecurity | 78.27% | 14.83% | 85.03% | 1624.74 | mean=39.104, p50=31.220, p95=92.735, p99=160.359 | 99829.76 |

A metric with status `not_run`, `error`, or `not_applicable` carries `value: null`; it is displayed as NOT RUN/ERROR and is never treated as zero or as a pass.

## Native Nginx baseline (no WAF)

- Version: 1.30.6; digest: sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
- Workers: configured 8; observed 8
- Nginx has no WAF: requests pass through to the disposable upstream, so attacks are not blocked and detection is 0%.

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| native-nginx | 0.00% | 0.00% | 98.06% | 30049.82 | mean=1.952, p50=1.393, p95=5.345, p99=9.060 | 12492.80 |

### Native Nginx synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s; peak RSS: 92774.4 KiB

| Scenario | RPS | P95 ms | Requests | Completed | Errors | Status counts |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| benign_get | 40467.634314627794 | 4.185159 | 404747 | 404747 | 0 | 200: 404747 |
| attack_get | 38761.62686949763 | 4.356206 | 387661 | 387661 | 0 | 200: 387661 |
| body_4k_allow | 36874.329813647666 | 4.519884 | 368781 | 368781 | 0 | 200: 368781 |
| body_64k_allow | 14955.603246429424 | 10.005469 | 149587 | 149587 | 0 | 200: 149587 |
| body_1m_allow | 2176.8632942127215 | 58.122138 | 21813 | 21813 | 0 | 200: 21813 |

## Four-target synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s

| Scenario | 0waf RPS | SafeLine CE RPS | 宝塔 aaWAF RPS | ModSecurity + CRS RPS |
| --- | ---: | ---: | ---: | ---: |
| benign\_get | 41904.53 | 3849.82 | 20985.87 | 3530.11 |
| attack\_get | 43352.23 | 5187.13 | 9786.76 | 3894.07 |
| body\_4k\_allow | 17194.55 | 1963.21 | 9322.11 | 1403.91 |
| body\_64k\_allow | 2531.26 | 387.69 | 1189.67 | 205.04 |
| body\_1m\_allow | 138.46 | 29.81 | 75.21 | 9.83 |

## Provenance and hashes

- Tool: waf-bench four-target live runner
- Tool version: 0.1.2
- Command: python3 scripts/bench-four-targets.py --concurrency 64 --runs 1 --warmup 0 --timeout 30s --nginx-workers 8 --synthetic-concurrency 64 --synthetic-warmup 2s --synthetic-duration 10s --synthetic-timeout 60s
- Worker processes: configured 8; 0waf=8, safeline=8, baota-aawaf=8, nginx-modsecurity=8
- Benchmark profile: client_body_buffer_size=20m, client_header_buffer_size=8k, large_client_header_buffers=4 64k, upstream_keepalive=128

| Input | Kind | Reference | SHA-256 |
| --- | --- | --- | --- |
| BlazeHTTP | dataset | https://github.com/chaitin/blazehttp | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 |
| external rules catalog | rules | 0waf official clean-room baseline catalog (101 rules, Apache-2.0) | 2a5eebbb24f92585e36b5fa4159df2a15e270719e66151284f7636266e62df7e |
| waf-bench BlazeHTTP replay binary | tool | go build ./replay | 670e57f2c5fd440f7f08bed49d84174ba337489b51b877732390590349fdc398 |
| waf-bench disposable upstream binary | tool | go build ./upstream | 6ca4bc6af75133d9bee18976aa043c6df9f6e1eb3a08e63f26180737134b851c |
| waf-bench loadgen binary | tool | go build ./loadgen | 1b5e4ff3b903699f4cbfcfe0313c6a7e66b83c21691ea59d2af72db5977fc50e |
| 0waf BlazeHTTP replay summary | raw\_result | raw-results/0waf.json | 15444fe703ec58e647e165d85a2b1f1b7f8fbb157bee975e431dc2fb6460fa96 |
| 0waf synthetic scenario results | raw\_result | raw-results/0waf-synthetic.json | 363e49155d5ab68efeab582cbfbb3d960ae7f958e56716607819c09f782d6232 |
| safeline BlazeHTTP replay summary | raw\_result | raw-results/safeline.json | 048f18729c020b4d06b38269ecd908572a4e85e7725613e8f8b6946734d8667b |
| safeline synthetic scenario results | raw\_result | raw-results/safeline-synthetic.json | 825bba45ca8231ecdfb7c27c5c370bd6e1859a6dbe916158fdee0b28d1be797e |
| baota-aawaf BlazeHTTP replay summary | raw\_result | raw-results/baota-aawaf.json | 9855a0ad8bfa9b199a23ff894b5a23cf1bb947ce128111245168bd00960da7d8 |
| baota-aawaf synthetic scenario results | raw\_result | raw-results/baota-aawaf-synthetic.json | 1d3c219113f06b3275138de54d129e861dc5a2e961c67328301d80e5c1c24b6b |
| nginx-modsecurity BlazeHTTP replay summary | raw\_result | raw-results/nginx-modsecurity.json | 96e2b3aa38bd7be014b904d4d28431021faf2a767113edcfc3c2cc6ab9299593 |
| nginx-modsecurity synthetic scenario results | raw\_result | raw-results/nginx-modsecurity-synthetic.json | 2b38879654dc044b37fee3608e9721720612e42926335a12c471c12cae019662 |

| Raw result | SHA-256 |
| --- | --- |
| raw-results/0waf.json | 15444fe703ec58e647e165d85a2b1f1b7f8fbb157bee975e431dc2fb6460fa96 |
| raw-results/0waf-synthetic.json | 363e49155d5ab68efeab582cbfbb3d960ae7f958e56716607819c09f782d6232 |
| raw-results/safeline.json | 048f18729c020b4d06b38269ecd908572a4e85e7725613e8f8b6946734d8667b |
| raw-results/safeline-synthetic.json | 825bba45ca8231ecdfb7c27c5c370bd6e1859a6dbe916158fdee0b28d1be797e |
| raw-results/baota-aawaf.json | 9855a0ad8bfa9b199a23ff894b5a23cf1bb947ce128111245168bd00960da7d8 |
| raw-results/baota-aawaf-synthetic.json | 1d3c219113f06b3275138de54d129e861dc5a2e961c67328301d80e5c1c24b6b |
| raw-results/nginx-modsecurity.json | 96e2b3aa38bd7be014b904d4d28431021faf2a767113edcfc3c2cc6ab9299593 |
| raw-results/nginx-modsecurity-synthetic.json | 2b38879654dc044b37fee3608e9721720612e42926335a12c471c12cae019662 |

## Notes and limitations

- Results are descriptive single-host loopback measurements on the recorded workstation; no SLO pass/fail gate is implied.
- Four targets with exact versions, digests, ruleset, datasets, and measured metrics are required before a report can be marked complete or imported into 0waf-site.
- Raw corpus data, third-party images/packages, vulnerability rules, and secrets are not stored in this report.
- 宝塔 aaWAF runs with the single-IP corpus-replay profile: persistent source-IP bans from attack-count/CC/hard-block state and aaWAF's silent-drop status 444 are neutralized (mapped to its configured 403 block response) so each sample is evaluated independently; detection rules are unchanged.
- Detection and false-positive metrics compare each product's default or open rules with the recorded benchmark configuration; this is not a rule-set-aligned test, and accuracy is affected by the corpus black/white mix (native Nginx's accuracy reflects the white-sample base rate because it does not block).
