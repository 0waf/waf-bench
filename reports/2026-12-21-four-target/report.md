# waf-bench report: 2026-12-21-four-target

- Status: **complete** (complete four-target report: yes)
- Date: 2026-12-21
- Generated at: 2026-12-21T06:21:36Z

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
| 0waf | 0waf | 0waf | v0.1.2 | sha256:c6c63f07218854a172fe67bb3e93e40655e3a081d497203247df6bcc707666d7 | 0waf/0waf:v0.1.2 | 1.30.9 | sha256:d1a64ceb7c4b8f306d72d5770aa7e5a167d4403f542fd1dd9048f62e6040e85b |
| safeline | safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | compose.yaml | v9.4.7 | v9.4.7 |
| baota-aawaf | aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | cloudwaf-latest.tar.gz | 7.8 | 5.3 |
| nginx-modsecurity | modsecurity | ModSecurity + OWASP CRS | 4.31.0 | sha256:254e73f5add9a16a8a18b170da893bf7604619a0ef1bf4156f9c0a20c42cbcfd | owasp/modsecurity-crs:nginx | 3.0.18 | 4.31.0 |

## Images and packages

| Target | Role | Reference/tags | Version | Image ID | Digest | Digest kind |
| --- | --- | --- | --- | --- | --- | --- |
| 0waf | null | 0waf/0waf:v0.1.2 | v0.1.2 | sha256:05b24e2952d98d56504577fd40d6e61257320db2dd36b9823cc0961aa1e2743a | sha256:c6c63f07218854a172fe67bb3e93e40655e3a081d497203247df6bcc707666d7 | repo\_digest |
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
| 0waf | 96.81% | 0.00% | 99.94% | 15208.04 | mean=4.092, p50=3.059, p95=8.545, p99=19.710 | 225587.20 |
| safeline | 77.36% | 0.02% | 99.54% | 2692.12 | mean=23.708, p50=21.571, p95=37.070, p99=54.318 | 888524.80 |
| baota-aawaf | 79.03% | 0.08% | 99.52% | 5541.74 | mean=11.368, p50=5.270, p95=34.585, p99=129.335 | 504729.60 |
| nginx-modsecurity | 78.27% | 14.83% | 85.03% | 3273.62 | mean=19.436, p50=15.889, p95=40.841, p99=84.356 | 119808.00 |

A metric with status `not_run`, `error`, or `not_applicable` carries `value: null`; it is displayed as NOT RUN/ERROR and is never treated as zero or as a pass.

## Native Nginx baseline (no WAF)

- Version: 1.30.6; digest: sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
- Workers: configured 8; observed 8
- Nginx has no WAF: requests pass through to the disposable upstream, so attacks are not blocked and detection is 0%.

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| native-nginx | 0.00% | 0.00% | 98.06% | 51110.40 | mean=1.128, p50=0.762, p95=3.254, p99=4.737 | 14704.64 |

### Native Nginx synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s; peak RSS: 87347.2 KiB

| Scenario | RPS | P95 ms | Requests | Completed | Errors | Status counts |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| benign_get | 79218.070119934 | 1.882281 | 792231 | 792231 | 0 | 200: 792231 |
| attack_get | 75174.52430473626 | 2.00327 | 751806 | 751806 | 0 | 200: 751806 |
| body_4k_allow | 55388.956141535375 | 2.913379 | 553945 | 553945 | 0 | 200: 553945 |
| body_64k_allow | 29213.71760081592 | 4.77558 | 292165 | 292165 | 0 | 200: 292165 |
| body_1m_allow | 3202.45296170221 | 32.992748 | 32061 | 32061 | 0 | 200: 32061 |

## Four-target synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s

| Scenario | 0waf RPS | SafeLine CE RPS | 宝塔 aaWAF RPS | ModSecurity + CRS RPS |
| --- | ---: | ---: | ---: | ---: |
| benign\_get | 60717.48 | 5320.26 | 39856.60 | 6668.90 |
| attack\_get | 63060.97 | 7274.48 | 16468.93 | 6694.73 |
| body\_4k\_allow | 24333.78 | 3128.77 | 16782.70 | 2794.23 |
| body\_64k\_allow | 3436.78 | 611.28 | 1973.77 | 317.05 |
| body\_1m\_allow | 181.90 | 44.74 | 107.83 | 19.15 |

## Provenance and hashes

- Tool: waf-bench four-target live runner
- Tool version: 0.1.0
- Command: python3 scripts/bench-four-targets.py --concurrency 64 --runs 1 --warmup 0 --timeout 30s --nginx-workers 8 --synthetic-concurrency 64 --synthetic-warmup 2s --synthetic-duration 10s --synthetic-timeout 60s
- Worker processes: configured 8; 0waf=8, safeline=8, baota-aawaf=8, nginx-modsecurity=8
- Benchmark profile: client_body_buffer_size=20m, client_header_buffer_size=8k, large_client_header_buffers=4 64k, upstream_keepalive=128

| Input | Kind | Reference | SHA-256 |
| --- | --- | --- | --- |
| BlazeHTTP | dataset | https://github.com/chaitin/blazehttp | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 |
| external rules catalog | rules | 0waf official clean-room baseline catalog (101 rules, Apache-2.0) | 2a5eebbb24f92585e36b5fa4159df2a15e270719e66151284f7636266e62df7e |
| waf-bench BlazeHTTP replay binary | tool | go build ./replay | 9c61d8d9061c47f33735fc9b68a1ef31bb62eb0c3e447798a9b7e35feeae2a87 |
| waf-bench disposable upstream binary | tool | go build ./upstream | 14a14fc7783e9bb6a95d761b08197e19857d2aefb52d55184868917a1a71dc9c |
| waf-bench loadgen binary | tool | go build ./loadgen | be82e21e93f9e3af950e8f990830faef59bc3da8ad689e9638c9fce8c9701526 |
| 0waf BlazeHTTP replay summary | raw\_result | raw-results/0waf.json | fa89fa925c926e7d88fa0426a715b090b77605f0776fc6f27b8879d187bd0463 |
| 0waf synthetic scenario results | raw\_result | raw-results/0waf-synthetic.json | bed45af480542317b9136aa3e8400924c0b27cfa3e88287e3a5892e30e745b02 |
| safeline BlazeHTTP replay summary | raw\_result | raw-results/safeline.json | b18683f34f68dd0ffbefa6feb7d2b77d2525fb5406c6ac079f5496bf19167108 |
| safeline synthetic scenario results | raw\_result | raw-results/safeline-synthetic.json | 23d897dd89b7b6f886b75f847083b21a05f84562a2b008d8d9d80bf0d5d41648 |
| baota-aawaf BlazeHTTP replay summary | raw\_result | raw-results/baota-aawaf.json | 9af32cf1eeccc38876a048365bf48c7898650fd803beaf473873c0e93b217c3f |
| baota-aawaf synthetic scenario results | raw\_result | raw-results/baota-aawaf-synthetic.json | 4aa23154bf3b1e90cbc853c5dec65f2c7c494c1ddd67eb84226478c63dcbbaa5 |
| nginx-modsecurity BlazeHTTP replay summary | raw\_result | raw-results/nginx-modsecurity.json | 2cc0c0077f4b1496a81fcf9e079bb900cd313805a4e4eee41c368a559d68cd6b |
| nginx-modsecurity synthetic scenario results | raw\_result | raw-results/nginx-modsecurity-synthetic.json | 154c4e776b7f776d618a71e303ddbd2c497ece01f00a11ed30334f3e285d316e |

| Raw result | SHA-256 |
| --- | --- |
| raw-results/0waf.json | fa89fa925c926e7d88fa0426a715b090b77605f0776fc6f27b8879d187bd0463 |
| raw-results/0waf-synthetic.json | bed45af480542317b9136aa3e8400924c0b27cfa3e88287e3a5892e30e745b02 |
| raw-results/safeline.json | b18683f34f68dd0ffbefa6feb7d2b77d2525fb5406c6ac079f5496bf19167108 |
| raw-results/safeline-synthetic.json | 23d897dd89b7b6f886b75f847083b21a05f84562a2b008d8d9d80bf0d5d41648 |
| raw-results/baota-aawaf.json | 9af32cf1eeccc38876a048365bf48c7898650fd803beaf473873c0e93b217c3f |
| raw-results/baota-aawaf-synthetic.json | 4aa23154bf3b1e90cbc853c5dec65f2c7c494c1ddd67eb84226478c63dcbbaa5 |
| raw-results/nginx-modsecurity.json | 2cc0c0077f4b1496a81fcf9e079bb900cd313805a4e4eee41c368a559d68cd6b |
| raw-results/nginx-modsecurity-synthetic.json | 154c4e776b7f776d618a71e303ddbd2c497ece01f00a11ed30334f3e285d316e |

## Notes and limitations

- Results are descriptive single-host loopback measurements on the recorded workstation; no SLO pass/fail gate is implied.
- Four targets with exact versions, digests, ruleset, datasets, and measured metrics are required before a report can be marked complete or imported into 0waf-site.
- Raw corpus data, third-party images/packages, vulnerability rules, and secrets are not stored in this report.
- 宝塔 aaWAF runs with the single-IP corpus-replay profile: persistent source-IP bans from attack-count/CC/hard-block state and aaWAF's silent-drop status 444 are neutralized (mapped to its configured 403 block response) so each sample is evaluated independently; detection rules are unchanged.
- Detection and false-positive metrics compare each product's default or open rules with the recorded benchmark configuration; this is not a rule-set-aligned test, and accuracy is affected by the corpus black/white mix (native Nginx's accuracy reflects the white-sample base rate because it does not block).
