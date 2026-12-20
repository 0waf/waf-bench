# waf-bench report: 2026-12-20-four-target

- Status: **complete** (complete four-target report: yes)
- Date: 2026-12-20
- Generated at: 2026-12-20T05:03:50Z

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
| os | Linux 6.18.33.1-microsoft-standard-WSL2 x86_64 |
| architecture | x86_64 |
| python_version | 3.13.5 |

## Targets

| Target | Site target | Product | Version | Digest | Source | Resident version | Rules version |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0waf | 0waf | 0waf | v0.1.0 | sha256:66fa5be7117cd6c0cfed1da0d3da1a37e5e2f5073c42d894d4b97b2d4a7c3fb0 | 0waf/0waf:v0.1.0 | 1.30.9 | sha256:d1a64ceb7c4b8f306d72d5770aa7e5a167d4403f542fd1dd9048f62e6040e85b |
| safeline | safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | https://waf-ce.chaitin.cn/release/latest/compose.yaml | v9.4.7 | v9.4.7 |
| baota-aawaf | aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz | 7.8 | 5.3 |
| nginx-modsecurity | modsecurity | ModSecurity + OWASP CRS | 4.31.0 | sha256:254e73f5add9a16a8a18b170da893bf7604619a0ef1bf4156f9c0a20c42cbcfd | owasp/modsecurity-crs:nginx | 3.0.18 | 4.31.0 |

## Images and packages

| Target | Role | Reference/tags | Version | Image ID | Digest | Digest kind |
| --- | --- | --- | --- | --- | --- | --- |
| 0waf | null | 0waf/0waf:v0.1.0 | v0.1.0 | sha256:ef3e8de69e4c60d5520985c7a5aa7edcaabec7a3f8809bebe32c2e0a781ba784 | sha256:66fa5be7117cd6c0cfed1da0d3da1a37e5e2f5073c42d894d4b97b2d4a7c3fb0 | repo_digest |
| safeline | mgt | chaitin/safeline-mgt:latest | v9.4.7 | sha256:fc7f0fbbe3db8b5c593ef9ea82bac309877357d08c2ef64cb45458aed5d08f91 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | repo_digest |
| safeline | postgres | chaitin/safeline-postgres:15.18 | 15.18 | sha256:134ccb09933ba9cc7234bcfa743e8093ded7f5954108bf5e7279dfc5ca9192d8 | sha256:1f71da8c863b7f9bd17b081e8131a4b248144ff8c211753e088d86a1ffb11b79 | repo_digest |
| safeline | detector | chaitin/safeline-detector:latest | v9.4.7 | sha256:cbd6e38511ef4d09aef65883abf5577e5a7ae6056993adad4fa0f79c95a9eece | sha256:eeaf36f3057657ebb9447e3465db1a4e785156a9817155c5b020b85edd028d15 | repo_digest |
| safeline | tengine | chaitin/safeline-tengine:latest | v9.4.7 | sha256:238f20b498550ad57a5268bae9ffb725867bc210b4bd15c5ce3e3f407dcc882c | sha256:86d365ec90f8167f6ff6d14ae3cc1295ceec9b2061808bfb70289f5c1f87520c | repo_digest |
| safeline | luigi | chaitin/safeline-luigi:latest | v9.4.7 | sha256:94259da0cb1a474e07c6ea98d636ec6c1394b1290693d9045e0026e9f53ae497 | sha256:7e59edc8e31b63e841b6e5f31284d8347030c50bbf7d77d1827cbaa813672bf1 | repo_digest |
| safeline | fvm | chaitin/safeline-fvm:latest | v9.4.7 | sha256:0d4aca20bea8046325cefe27efb7044b6718dc4530d74d0a2c5016eac032406c | sha256:9e9972a3c2ccfaf8fb1a63987bbf4b92121ced38010d67ebd1d4579c0ebca1c5 | repo_digest |
| safeline | chaos | chaitin/safeline-chaos:latest | v9.4.7 | sha256:2bcc70e8839f85dda283631eaed5e256c8552d6e20b85de87e0bc8a2a33fcdde | sha256:6d3b545ee7be759113d1b93f020553b37801f7d74740df3fb18c299c8a36b96d | repo_digest |
| baota-aawaf | null | btwaf-openresty:latest | 1.31.9.1-restyrepo-amd64 | sha256:98a4b5e0d54d263e413edcc2d4709d72b8b12babc6e4d17c25527c13b39dc004 | sha256:98a4b5e0d54d263e413edcc2d4709d72b8b12babc6e4d17c25527c13b39dc004 | image_id |
| baota-aawaf | null | btwaf-mysql:latest | null | sha256:0f1a0ccadda3a1734d1db557e203ec58621d56fa248525016e85fe4f631311ec | sha256:0f1a0ccadda3a1734d1db557e203ec58621d56fa248525016e85fe4f631311ec | image_id |
| nginx-modsecurity | null | owasp/modsecurity-crs:nginx | 4.31.0 | sha256:6b140ddb0182eaa4996acc686a4b4e93b7c22bea34d15579cf320b6a743c0364 | sha256:254e73f5add9a16a8a18b170da893bf7604619a0ef1bf4156f9c0a20c42cbcfd | repo_digest |

| Target | Package | Source | SHA-256 | Bytes |
| --- | --- | --- | --- | --- |
| baota-aawaf | cloudwaf | https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz | 1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | 52308106 |
| baota-aawaf | images | https://download.bt.cn/cloudwaf/package/btwaf_mysql_openresty-latest.tar.gz | 91cc0d38e5efef9e22811fc7e460966a8b364f95886672c44aea8d9581bd7b99 | 525881806 |

## 0waf external ruleset

| Source | Version | SHA-256 | Count |
| --- | --- | --- | --- |
| 0waf official clean-room baseline catalog (101 rules, Apache-2.0) | sha256:d1a64ceb7c4b8f306d72d5770aa7e5a167d4403f542fd1dd9048f62e6040e85b | 014721df195487dcfcbebcc3c570992ff82d7f5181f22483a9942b6495f00ec7 | 101 |

## Datasets

| Dataset | Version | Source | SHA-256 | Samples (B/W) | Full scope | Effective scope |
| --- | --- | --- | --- | --- | --- | --- |
| BlazeHTTP | v0.3.0 | https://github.com/chaitin/blazehttp | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 | 33877 (658/33219) | 33877 (658/33219) | 33857 (638/33219) |

## Metrics (descriptive, no SLO pass/fail claim)

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| 0waf | 96.81% | 0.00% | 99.94% | 15098.41 | mean=4.058, p50=2.722, p95=9.389, p99=36.214 | 213913.60 |
| safeline | 77.36% | 0.02% | 99.54% | 2815.45 | mean=22.662, p50=20.570, p95=35.769, p99=51.364 | 2269298.69 |
| baota-aawaf | 79.03% | 0.08% | 99.52% | 4342.86 | mean=14.263, p50=8.646, p95=35.183, p99=104.284 | 1358954.50 |
| nginx-modsecurity | 78.27% | 14.77% | 85.09% | 5631.49 | mean=11.217, p50=8.467, p95=24.450, p99=84.631 | 151040.00 |

A metric with status `not_run`, `error`, or `not_applicable` carries `value: null`; it is displayed as NOT RUN/ERROR and is never treated as zero or as a pass.

## Provenance and hashes

- Tool: waf-bench four-target live runner
- Tool version: 0.1.0
- Command: python3 scripts/bench-four-targets.py --concurrency 64 --runs 1 --warmup 0 --timeout 30s

| Input | Kind | Reference | SHA-256 |
| --- | --- | --- | --- |
| BlazeHTTP | dataset | https://github.com/chaitin/blazehttp | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 |
| external rules catalog | rules | 0waf official clean-room baseline catalog (101 rules, Apache-2.0) | 014721df195487dcfcbebcc3c570992ff82d7f5181f22483a9942b6495f00ec7 |
| waf-bench BlazeHTTP replay binary | tool | go build ./replay | 5a17301f8f2f12ac90ceccc12d2eea4ca1116c1b7a2cd4b27ae8697ca25759a9 |
| waf-bench disposable upstream binary | tool | go build ./upstream | ec83e954ae6048af2ff9e7cd5abf9d2ebffdfde846e715d87b61beedeb6711f1 |
| 0waf BlazeHTTP replay summary | raw_result | raw-results/0waf.json | a1e4996974f8b9782b9679e4ca2fb5b0613b8ee124a2c4db511d122b4b347a1c |
| safeline BlazeHTTP replay summary | raw_result | raw-results/safeline.json | f00d7d11384149a4f9d000e7e9f6c06ed4015da83242a6c80fdbcb2b9fc3e8d3 |
| baota-aawaf BlazeHTTP replay summary | raw_result | raw-results/baota-aawaf.json | 2c6d76c56e92862711f6fde90c24014287a4786df759a76bebdef5c0aeb758b4 |
| nginx-modsecurity BlazeHTTP replay summary | raw_result | raw-results/nginx-modsecurity.json | 47632eb0c651c164175959c8a327d20ec83c13337536e1b108e0d844c198b232 |

| Raw result | SHA-256 |
| --- | --- |
| raw-results/0waf.json | a1e4996974f8b9782b9679e4ca2fb5b0613b8ee124a2c4db511d122b4b347a1c |
| raw-results/safeline.json | f00d7d11384149a4f9d000e7e9f6c06ed4015da83242a6c80fdbcb2b9fc3e8d3 |
| raw-results/baota-aawaf.json | 2c6d76c56e92862711f6fde90c24014287a4786df759a76bebdef5c0aeb758b4 |
| raw-results/nginx-modsecurity.json | 47632eb0c651c164175959c8a327d20ec83c13337536e1b108e0d844c198b232 |

## Notes and limitations

- Results are descriptive single-host loopback measurements on the recorded workstation; no SLO pass/fail gate is implied.
- Four targets with exact versions, digests, ruleset, datasets, and measured metrics are required before a report can be marked complete or imported into 0waf-site.
- Raw corpus data, third-party images/packages, vulnerability rules, and secrets are not stored in this report.
- 宝塔 aaWAF runs with the single-IP corpus-replay profile: persistent source-IP bans from attack-count/CC/hard-block state and aaWAF's silent-drop status 444 are neutralized (mapped to its configured 403 block response) so each sample is evaluated independently; detection rules are unchanged.
