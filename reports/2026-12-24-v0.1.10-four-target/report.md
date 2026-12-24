# waf-bench report: 2026-12-24-v0.1.10-four-target

- Status: **complete** (complete four-target report: yes)
- Date: 2026-12-24
- Generated at: 2026-12-24T10:59:58Z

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
| 0waf | 0waf | 0waf | v0.1.10 | sha256:4d9147ae6a9708ab8971078eb519d3afd796ba0c1841543c194d904abd9f88ac | 0waf/0waf:v0.1.10 | 1.30.9 | sha256:d7173442d6e2a902e4600455642be1e93c65f8322b532e72b52c3d68c7d9590d |
| safeline | safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | compose.yaml | v9.4.7 | v9.4.7 |
| baota-aawaf | aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz | 7.8 | 5.3 |
| nginx-modsecurity | modsecurity | ModSecurity + OWASP CRS | 4.32.0 | sha256:c24784ea3b4f440b885892b57ed9754775d6094538f32af20e61323ae208e1ab | owasp/modsecurity-crs:nginx | 3.0.19 | 4.32.0 |

## Images and packages

| Target | Role | Reference/tags | Version | Image ID | Digest | Digest kind |
| --- | --- | --- | --- | --- | --- | --- |
| 0waf | null | 0waf/0waf:v0.1.10 | v0.1.10 | sha256:05132ac52ffadbf7e431ab12a55af819622321d583afe316fad4e5ee89c673c3 | sha256:4d9147ae6a9708ab8971078eb519d3afd796ba0c1841543c194d904abd9f88ac | repo\_digest |
| safeline | mgt | chaitin/safeline-mgt:latest | v9.4.7 | sha256:fc7f0fbbe3db8b5c593ef9ea82bac309877357d08c2ef64cb45458aed5d08f91 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | repo\_digest |
| safeline | postgres | chaitin/safeline-postgres:15.18 | 15.18 | sha256:134ccb09933ba9cc7234bcfa743e8093ded7f5954108bf5e7279dfc5ca9192d8 | sha256:1f71da8c863b7f9bd17b081e8131a4b248144ff8c211753e088d86a1ffb11b79 | repo\_digest |
| safeline | detector | chaitin/safeline-detector:latest | v9.4.7 | sha256:cbd6e38511ef4d09aef65883abf5577e5a7ae6056993adad4fa0f79c95a9eece | sha256:eeaf36f3057657ebb9447e3465db1a4e785156a9817155c5b020b85edd028d15 | repo\_digest |
| safeline | tengine | chaitin/safeline-tengine:latest | v9.4.7 | sha256:238f20b498550ad57a5268bae9ffb725867bc210b4bd15c5ce3e3f407dcc882c | sha256:86d365ec90f8167f6ff6d14ae3cc1295ceec9b2061808bfb70289f5c1f87520c | repo\_digest |
| safeline | luigi | chaitin/safeline-luigi:latest | v9.4.7 | sha256:94259da0cb1a474e07c6ea98d636ec6c1394b1290693d9045e0026e9f53ae497 | sha256:7e59edc8e31b63e841b6e5f31284d8347030c50bbf7d77d1827cbaa813672bf1 | repo\_digest |
| safeline | fvm | chaitin/safeline-fvm:latest | v9.4.7 | sha256:0d4aca20bea8046325cefe27efb7044b6718dc4530d74d0a2c5016eac032406c | sha256:9e9972a3c2ccfaf8fb1a63987bbf4b92121ced38010d67ebd1d4579c0ebca1c5 | repo\_digest |
| safeline | chaos | chaitin/safeline-chaos:latest | v9.4.7 | sha256:2bcc70e8839f85dda283631eaed5e256c8552d6e20b85de87e0bc8a2a33fcdde | sha256:6d3b545ee7be759113d1b93f020553b37801f7d74740df3fb18c299c8a36b96d | repo\_digest |
| baota-aawaf | null | btwaf-openresty:latest | 1.31.9.1-restyrepo-amd64 | sha256:98a4b5e0d54d263e413edcc2d4709d72b8b12babc6e4d17c25527c13b39dc004 | sha256:98a4b5e0d54d263e413edcc2d4709d72b8b12babc6e4d17c25527c13b39dc004 | image\_id |
| baota-aawaf | null | btwaf-mysql:latest | null | sha256:0f1a0ccadda3a1734d1db557e203ec58621d56fa248525016e85fe4f631311ec | sha256:0f1a0ccadda3a1734d1db557e203ec58621d56fa248525016e85fe4f631311ec | image\_id |
| nginx-modsecurity | null | owasp/modsecurity-crs:nginx | 4.32.0 | sha256:837e5b1aaeb29fafe43da9480d2bce437e3b0631e2f9d0403213de0d6c6aba19 | sha256:c24784ea3b4f440b885892b57ed9754775d6094538f32af20e61323ae208e1ab | repo\_digest |

| Target | Package | Source | SHA-256 | Bytes |
| --- | --- | --- | --- | --- |
| baota-aawaf | cloudwaf | https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz | 1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | 52308106 |
| baota-aawaf | images | https://download.bt.cn/cloudwaf/package/btwaf\_mysql\_openresty-latest.tar.gz | 91cc0d38e5efef9e22811fc7e460966a8b364f95886672c44aea8d9581bd7b99 | 525881806 |

## 0waf external ruleset

| Source | Version | SHA-256 | Count |
| --- | --- | --- | --- |
| 0waf official clean-room baseline catalog (102 rules, Apache-2.0) | sha256:d7173442d6e2a902e4600455642be1e93c65f8322b532e72b52c3d68c7d9590d | 900b943ada9c8112b23600a61494c487b0aff626c515f6eec6801fc61de89a23 | 102 |

## Datasets

| Dataset | Version | Source | SHA-256 | Samples (B/W) | Full scope | Effective scope |
| --- | --- | --- | --- | --- | --- | --- |
| BlazeHTTP | v0.3.0 | https://github.com/chaitin/blazehttp | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 | 33877 (658/33219) | 33877 (658/33219) | 33857 (638/33219) |

## Metrics (descriptive, no SLO pass/fail claim)

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| 0waf | 96.81% | 0.00% | 99.94% | 13968.29 | mean=4.255, p50=3.151, p95=9.003, p99=20.213 | 225484.80 |
| safeline | 77.36% | 0.02% | 99.54% | 2622.67 | mean=24.321, p50=22.239, p95=37.992, p99=54.664 | 1055436.80 |
| baota-aawaf | 79.03% | 0.08% | 99.52% | 4993.33 | mean=12.579, p50=5.338, p95=41.430, p99=146.280 | 501760.00 |
| nginx-modsecurity | 78.27% | 14.83% | 85.04% | 3220.47 | mean=19.695, p50=15.946, p95=41.100, p99=85.846 | 110694.40 |

A metric with status `not_run`, `error`, or `not_applicable` carries `value: null`; it is displayed as NOT RUN/ERROR and is never treated as zero or as a pass.

## Native Nginx baseline (no WAF)

- Version: 1.30.6; digest: sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
- Workers: configured 8; observed 8
- Nginx has no WAF: requests pass through to the disposable upstream, so attacks are not blocked and detection is 0%.

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| native-nginx | 0.00% | 0.00% | 98.06% | 52534.71 | mean=1.097, p50=0.766, p95=3.082, p99=4.495 | 14663.68 |

### Native Nginx synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s; peak RSS: 98641.92 KiB

| Scenario | RPS | P95 ms | Requests | Completed | Errors | Status counts |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| benign_get | 67577.45884017929 | 2.324957 | 675954 | 675954 | 0 | 200: 675954 |
| attack_get | 53089.66110075158 | 3.154757 | 530980 | 530980 | 0 | 200: 530980 |
| body_4k_allow | 69203.91374235343 | 2.158096 | 692155 | 692155 | 0 | 200: 692155 |
| body_64k_allow | 21606.26197850796 | 6.722047 | 216149 | 216149 | 0 | 200: 216149 |
| body_1m_allow | 2695.02868031875 | 51.854682 | 26986 | 26986 | 0 | 200: 26986 |

## Four-target synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s

| Scenario | 0waf RPS | SafeLine CE RPS | 宝塔 aaWAF RPS | ModSecurity + CRS RPS |
| --- | ---: | ---: | ---: | ---: |
| benign\_get | 59879.34 | 5480.96 | 38414.73 | 7011.79 |
| attack\_get | 65603.41 | 7356.47 | 14902.80 | 6503.59 |
| body\_4k\_allow | 25789.06 | 3262.16 | 14873.32 | 2890.59 |
| body\_64k\_allow | 3455.56 | 603.21 | 1841.79 | 332.68 |
| body\_1m\_allow | 195.69 | 44.73 | 122.22 | 19.94 |

## Provenance and hashes

- Tool: waf-bench four-target live runner
- Tool version: 0.1.3
- Command: python3 scripts/bench-four-targets.py --concurrency 64 --runs 1 --warmup 0 --timeout 30s --nginx-workers 8 --synthetic-concurrency 64 --synthetic-warmup 2s --synthetic-duration 10s --synthetic-timeout 60s
- Worker processes: configured 8; 0waf=8, safeline=8, baota-aawaf=8, nginx-modsecurity=8
- Benchmark profile: client_body_buffer_size=20m, client_header_buffer_size=8k, large_client_header_buffers=4 64k, upstream_keepalive=128

| Input | Kind | Reference | SHA-256 |
| --- | --- | --- | --- |
| BlazeHTTP | dataset | https://github.com/chaitin/blazehttp | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 |
| external rules catalog | rules | 0waf official clean-room baseline catalog (102 rules, Apache-2.0) | 900b943ada9c8112b23600a61494c487b0aff626c515f6eec6801fc61de89a23 |
| waf-bench BlazeHTTP replay binary | tool | go build ./replay | f63c00fef4b4bb2b0db6db2af62a3c970756164b510829114dba83fdc98e045f |
| waf-bench disposable upstream binary | tool | go build ./upstream | 405af32f5ac5a1ced3fbefc5fd151cf79ca3785a5a4705dfe771130a65ddc245 |
| waf-bench loadgen binary | tool | go build ./loadgen | 5f110d01943c0bcfdbdc4f9a50a359e0895098dc3580b1ce5593e9489489ef38 |
| 0waf BlazeHTTP replay summary | raw\_result | raw-results/0waf.json | 3b49739904ffb0454871a4299b2081da0723f065a8d9965c10f8183c8d33fe2f |
| 0waf synthetic scenario results | raw\_result | raw-results/0waf-synthetic.json | d21e87493fd1b7287f84ba90943457e8209213e8ff695205148cc77d5401ea6d |
| safeline BlazeHTTP replay summary | raw\_result | raw-results/safeline.json | d0e5e3a5fc555a4ec718fb21816973e68ddd6bcfceef8126e71835ea1fe49a6d |
| safeline synthetic scenario results | raw\_result | raw-results/safeline-synthetic.json | 1a9bbb2c4bf62d5860fce152ae56a6e29edfb96e3f4c9c793dede2d924dc5619 |
| baota-aawaf BlazeHTTP replay summary | raw\_result | raw-results/baota-aawaf.json | 580923bf46957ae149fc643ab1293bcd1c892fdd089932e39864269044aa61d0 |
| baota-aawaf synthetic scenario results | raw\_result | raw-results/baota-aawaf-synthetic.json | ec900569abb5c201c34285e9ef53f680c0f7ea10bc865951a1c23181f3604c09 |
| nginx-modsecurity BlazeHTTP replay summary | raw\_result | raw-results/nginx-modsecurity.json | 6d9b0e834f61f9fbb8d6d75753bda7d6051fc4e2ada5fe834f94363759fee43f |
| nginx-modsecurity synthetic scenario results | raw\_result | raw-results/nginx-modsecurity-synthetic.json | 98f001fca084dbd7357737c2182dac4f04c631361f1b8b1a081513187e6189d3 |

| Raw result | SHA-256 |
| --- | --- |
| raw-results/0waf.json | 3b49739904ffb0454871a4299b2081da0723f065a8d9965c10f8183c8d33fe2f |
| raw-results/0waf-synthetic.json | d21e87493fd1b7287f84ba90943457e8209213e8ff695205148cc77d5401ea6d |
| raw-results/safeline.json | d0e5e3a5fc555a4ec718fb21816973e68ddd6bcfceef8126e71835ea1fe49a6d |
| raw-results/safeline-synthetic.json | 1a9bbb2c4bf62d5860fce152ae56a6e29edfb96e3f4c9c793dede2d924dc5619 |
| raw-results/baota-aawaf.json | 580923bf46957ae149fc643ab1293bcd1c892fdd089932e39864269044aa61d0 |
| raw-results/baota-aawaf-synthetic.json | ec900569abb5c201c34285e9ef53f680c0f7ea10bc865951a1c23181f3604c09 |
| raw-results/nginx-modsecurity.json | 6d9b0e834f61f9fbb8d6d75753bda7d6051fc4e2ada5fe834f94363759fee43f |
| raw-results/nginx-modsecurity-synthetic.json | 98f001fca084dbd7357737c2182dac4f04c631361f1b8b1a081513187e6189d3 |

## Notes and limitations

- Results are descriptive single-host loopback measurements on the recorded workstation; no SLO pass/fail gate is implied.
- Four targets with exact versions, digests, ruleset, datasets, and measured metrics are required before a report can be marked complete or imported into 0waf-site.
- Raw corpus data, third-party images/packages, vulnerability rules, and secrets are not stored in this report.
- 宝塔 aaWAF runs with the single-IP corpus-replay profile: persistent source-IP bans from attack-count/CC/hard-block state and aaWAF's silent-drop status 444 are neutralized (mapped to its configured 403 block response) so each sample is evaluated independently; detection rules are unchanged.
- Detection and false-positive metrics compare each product's default or open rules with the recorded benchmark configuration; this is not a rule-set-aligned test, and accuracy is affected by the corpus black/white mix (native Nginx's accuracy reflects the white-sample base rate because it does not block).
