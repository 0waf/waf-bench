# waf-bench report: 2026-12-22-v0.1.6-four-target

- Status: **complete** (complete four-target report: yes)
- Date: 2026-12-22
- Generated at: 2026-12-22T13:44:11Z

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
| 0waf | 0waf | 0waf | v0.1.6 | sha256:e7cd4d79b9cd3ca776f2aa9922c3000fb43460b1d964a4797bd1a327c8fb4d2d | 0waf/0waf:v0.1.6 | 1.30.9 | sha256:d1a64ceb7c4b8f306d72d5770aa7e5a167d4403f542fd1dd9048f62e6040e85b |
| safeline | safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | compose.yaml | v9.4.7 | v9.4.7 |
| baota-aawaf | aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | cloudwaf-latest.tar.gz | 7.8 | 5.3 |
| nginx-modsecurity | modsecurity | ModSecurity + OWASP CRS | 4.31.0 | sha256:254e73f5add9a16a8a18b170da893bf7604619a0ef1bf4156f9c0a20c42cbcfd | owasp/modsecurity-crs:nginx | 3.0.18 | 4.31.0 |

## Images and packages

| Target | Role | Reference/tags | Version | Image ID | Digest | Digest kind |
| --- | --- | --- | --- | --- | --- | --- |
| 0waf | null | 0waf/0waf:v0.1.6 | v0.1.6 | sha256:55012a45a23431d1b3cf9faa3a4ff17268b48495a22c26919b682e723cde1d20 | sha256:e7cd4d79b9cd3ca776f2aa9922c3000fb43460b1d964a4797bd1a327c8fb4d2d | repo\_digest |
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
| 0waf | 96.81% | 0.00% | 99.94% | 11266.35 | mean=5.051, p50=3.657, p95=10.272, p99=26.849 | 223436.80 |
| safeline | 77.36% | 0.02% | 99.54% | 2581.19 | mean=24.701, p50=22.517, p95=37.880, p99=55.089 | 1032704.00 |
| baota-aawaf | 79.03% | 0.08% | 99.52% | 4871.26 | mean=12.901, p50=5.940, p95=39.482, p99=153.726 | 495718.40 |
| nginx-modsecurity | 78.27% | 14.83% | 85.03% | 3202.65 | mean=19.840, p50=16.100, p95=40.062, p99=90.308 | 105472.00 |

A metric with status `not_run`, `error`, or `not_applicable` carries `value: null`; it is displayed as NOT RUN/ERROR and is never treated as zero or as a pass.

## Native Nginx baseline (no WAF)

- Version: 1.30.6; digest: sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
- Workers: configured 8; observed 8
- Nginx has no WAF: requests pass through to the disposable upstream, so attacks are not blocked and detection is 0%.

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| native-nginx | 0.00% | 0.00% | 98.06% | 47037.85 | mean=1.206, p50=0.845, p95=3.204, p99=4.697 | 13875.20 |

### Native Nginx synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s; peak RSS: 93440.0 KiB

| Scenario | RPS | P95 ms | Requests | Completed | Errors | Status counts |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| benign_get | 74060.42208006271 | 2.022608 | 740660 | 740660 | 0 | 200: 740660 |
| attack_get | 73929.03833436895 | 2.005378 | 739336 | 739336 | 0 | 200: 739336 |
| body_4k_allow | 60723.029812367255 | 2.500062 | 607325 | 607325 | 0 | 200: 607325 |
| body_64k_allow | 28409.77003271938 | 4.950299 | 284147 | 284147 | 0 | 200: 284147 |
| body_1m_allow | 3054.455021425279 | 34.000064 | 30575 | 30575 | 0 | 200: 30575 |

## Four-target synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s

| Scenario | 0waf RPS | SafeLine CE RPS | 宝塔 aaWAF RPS | ModSecurity + CRS RPS |
| --- | ---: | ---: | ---: | ---: |
| benign\_get | 57008.74 | 5214.71 | 34188.85 | 6539.48 |
| attack\_get | 59172.85 | 6686.24 | 14069.49 | 5273.04 |
| body\_4k\_allow | 24178.07 | 3106.65 | 14366.10 | 1692.81 |
| body\_64k\_allow | 3545.15 | 599.16 | 1861.03 | 310.81 |
| body\_1m\_allow | 194.33 | 42.17 | 117.09 | 17.29 |

## Provenance and hashes

- Tool: waf-bench four-target live runner
- Tool version: 0.1.3
- Command: python3 scripts/bench-four-targets.py --concurrency 64 --runs 1 --warmup 0 --timeout 30s --nginx-workers 8 --synthetic-concurrency 64 --synthetic-warmup 2s --synthetic-duration 10s --synthetic-timeout 60s
- Worker processes: configured 8; 0waf=8, safeline=8, baota-aawaf=8, nginx-modsecurity=8
- Benchmark profile: client_body_buffer_size=20m, client_header_buffer_size=8k, large_client_header_buffers=4 64k, upstream_keepalive=128

| Input | Kind | Reference | SHA-256 |
| --- | --- | --- | --- |
| BlazeHTTP | dataset | https://github.com/chaitin/blazehttp | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 |
| external rules catalog | rules | 0waf official clean-room baseline catalog (101 rules, Apache-2.0) | 2a5eebbb24f92585e36b5fa4159df2a15e270719e66151284f7636266e62df7e |
| waf-bench BlazeHTTP replay binary | tool | go build ./replay | 2abef69cea57677a151657b86f3e67f2700e3978fe4842388f57bfe37d2148b5 |
| waf-bench disposable upstream binary | tool | go build ./upstream | ac764879f30b1e12c8b5ae20adf9b3f5783aa728c909a2eda8b99ac03ddb6eba |
| waf-bench loadgen binary | tool | go build ./loadgen | 58c7e0bab00846a4db12eabcf8d1d32ee97b1662fc80fa32204221796ab5d032 |
| 0waf BlazeHTTP replay summary | raw\_result | raw-results/0waf.json | 0b9527ada42f26457a8b0fbb5c7fb8ff37cd3456fa333f076f95e6ca20e1efd9 |
| 0waf synthetic scenario results | raw\_result | raw-results/0waf-synthetic.json | 559fb3bf873ebc4ffedb9c5b53d50c3f36d51a84bde90598d056fda220930cc8 |
| safeline BlazeHTTP replay summary | raw\_result | raw-results/safeline.json | dae0109e86fc820d7283eade4efde88bf045c1c13f7e1ded72304830973b7967 |
| safeline synthetic scenario results | raw\_result | raw-results/safeline-synthetic.json | 8b50f922fafc2a90eb3f8c44631b4c695220e02080c5555e237f5a73965c5a41 |
| baota-aawaf BlazeHTTP replay summary | raw\_result | raw-results/baota-aawaf.json | 73ca88df47dc99a3edf36b222ffd0deaa3f60423c10828fe9ba63dafcb0ac9dc |
| baota-aawaf synthetic scenario results | raw\_result | raw-results/baota-aawaf-synthetic.json | f47e15c97ca33d0ca358ae2d623a6b0c9bacf21297561ae56cd9e79b5cc6ca08 |
| nginx-modsecurity BlazeHTTP replay summary | raw\_result | raw-results/nginx-modsecurity.json | c35b7b36e115248d147f2c5f3ecb34db58a3be4aa40f489741769eb17792e681 |
| nginx-modsecurity synthetic scenario results | raw\_result | raw-results/nginx-modsecurity-synthetic.json | e1c54632e65bfce076dbd87ba3507096dbd5a0d5d9d83970f12b17a75d0c111b |

| Raw result | SHA-256 |
| --- | --- |
| raw-results/0waf.json | 0b9527ada42f26457a8b0fbb5c7fb8ff37cd3456fa333f076f95e6ca20e1efd9 |
| raw-results/0waf-synthetic.json | 559fb3bf873ebc4ffedb9c5b53d50c3f36d51a84bde90598d056fda220930cc8 |
| raw-results/safeline.json | dae0109e86fc820d7283eade4efde88bf045c1c13f7e1ded72304830973b7967 |
| raw-results/safeline-synthetic.json | 8b50f922fafc2a90eb3f8c44631b4c695220e02080c5555e237f5a73965c5a41 |
| raw-results/baota-aawaf.json | 73ca88df47dc99a3edf36b222ffd0deaa3f60423c10828fe9ba63dafcb0ac9dc |
| raw-results/baota-aawaf-synthetic.json | f47e15c97ca33d0ca358ae2d623a6b0c9bacf21297561ae56cd9e79b5cc6ca08 |
| raw-results/nginx-modsecurity.json | c35b7b36e115248d147f2c5f3ecb34db58a3be4aa40f489741769eb17792e681 |
| raw-results/nginx-modsecurity-synthetic.json | e1c54632e65bfce076dbd87ba3507096dbd5a0d5d9d83970f12b17a75d0c111b |

## Notes and limitations

- Results are descriptive single-host loopback measurements on the recorded workstation; no SLO pass/fail gate is implied.
- Four targets with exact versions, digests, ruleset, datasets, and measured metrics are required before a report can be marked complete or imported into 0waf-site.
- Raw corpus data, third-party images/packages, vulnerability rules, and secrets are not stored in this report.
- 宝塔 aaWAF runs with the single-IP corpus-replay profile: persistent source-IP bans from attack-count/CC/hard-block state and aaWAF's silent-drop status 444 are neutralized (mapped to its configured 403 block response) so each sample is evaluated independently; detection rules are unchanged.
- Detection and false-positive metrics compare each product's default or open rules with the recorded benchmark configuration; this is not a rule-set-aligned test, and accuracy is affected by the corpus black/white mix (native Nginx's accuracy reflects the white-sample base rate because it does not block).
