# waf-bench report: 2026-12-20-four-target

- Status: **complete** (complete four-target report: yes)
- Date: 2026-12-20
- Generated at: 2026-12-20T09:22:38Z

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
| safeline | safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | compose.yaml | v9.4.7 | 9.4.7 |
| baota-aawaf | aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | cloudwaf-latest.tar.gz | 7.8 | 5.3 |
| nginx-modsecurity | modsecurity | ModSecurity + OWASP CRS | 4.31.0 | sha256:254e73f5add9a16a8a18b170da893bf7604619a0ef1bf4156f9c0a20c42cbcfd | owasp/modsecurity-crs:nginx | 3.0.18 | 4.31.0 |

## Images and packages

| Target | Role | Reference/tags | Version | Image ID | Digest | Digest kind |
| --- | --- | --- | --- | --- | --- | --- |
| 0waf | null | 0waf/0waf:v0.1.0 | v0.1.0 | sha256:ef3e8de69e4c60d5520985c7a5aa7edcaabec7a3f8809bebe32c2e0a781ba784 | sha256:66fa5be7117cd6c0cfed1da0d3da1a37e5e2f5073c42d894d4b97b2d4a7c3fb0 | repo_digest |
| safeline | mgt | chaitin/safeline-mgt:9.4.7 | v9.4.7 | sha256:fc7f0fbbe3db8b5c593ef9ea82bac309877357d08c2ef64cb45458aed5d08f91 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | repo_digest |
| safeline | postgres | chaitin/safeline-postgres:15.18 | 15.18 | sha256:134ccb09933ba9cc7234bcfa743e8093ded7f5954108bf5e7279dfc5ca9192d8 | sha256:1f71da8c863b7f9bd17b081e8131a4b248144ff8c211753e088d86a1ffb11b79 | repo_digest |
| safeline | detector | chaitin/safeline-detector:9.4.7 | 9.4.7 | sha256:cbd6e38511ef4d09aef65883abf5577e5a7ae6056993adad4fa0f79c95a9eece | sha256:eeaf36f3057657ebb9447e3465db1a4e785156a9817155c5b020b85edd028d15 | repo_digest |
| safeline | tengine | chaitin/safeline-tengine:9.4.7 | 9.4.7 | sha256:238f20b498550ad57a5268bae9ffb725867bc210b4bd15c5ce3e3f407dcc882c | sha256:86d365ec90f8167f6ff6d14ae3cc1295ceec9b2061808bfb70289f5c1f87520c | repo_digest |
| safeline | luigi | chaitin/safeline-luigi:9.4.7 | 9.4.7 | sha256:94259da0cb1a474e07c6ea98d636ec6c1394b1290693d9045e0026e9f53ae497 | sha256:7e59edc8e31b63e841b6e5f31284d8347030c50bbf7d77d1827cbaa813672bf1 | repo_digest |
| safeline | fvm | chaitin/safeline-fvm:9.4.7 | 9.4.7 | sha256:0d4aca20bea8046325cefe27efb7044b6718dc4530d74d0a2c5016eac032406c | sha256:9e9972a3c2ccfaf8fb1a63987bbf4b92121ced38010d67ebd1d4579c0ebca1c5 | repo_digest |
| safeline | chaos | chaitin/safeline-chaos:9.4.7 | 9.4.7 | sha256:2bcc70e8839f85dda283631eaed5e256c8552d6e20b85de87e0bc8a2a33fcdde | sha256:6d3b545ee7be759113d1b93f020553b37801f7d74740df3fb18c299c8a36b96d | repo_digest |
| baota-aawaf | null | btwaf-openresty:latest | 1.31.9.1-restyrepo-amd64 | sha256:98a4b5e0d54d263e413edcc2d4709d72b8b12babc6e4d17c25527c13b39dc004 | sha256:98a4b5e0d54d263e413edcc2d4709d72b8b12babc6e4d17c25527c13b39dc004 | image_id |
| baota-aawaf | null | btwaf-mysql:latest | null | sha256:0f1a0ccadda3a1734d1db557e203ec58621d56fa248525016e85fe4f631311ec | sha256:0f1a0ccadda3a1734d1db557e203ec58621d56fa248525016e85fe4f631311ec | image_id |
| nginx-modsecurity | null | owasp/modsecurity-crs:nginx | 4.31.0 | sha256:6b140ddb0182eaa4996acc686a4b4e93b7c22bea34d15579cf320b6a743c0364 | sha256:254e73f5add9a16a8a18b170da893bf7604619a0ef1bf4156f9c0a20c42cbcfd | repo_digest |

| Target | Package | Source | SHA-256 | Bytes |
| --- | --- | --- | --- | --- |
| baota-aawaf | cloudwaf | null | 1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | 52308106 |
| baota-aawaf | images | null | 91cc0d38e5efef9e22811fc7e460966a8b364f95886672c44aea8d9581bd7b99 | 525881806 |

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
| 0waf | 96.81% | 0.00% | 99.94% | 14267.25 | mean=4.178, p50=3.067, p95=8.596, p99=19.788 | 223744.00 |
| safeline | 77.36% | 0.02% | 99.54% | 2852.13 | mean=22.374, p50=20.399, p95=34.295, p99=48.878 | 1040588.80 |
| baota-aawaf | 79.03% | 0.08% | 99.52% | 5785.08 | mean=10.861, p50=4.329, p95=35.410, p99=137.182 | 504934.40 |
| nginx-modsecurity | 78.27% | 14.83% | 85.03% | 3490.23 | mean=18.192, p50=14.453, p95=39.594, p99=80.454 | 109772.80 |

A metric with status `not_run`, `error`, or `not_applicable` carries `value: null`; it is displayed as NOT RUN/ERROR and is never treated as zero or as a pass.

## Native Nginx baseline (no WAF)

- Version: 1.30.6; digest: sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
- Workers: configured 8; observed 8
- Nginx has no WAF: requests pass through to the disposable upstream, so attacks are not blocked and detection is 0%.

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| native-nginx | 0.00% | 0.00% | 98.06% | 42542.36 | mean=1.392, p50=0.829, p95=4.190, p99=6.275 | 15052.80 |

### Native Nginx synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s; peak RSS: 92272.64 KiB

| Scenario | RPS | P95 ms | Requests | Completed | Errors | Status counts |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| benign_get | 80367.41552452484 | 1.911761 | 803765 | 803765 | 0 | 200: 803765 |
| attack_get | 79485.89398007427 | 1.944851 | 794901 | 794901 | 0 | 200: 794901 |
| body_4k_allow | 72696.53325685675 | 2.095208 | 727004 | 727004 | 0 | 200: 727004 |
| body_64k_allow | 31780.122367280645 | 4.443435 | 317835 | 317835 | 0 | 200: 317835 |
| body_1m_allow | 3404.6642341043066 | 30.767845 | 34078 | 34078 | 0 | 200: 34078 |

## Four-target synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s

| Scenario | 0waf RPS | SafeLine CE RPS | 宝塔 aaWAF RPS | ModSecurity + CRS RPS |
| --- | ---: | ---: | ---: | ---: |
| benign_get | 65129.37 | 5679.98 | 43373.67 | 7434.22 |
| attack_get | 66211.47 | 7569.13 | 16949.11 | 6872.88 |
| body_4k_allow | 26064.29 | 3408.47 | 16194.23 | 2939.26 |
| body_64k_allow | 3659.42 | 636.77 | 1813.85 | 325.92 |
| body_1m_allow | 192.01 | 46.12 | 113.93 | 19.63 |

## Provenance and hashes

- Tool: waf-bench four-target live runner
- Tool version: 0.1.0
- Command: python3 scripts/bench-four-targets.py --concurrency 64 --runs 1 --warmup 0 --timeout 30s --nginx-workers 8 --synthetic-concurrency 64 --synthetic-warmup 2s --synthetic-duration 10s --synthetic-timeout 60s
- Worker processes: configured 8; 0waf=8, safeline=8, baota-aawaf=8, nginx-modsecurity=8
- Benchmark profile: client_body_buffer_size=20m, client_header_buffer_size=8k, large_client_header_buffers=4 64k, upstream_keepalive=128

| Input | Kind | Reference | SHA-256 |
| --- | --- | --- | --- |
| BlazeHTTP | dataset | https://github.com/chaitin/blazehttp | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 |
| external rules catalog | rules | 0waf official clean-room baseline catalog (101 rules, Apache-2.0) | 014721df195487dcfcbebcc3c570992ff82d7f5181f22483a9942b6495f00ec7 |
| waf-bench BlazeHTTP replay binary | tool | go build ./replay | 6ddfcd02c71259c36e1a5ef59a201e1c9f099d653337601ab7b6231cb0c84706 |
| waf-bench disposable upstream binary | tool | go build ./upstream | ab2e67e6e48afd104fcdf6a3e9ab900a8780e1f841bb89e932e71912c8adffb3 |
| waf-bench loadgen binary | tool | go build ./loadgen | daf506a84288d7b2671112e74ba0a4ad5371b6040cea62eeb3710343b23017f7 |
| 0waf BlazeHTTP replay summary | raw_result | raw-results/0waf.json | 4a36016b48642f15f45aff476b7ffb0a5f1a737bfe53b63ff475fa74c4d12a60 |
| 0waf synthetic scenario results | raw_result | raw-results/0waf-synthetic.json | a4d2b42008fd967ac6036de2f68e5fdc7acba04e9b6686082809606507085f80 |
| safeline BlazeHTTP replay summary | raw_result | raw-results/safeline.json | 7ba0f4ff2bd4bcb382177b46d4d5f57e549ca9efbad0e2b2290b03907d1c3321 |
| safeline synthetic scenario results | raw_result | raw-results/safeline-synthetic.json | eda343c79e656d36cef64fa6e941ce720c1bba36e271aea369c432fd16e9436d |
| baota-aawaf BlazeHTTP replay summary | raw_result | raw-results/baota-aawaf.json | 6817068d9f1e897fb75a185568cae0f83094893cfb6fa1ed06469f62174b27b0 |
| baota-aawaf synthetic scenario results | raw_result | raw-results/baota-aawaf-synthetic.json | 6064b00d9be8f7534d3da23b6fedf826b555c9c69234913c5ed48086ad471684 |
| nginx-modsecurity BlazeHTTP replay summary | raw_result | raw-results/nginx-modsecurity.json | 41f6f39152a5fa86025ef4235579a22d95136f6ea1fc7293fe84e612d0239ba2 |
| nginx-modsecurity synthetic scenario results | raw_result | raw-results/nginx-modsecurity-synthetic.json | 3f1d7839af602d6efe3f50796c0caea700588c464db3dbbe41cfe2a0d8c3773e |

| Raw result | SHA-256 |
| --- | --- |
| raw-results/0waf.json | 4a36016b48642f15f45aff476b7ffb0a5f1a737bfe53b63ff475fa74c4d12a60 |
| raw-results/0waf-synthetic.json | a4d2b42008fd967ac6036de2f68e5fdc7acba04e9b6686082809606507085f80 |
| raw-results/safeline.json | 7ba0f4ff2bd4bcb382177b46d4d5f57e549ca9efbad0e2b2290b03907d1c3321 |
| raw-results/safeline-synthetic.json | eda343c79e656d36cef64fa6e941ce720c1bba36e271aea369c432fd16e9436d |
| raw-results/baota-aawaf.json | 6817068d9f1e897fb75a185568cae0f83094893cfb6fa1ed06469f62174b27b0 |
| raw-results/baota-aawaf-synthetic.json | 6064b00d9be8f7534d3da23b6fedf826b555c9c69234913c5ed48086ad471684 |
| raw-results/nginx-modsecurity.json | 41f6f39152a5fa86025ef4235579a22d95136f6ea1fc7293fe84e612d0239ba2 |
| raw-results/nginx-modsecurity-synthetic.json | 3f1d7839af602d6efe3f50796c0caea700588c464db3dbbe41cfe2a0d8c3773e |

## Notes and limitations

- Results are descriptive single-host loopback measurements on the recorded workstation; no SLO pass/fail gate is implied.
- Four targets with exact versions, digests, ruleset, datasets, and measured metrics are required before a report can be marked complete or imported into 0waf-site.
- Raw corpus data, third-party images/packages, vulnerability rules, and secrets are not stored in this report.
- 宝塔 aaWAF runs with the single-IP corpus-replay profile: persistent source-IP bans from attack-count/CC/hard-block state and aaWAF's silent-drop status 444 are neutralized (mapped to its configured 403 block response) so each sample is evaluated independently; detection rules are unchanged.
- Detection and false-positive metrics compare each product's default or open rules with the recorded benchmark configuration; this is not a rule-set-aligned test, and accuracy is affected by the corpus black/white mix (native Nginx's accuracy reflects the white-sample base rate because it does not block).
