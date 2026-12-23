# waf-bench report: 2026-12-23-v0.1.7-four-target

- Status: **complete** (complete four-target report: yes)
- Date: 2026-12-23
- Generated at: 2026-12-23T11:03:01Z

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
| 0waf | 0waf | 0waf | v0.1.7 | sha256:848a012f03a8575d8ce00f75ba38437f9d89b7f3cf43ffd7b608538b2334efb2 | 0waf/0waf:v0.1.7 | 1.30.9 | sha256:d1a64ceb7c4b8f306d72d5770aa7e5a167d4403f542fd1dd9048f62e6040e85b |
| safeline | safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | compose.yaml | v9.4.7 | v9.4.7 |
| baota-aawaf | aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz | 7.8 | 5.3 |
| nginx-modsecurity | modsecurity | ModSecurity + OWASP CRS | 4.32.0 | sha256:c24784ea3b4f440b885892b57ed9754775d6094538f32af20e61323ae208e1ab | owasp/modsecurity-crs:nginx | 3.0.19 | 4.32.0 |

## Images and packages

| Target | Role | Reference/tags | Version | Image ID | Digest | Digest kind |
| --- | --- | --- | --- | --- | --- | --- |
| 0waf | null | 0waf/0waf:v0.1.7 | v0.1.7 | sha256:95ad26c90ddc5c3603d6ff864f5e3e51fdc0774208afb227fcf90c69e84054ee | sha256:848a012f03a8575d8ce00f75ba38437f9d89b7f3cf43ffd7b608538b2334efb2 | repo\_digest |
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
| 0waf official clean-room baseline catalog (101 rules, Apache-2.0) | sha256:d1a64ceb7c4b8f306d72d5770aa7e5a167d4403f542fd1dd9048f62e6040e85b | 2a5eebbb24f92585e36b5fa4159df2a15e270719e66151284f7636266e62df7e | 101 |

## Datasets

| Dataset | Version | Source | SHA-256 | Samples (B/W) | Full scope | Effective scope |
| --- | --- | --- | --- | --- | --- | --- |
| BlazeHTTP | v0.3.0 | https://github.com/chaitin/blazehttp | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 | 33877 (658/33219) | 33877 (658/33219) | 33857 (638/33219) |

## Metrics (descriptive, no SLO pass/fail claim)

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| 0waf | 96.81% | 0.00% | 99.94% | 14297.07 | mean=4.380, p50=3.276, p95=8.715, p99=21.177 | 229273.60 |
| safeline | 77.36% | 0.02% | 99.54% | 2591.34 | mean=24.613, p50=22.724, p95=37.863, p99=55.657 | 904192.00 |
| baota-aawaf | 79.03% | 0.08% | 99.52% | 4310.29 | mean=14.607, p50=6.268, p95=49.719, p99=171.848 | 496742.40 |
| nginx-modsecurity | 78.27% | 14.83% | 85.04% | 3025.21 | mean=21.013, p50=17.149, p95=43.185, p99=88.078 | 131379.20 |

A metric with status `not_run`, `error`, or `not_applicable` carries `value: null`; it is displayed as NOT RUN/ERROR and is never treated as zero or as a pass.

## Native Nginx baseline (no WAF)

- Version: 1.30.6; digest: sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
- Workers: configured 8; observed 8
- Nginx has no WAF: requests pass through to the disposable upstream, so attacks are not blocked and detection is 0%.

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| native-nginx | 0.00% | 0.00% | 98.06% | 46499.48 | mean=1.189, p50=0.826, p95=3.240, p99=4.705 | 12359.68 |

### Native Nginx synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s; peak RSS: 88883.2 KiB

| Scenario | RPS | P95 ms | Requests | Completed | Errors | Status counts |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| benign_get | 75186.00410350203 | 1.970001 | 751891 | 751891 | 0 | 200: 751891 |
| attack_get | 74713.30600538674 | 2.003305 | 747197 | 747197 | 0 | 200: 747197 |
| body_4k_allow | 66148.20644494101 | 2.231287 | 661553 | 661553 | 0 | 200: 661553 |
| body_64k_allow | 28717.7068382951 | 4.845611 | 287205 | 287205 | 0 | 200: 287205 |
| body_1m_allow | 3183.0743317395286 | 42.476338 | 31856 | 31856 | 0 | 200: 31856 |

## Four-target synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s

| Scenario | 0waf RPS | SafeLine CE RPS | 宝塔 aaWAF RPS | ModSecurity + CRS RPS |
| --- | ---: | ---: | ---: | ---: |
| benign\_get | 60347.03 | 5106.72 | 33069.99 | 6374.83 |
| attack\_get | 59313.91 | 7006.40 | 13464.06 | 6215.26 |
| body\_4k\_allow | 23254.99 | 2948.07 | 13655.44 | 2690.51 |
| body\_64k\_allow | 3336.04 | 587.65 | 1616.20 | 307.99 |
| body\_1m\_allow | 178.03 | 40.87 | 106.73 | 18.33 |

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
| waf-bench BlazeHTTP replay binary | tool | go build ./replay | a9aefe7229f72b6b211cf1137a910898987b4389016a53ba02bf162d742d40a0 |
| waf-bench disposable upstream binary | tool | go build ./upstream | 05b801e9e5c8551049643fee66904ca1adc455ea68e6fa26de8c5280ba63349d |
| waf-bench loadgen binary | tool | go build ./loadgen | fe53dce939a2ec85c5b0e60213410125ee839c58e3ac570f278046e55b30f191 |
| 0waf BlazeHTTP replay summary | raw\_result | raw-results/0waf.json | 1a3e74c6f058d6ec3b21676acf46264730758f6cb7433a8145c8ea33d8d614dc |
| 0waf synthetic scenario results | raw\_result | raw-results/0waf-synthetic.json | 5ec6056476216846cab6b3b01faa3c621b530e26fb8a61738fd6864e0cb3e5bc |
| safeline BlazeHTTP replay summary | raw\_result | raw-results/safeline.json | 725a487c41000efe8e9c9c36eaccf3f7b78678c7845463bccd2932de4b1cb2f0 |
| safeline synthetic scenario results | raw\_result | raw-results/safeline-synthetic.json | 29e5755c31a587ef87f1be43c7093bd3329eb93242af1a9fec6b116409abc712 |
| baota-aawaf BlazeHTTP replay summary | raw\_result | raw-results/baota-aawaf.json | ca25361a0ffd02fe697853b4780116515d7a28f61e3269a9e6d2a413fcfef918 |
| baota-aawaf synthetic scenario results | raw\_result | raw-results/baota-aawaf-synthetic.json | 9b7869025c2a95ce45b7257bb83a6baa5d6afab67b339d995eb3bb64e6100f3d |
| nginx-modsecurity BlazeHTTP replay summary | raw\_result | raw-results/nginx-modsecurity.json | 470428ba1e762c1212a18b4af82b7fc6be8296ed1c1238c5ae37a979417c3a7f |
| nginx-modsecurity synthetic scenario results | raw\_result | raw-results/nginx-modsecurity-synthetic.json | 9231722596b266d2a552f085fdd3470a1f557ea27f32a519845d42bbe4f965e9 |

| Raw result | SHA-256 |
| --- | --- |
| raw-results/0waf.json | 1a3e74c6f058d6ec3b21676acf46264730758f6cb7433a8145c8ea33d8d614dc |
| raw-results/0waf-synthetic.json | 5ec6056476216846cab6b3b01faa3c621b530e26fb8a61738fd6864e0cb3e5bc |
| raw-results/safeline.json | 725a487c41000efe8e9c9c36eaccf3f7b78678c7845463bccd2932de4b1cb2f0 |
| raw-results/safeline-synthetic.json | 29e5755c31a587ef87f1be43c7093bd3329eb93242af1a9fec6b116409abc712 |
| raw-results/baota-aawaf.json | ca25361a0ffd02fe697853b4780116515d7a28f61e3269a9e6d2a413fcfef918 |
| raw-results/baota-aawaf-synthetic.json | 9b7869025c2a95ce45b7257bb83a6baa5d6afab67b339d995eb3bb64e6100f3d |
| raw-results/nginx-modsecurity.json | 470428ba1e762c1212a18b4af82b7fc6be8296ed1c1238c5ae37a979417c3a7f |
| raw-results/nginx-modsecurity-synthetic.json | 9231722596b266d2a552f085fdd3470a1f557ea27f32a519845d42bbe4f965e9 |

## Notes and limitations

- Results are descriptive single-host loopback measurements on the recorded workstation; no SLO pass/fail gate is implied.
- Four targets with exact versions, digests, ruleset, datasets, and measured metrics are required before a report can be marked complete or imported into 0waf-site.
- Raw corpus data, third-party images/packages, vulnerability rules, and secrets are not stored in this report.
- 宝塔 aaWAF runs with the single-IP corpus-replay profile: persistent source-IP bans from attack-count/CC/hard-block state and aaWAF's silent-drop status 444 are neutralized (mapped to its configured 403 block response) so each sample is evaluated independently; detection rules are unchanged.
- Detection and false-positive metrics compare each product's default or open rules with the recorded benchmark configuration; this is not a rule-set-aligned test, and accuracy is affected by the corpus black/white mix (native Nginx's accuracy reflects the white-sample base rate because it does not block).
