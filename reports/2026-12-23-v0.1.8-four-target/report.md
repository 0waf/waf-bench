# waf-bench report: 2026-12-23-v0.1.8-four-target

- Status: **complete** (complete four-target report: yes)
- Date: 2026-12-23
- Generated at: 2026-12-23T12:19:37Z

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
| 0waf | 0waf | 0waf | v0.1.8 | sha256:6ac3b8dc50566d077f00f2f04b35e5345d0fef639f4e96bc3ab58dea6181d850 | 0waf/0waf:v0.1.8 | 1.30.9 | sha256:d7173442d6e2a902e4600455642be1e93c65f8322b532e72b52c3d68c7d9590d |
| safeline | safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | compose.yaml | v9.4.7 | v9.4.7 |
| baota-aawaf | aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz | 7.8 | 5.3 |
| nginx-modsecurity | modsecurity | ModSecurity + OWASP CRS | 4.32.0 | sha256:c24784ea3b4f440b885892b57ed9754775d6094538f32af20e61323ae208e1ab | owasp/modsecurity-crs:nginx | 3.0.19 | 4.32.0 |

## Images and packages

| Target | Role | Reference/tags | Version | Image ID | Digest | Digest kind |
| --- | --- | --- | --- | --- | --- | --- |
| 0waf | null | 0waf/0waf:v0.1.8 | v0.1.8 | sha256:1bf73ad1db0d8cd7fed5be99f36898f86767b45464325d3447501e031c7c9ad9 | sha256:6ac3b8dc50566d077f00f2f04b35e5345d0fef639f4e96bc3ab58dea6181d850 | repo\_digest |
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
| 0waf | 96.81% | 0.00% | 99.94% | 13934.46 | mean=4.490, p50=3.313, p95=9.464, p99=21.503 | 222515.20 |
| safeline | 77.36% | 0.02% | 99.54% | 2580.14 | mean=24.716, p50=22.669, p95=37.969, p99=55.718 | 932352.00 |
| baota-aawaf | 79.03% | 0.08% | 99.52% | 4112.72 | mean=15.344, p50=6.953, p95=48.471, p99=174.455 | 503398.40 |
| nginx-modsecurity | 78.27% | 14.83% | 85.04% | 3054.40 | mean=20.768, p50=16.789, p95=43.193, p99=92.077 | 138547.20 |

A metric with status `not_run`, `error`, or `not_applicable` carries `value: null`; it is displayed as NOT RUN/ERROR and is never treated as zero or as a pass.

## Native Nginx baseline (no WAF)

- Version: 1.30.6; digest: sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
- Workers: configured 8; observed 8
- Nginx has no WAF: requests pass through to the disposable upstream, so attacks are not blocked and detection is 0%.

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| native-nginx | 0.00% | 0.00% | 98.06% | 46750.18 | mean=1.188, p50=0.867, p95=3.235, p99=4.708 | 15063.04 |

### Native Nginx synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s; peak RSS: 94955.52 KiB

| Scenario | RPS | P95 ms | Requests | Completed | Errors | Status counts |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| benign_get | 72309.8897585929 | 2.077818 | 723139 | 723139 | 0 | 200: 723139 |
| attack_get | 71535.70618966507 | 2.106277 | 715395 | 715395 | 0 | 200: 715395 |
| body_4k_allow | 65597.33884156599 | 2.257739 | 656079 | 656079 | 0 | 200: 656079 |
| body_64k_allow | 23446.092098282326 | 6.067361 | 234488 | 234488 | 0 | 200: 234488 |
| body_1m_allow | 2888.3467484249645 | 38.48442 | 28917 | 28917 | 0 | 200: 28917 |

## Four-target synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s

| Scenario | 0waf RPS | SafeLine CE RPS | 宝塔 aaWAF RPS | ModSecurity + CRS RPS |
| --- | ---: | ---: | ---: | ---: |
| benign\_get | 57692.41 | 5042.91 | 31733.63 | 6386.57 |
| attack\_get | 59840.44 | 6445.94 | 13484.86 | 6272.25 |
| body\_4k\_allow | 23048.41 | 3041.79 | 12869.89 | 2587.03 |
| body\_64k\_allow | 3326.68 | 598.56 | 1737.05 | 286.04 |
| body\_1m\_allow | 183.49 | 41.93 | 114.70 | 17.02 |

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
| waf-bench BlazeHTTP replay binary | tool | go build ./replay | 3b25119f53731c0f853647562050d1a280944879f0d0bcc25d986935ff7556d0 |
| waf-bench disposable upstream binary | tool | go build ./upstream | 26d2a0e9ea8507b47d2b6fe0d236c583866b1b9ad44b29dfeb695da3f8a8b39a |
| waf-bench loadgen binary | tool | go build ./loadgen | a8284feaf0bdd697d4c07fdc9c3e7b036b6afea5e9bb330ec4c4cc97af4319b4 |
| 0waf BlazeHTTP replay summary | raw\_result | raw-results/0waf.json | eb80bd2d2e400055d2264faf2d4e66290d24700f0b46c390165266fc43b66144 |
| 0waf synthetic scenario results | raw\_result | raw-results/0waf-synthetic.json | 83ebeeab3bd1fc54ade94f6b2e38a8d46b3327f093f9cad5fab24db07bd4f46e |
| safeline BlazeHTTP replay summary | raw\_result | raw-results/safeline.json | 39f4e908a22aaea1b6326d15e19e6f7212ac257d2ffe2c154bc548da3a125b84 |
| safeline synthetic scenario results | raw\_result | raw-results/safeline-synthetic.json | 1a30d513e2349e522eea1571008bb98197215b87b246718f2a45a67d0b349b37 |
| baota-aawaf BlazeHTTP replay summary | raw\_result | raw-results/baota-aawaf.json | ff51f63adc8cafcc6beacd0908d2c811b4aae7985a474eed7164642fb369cbe7 |
| baota-aawaf synthetic scenario results | raw\_result | raw-results/baota-aawaf-synthetic.json | 0ab46ee5614a99d5f01b95baab550e2180453decd01350d013a0b58124513b88 |
| nginx-modsecurity BlazeHTTP replay summary | raw\_result | raw-results/nginx-modsecurity.json | e6e9f2995386cbe6ce07cecef81955e22f169171704d410abb3e6950c155063d |
| nginx-modsecurity synthetic scenario results | raw\_result | raw-results/nginx-modsecurity-synthetic.json | 22286382a0bd2509577104b1493fb00d2b8a2c76514b3f16928345708a135162 |

| Raw result | SHA-256 |
| --- | --- |
| raw-results/0waf.json | eb80bd2d2e400055d2264faf2d4e66290d24700f0b46c390165266fc43b66144 |
| raw-results/0waf-synthetic.json | 83ebeeab3bd1fc54ade94f6b2e38a8d46b3327f093f9cad5fab24db07bd4f46e |
| raw-results/safeline.json | 39f4e908a22aaea1b6326d15e19e6f7212ac257d2ffe2c154bc548da3a125b84 |
| raw-results/safeline-synthetic.json | 1a30d513e2349e522eea1571008bb98197215b87b246718f2a45a67d0b349b37 |
| raw-results/baota-aawaf.json | ff51f63adc8cafcc6beacd0908d2c811b4aae7985a474eed7164642fb369cbe7 |
| raw-results/baota-aawaf-synthetic.json | 0ab46ee5614a99d5f01b95baab550e2180453decd01350d013a0b58124513b88 |
| raw-results/nginx-modsecurity.json | e6e9f2995386cbe6ce07cecef81955e22f169171704d410abb3e6950c155063d |
| raw-results/nginx-modsecurity-synthetic.json | 22286382a0bd2509577104b1493fb00d2b8a2c76514b3f16928345708a135162 |

## Notes and limitations

- Results are descriptive single-host loopback measurements on the recorded workstation; no SLO pass/fail gate is implied.
- Four targets with exact versions, digests, ruleset, datasets, and measured metrics are required before a report can be marked complete or imported into 0waf-site.
- Raw corpus data, third-party images/packages, vulnerability rules, and secrets are not stored in this report.
- 宝塔 aaWAF runs with the single-IP corpus-replay profile: persistent source-IP bans from attack-count/CC/hard-block state and aaWAF's silent-drop status 444 are neutralized (mapped to its configured 403 block response) so each sample is evaluated independently; detection rules are unchanged.
- Detection and false-positive metrics compare each product's default or open rules with the recorded benchmark configuration; this is not a rule-set-aligned test, and accuracy is affected by the corpus black/white mix (native Nginx's accuracy reflects the white-sample base rate because it does not block).
