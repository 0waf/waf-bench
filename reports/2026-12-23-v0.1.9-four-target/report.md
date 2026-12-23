# waf-bench report: 2026-12-23-v0.1.9-four-target

- Status: **complete** (complete four-target report: yes)
- Date: 2026-12-23
- Generated at: 2026-12-23T16:06:47Z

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
| 0waf | 0waf | 0waf | v0.1.9 | sha256:19ac444023be85c99c826d3240a08bcb0e5a985cd3007598dbe3248c34f063c1 | 0waf/0waf:v0.1.9 | 1.30.9 | sha256:d7173442d6e2a902e4600455642be1e93c65f8322b532e72b52c3d68c7d9590d |
| safeline | safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | compose.yaml | v9.4.7 | v9.4.7 |
| baota-aawaf | aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz | 7.8 | 5.3 |
| nginx-modsecurity | modsecurity | ModSecurity + OWASP CRS | 4.32.0 | sha256:c24784ea3b4f440b885892b57ed9754775d6094538f32af20e61323ae208e1ab | owasp/modsecurity-crs:nginx | 3.0.19 | 4.32.0 |

## Images and packages

| Target | Role | Reference/tags | Version | Image ID | Digest | Digest kind |
| --- | --- | --- | --- | --- | --- | --- |
| 0waf | null | 0waf/0waf:v0.1.9 | v0.1.9 | sha256:8af792e4708cbba0044ac4944f6007b444f6baf5a75d4a4bf084a6e09bc226d3 | sha256:19ac444023be85c99c826d3240a08bcb0e5a985cd3007598dbe3248c34f063c1 | repo\_digest |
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
| 0waf | 96.81% | 0.00% | 99.94% | 14301.19 | mean=4.367, p50=3.296, p95=8.761, p99=21.710 | 223334.40 |
| safeline | 77.36% | 0.02% | 99.54% | 2482.40 | mean=25.697, p50=23.838, p95=38.532, p99=60.089 | 1022668.80 |
| baota-aawaf | 79.03% | 0.08% | 99.52% | 4686.55 | mean=13.418, p50=6.318, p95=39.512, p99=157.546 | 507187.20 |
| nginx-modsecurity | 78.27% | 14.83% | 85.04% | 3217.80 | mean=19.742, p50=15.853, p95=41.521, p99=89.220 | 98457.60 |

A metric with status `not_run`, `error`, or `not_applicable` carries `value: null`; it is displayed as NOT RUN/ERROR and is never treated as zero or as a pass.

## Native Nginx baseline (no WAF)

- Version: 1.30.6; digest: sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703
- Workers: configured 8; observed 8
- Nginx has no WAF: requests pass through to the disposable upstream, so attacks are not blocked and detection is 0%.

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| native-nginx | 0.00% | 0.00% | 98.06% | 50207.19 | mean=1.145, p50=0.793, p95=3.149, p99=4.821 | 14376.96 |

### Native Nginx synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s; peak RSS: 92835.84 KiB

| Scenario | RPS | P95 ms | Requests | Completed | Errors | Status counts |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| benign_get | 77705.31065803474 | 1.91115 | 777125 | 777125 | 0 | 200: 777125 |
| attack_get | 77004.99366348513 | 1.94636 | 770162 | 770162 | 0 | 200: 770162 |
| body_4k_allow | 68323.1398881775 | 2.163576 | 683277 | 683277 | 0 | 200: 683277 |
| body_64k_allow | 30033.17854822016 | 4.676004 | 300366 | 300366 | 0 | 200: 300366 |
| body_1m_allow | 3324.928321189262 | 41.162389 | 33305 | 33305 | 0 | 200: 33305 |

## Four-target synthetic requests

- Concurrency: 64; warmup: 2s; duration per scenario: 10s

| Scenario | 0waf RPS | SafeLine CE RPS | 宝塔 aaWAF RPS | ModSecurity + CRS RPS |
| --- | ---: | ---: | ---: | ---: |
| benign\_get | 60198.44 | 5077.87 | 33215.39 | 6786.15 |
| attack\_get | 61489.88 | 6782.66 | 13836.43 | 6121.07 |
| body\_4k\_allow | 24128.66 | 3150.58 | 14033.77 | 2786.52 |
| body\_64k\_allow | 3469.84 | 611.67 | 1917.69 | 315.88 |
| body\_1m\_allow | 181.85 | 44.79 | 120.88 | 18.46 |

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
| waf-bench BlazeHTTP replay binary | tool | go build ./replay | 4a21517750edc9ce2f73494e67f8ce079310a8107bf70b55116b9a7aa0b7dd93 |
| waf-bench disposable upstream binary | tool | go build ./upstream | e7e060a58742ce6b80fd7c065997cce9a88a282b96067ac2cf55787cfe2343e4 |
| waf-bench loadgen binary | tool | go build ./loadgen | 98c342ba1f018f3e2dc2d409a1d50fabfc3d06f94d7094dbeb17985f79139b15 |
| 0waf BlazeHTTP replay summary | raw\_result | raw-results/0waf.json | d75656e24c3b33bb24d8a9d3556afd847162eb78be86e68087f9541a07fa348f |
| 0waf synthetic scenario results | raw\_result | raw-results/0waf-synthetic.json | 2ce880cfe76fbb1983e29e8caaf08d1fb89a2693545860e5425330250b7781da |
| safeline BlazeHTTP replay summary | raw\_result | raw-results/safeline.json | 001284445bdf0cca7bf9abdb397888a453ece30c8647eb1ff1c8ab57917225c2 |
| safeline synthetic scenario results | raw\_result | raw-results/safeline-synthetic.json | 21f750682752562361a254c31fa6bfa2dab5423f3b18b0994bc394be59ef58e8 |
| baota-aawaf BlazeHTTP replay summary | raw\_result | raw-results/baota-aawaf.json | f77b03fb03a5e75bb6638c2e19389c55dc83cd3850145f97f56ea038ed598216 |
| baota-aawaf synthetic scenario results | raw\_result | raw-results/baota-aawaf-synthetic.json | 4877e7a6034b713532708ab2cfaa025aa720e3acb1df816f996e0c640119c468 |
| nginx-modsecurity BlazeHTTP replay summary | raw\_result | raw-results/nginx-modsecurity.json | 88261a0d73a75963099be83f71407f1c1f1bf5ff0618a4284cb4a295ddb44e13 |
| nginx-modsecurity synthetic scenario results | raw\_result | raw-results/nginx-modsecurity-synthetic.json | bc4c82d2673cf98e7af935e1c59c13fbff005022b52cfeb45a5a21e9173ccc59 |

| Raw result | SHA-256 |
| --- | --- |
| raw-results/0waf.json | d75656e24c3b33bb24d8a9d3556afd847162eb78be86e68087f9541a07fa348f |
| raw-results/0waf-synthetic.json | 2ce880cfe76fbb1983e29e8caaf08d1fb89a2693545860e5425330250b7781da |
| raw-results/safeline.json | 001284445bdf0cca7bf9abdb397888a453ece30c8647eb1ff1c8ab57917225c2 |
| raw-results/safeline-synthetic.json | 21f750682752562361a254c31fa6bfa2dab5423f3b18b0994bc394be59ef58e8 |
| raw-results/baota-aawaf.json | f77b03fb03a5e75bb6638c2e19389c55dc83cd3850145f97f56ea038ed598216 |
| raw-results/baota-aawaf-synthetic.json | 4877e7a6034b713532708ab2cfaa025aa720e3acb1df816f996e0c640119c468 |
| raw-results/nginx-modsecurity.json | 88261a0d73a75963099be83f71407f1c1f1bf5ff0618a4284cb4a295ddb44e13 |
| raw-results/nginx-modsecurity-synthetic.json | bc4c82d2673cf98e7af935e1c59c13fbff005022b52cfeb45a5a21e9173ccc59 |

## Notes and limitations

- Results are descriptive single-host loopback measurements on the recorded workstation; no SLO pass/fail gate is implied.
- Four targets with exact versions, digests, ruleset, datasets, and measured metrics are required before a report can be marked complete or imported into 0waf-site.
- Raw corpus data, third-party images/packages, vulnerability rules, and secrets are not stored in this report.
- 宝塔 aaWAF runs with the single-IP corpus-replay profile: persistent source-IP bans from attack-count/CC/hard-block state and aaWAF's silent-drop status 444 are neutralized (mapped to its configured 403 block response) so each sample is evaluated independently; detection rules are unchanged.
- Detection and false-positive metrics compare each product's default or open rules with the recorded benchmark configuration; this is not a rule-set-aligned test, and accuracy is affected by the corpus black/white mix (native Nginx's accuracy reflects the white-sample base rate because it does not block).
