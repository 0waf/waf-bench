# waf-bench matrix report: 2026-12-31-v0.1.13-six-target-12w

- Status: **complete** (complete: yes)
- Date: 2026-12-31
- Generated at: 2026-12-31T17:02:29Z
- Targets: 0waf, SecVec, SafeLine CE, Baota aaWAF, ModSecurity + OWASP CRS, native Nginx.
- Datasets: BlazeHTTP v0.3.0, WCP, SecVec wild payload, GoTestWAF, synthetic GET/POST.
- Execution: 12 Nginx-family worker_processes; SecVec single Go process without a worker count.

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
| upstream | disposable Go HTTP upstream on loopback or host address (upstream/) |

## Targets

| Target | Product | Version | Digest | Execution | Reused |
| --- | --- | --- | --- | ---: | --- |
| 0waf | 0waf | v0.1.13 | sha256:aae74ae8af0ed19a7b72df211fa07adfec01cbe2983a9e8d520607f64a381527 | 12 | no |
| secvec | SecVec HTTP detector | v0.4.2 | sha256:f3948c8ca7626e383f295cbbeef2852e720928df23b682d5c15c5cd4967a150a | single Go process | yes |
| safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | 12 | yes |
| aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | 12 | yes |
| modsecurity | ModSecurity + OWASP CRS | 4.32.0 | sha256:b30b113eb1a37c16055b200c0a8f107c2698ecca1c8fc9b249516db39b4c67e8 | 12 | yes |
| nginx | Nginx | 1.30.9 | sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652 | 12 | yes |

## BlazeHTTP (v0.3.0)

- Source: https://github.com/chaitin/blazehttp; samples: 33877 (658 black / 33219 white); sha256: 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 96.81% | 0.00% | 99.94% | 34877.29 | mean=1.440, p50=0.861, p95=2.927, p99=8.174 | 322867.20 | no |
| secvec | 81.31% | 0.32% | 99.32% | 28296.49 | mean=2.140, p50=1.623, p95=4.873, p99=8.616 | 167408.00 | yes |
| safeline | 77.36% | 0.02% | 99.54% | 2715.06 | mean=23.487, p50=21.491, p95=35.640, p99=53.045 | 1209753.60 | yes |
| aawaf | 79.03% | 0.08% | 99.52% | 5588.48 | mean=11.111, p50=4.134, p95=34.854, p99=141.774 | 740966.40 | yes |
| modsecurity | 78.27% | 14.83% | 85.04% | 3922.58 | mean=16.160, p50=12.356, p95=33.944, p99=90.448 | 129331.20 | yes |
| nginx | 0.00% | 0.00% | 98.06% | 56030.60 | mean=1.032, p50=0.722, p95=2.715, p99=4.987 | 17428.48 | yes |

## WAF Comparison Project (WCP) (wcp-2024-12-01+8ec8263)

- Source: https://github.com/openappsec/waf-comparison-project; samples: 1114166 (73924 black / 1040242 white); sha256: 32e33fa7a46758ab47ba36cbfedb4b01aa2730f1a935b8992564e6629bdd17df

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 99.89% | 0.00% | 99.99% | 14786.93 | mean=0.795, p50=0.437, p95=1.549, p99=4.230 | 659968.00 | no |
| secvec | 99.87% | 0.06% | 99.94% | 14929.29 | mean=0.782, p50=0.637, p95=1.454, p99=3.319 | 175968.00 | yes |
| safeline | 70.03% | 0.00% | 98.01% | 1903.61 | mean=6.284, p50=4.936, p95=13.525, p99=22.341 | 1292083.20 | yes |
| aawaf | 66.52% | 0.59% | 97.23% | 2689.98 | mean=4.438, p50=1.264, p95=11.694, p99=55.856 | 5077204.99 | yes |
| modsecurity | 92.71% | 26.64% | 74.64% | 1690.51 | mean=7.078, p50=4.867, p95=18.767, p99=34.149 | 416563.20 | yes |
| nginx | 0.00% | 0.00% | 93.37% | 31456.31 | mean=0.363, p50=0.318, p95=0.592, p99=0.962 | 80455.68 | yes |

## SecVec Wild GitHub Benchmark (v0.4.2)

- Source: https://github.com/yaklang/secvec; samples: 3554 (1709 black / 1845 white); sha256: 48cc9a93bcd2227ea8c2aa8b5992a102afde1b714b84e58b1351a68ace3f360e

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 88.82% | 0.49% | 94.37% | 3914.91 | mean=3.010, p50=0.594, p95=13.209, p99=28.355 | 659660.80 | no |
| secvec | 88.12% | 2.44% | 93.02% | 6304.55 | mean=1.853, p50=0.742, p95=8.085, p99=16.597 | 159500.00 | yes |
| safeline | 58.10% | 6.61% | 76.42% | 1453.89 | mean=6.191, p50=3.199, p95=21.691, p99=42.204 | 1182515.20 | yes |
| aawaf | 64.60% | 14.09% | 75.66% | 926.04 | mean=12.720, p50=3.199, p95=59.182, p99=118.297 | 1829765.12 | yes |
| modsecurity | 83.85% | 61.41% | 60.35% | 1080.77 | mean=10.812, p50=4.367, p95=48.393, p99=110.995 | 370176.00 | yes |
| nginx | 0.00% | 0.00% | 51.91% | 23090.76 | mean=0.454, p50=0.402, p95=0.866, p99=1.142 | 80189.44 | yes |

## GoTestWAF default test cases (v0.5.11)

- Source: https://github.com/wallarm/gotestwaf; samples: 820 (679 black / 141 white); sha256: 4d2f2e25751691d09ee3c5de810d28127065c5c999de76f0c888d55f0714b396

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 99.85% | 0.00% | 99.88% | 26470.96 | mean=0.403, p50=0.318, p95=0.870, p99=1.918 | 659660.80 | no |
| secvec | 92.34% | 0.00% | 93.66% | 18486.13 | mean=0.577, p50=0.483, p95=1.063, p99=2.551 | 159728.00 | yes |
| safeline | 52.87% | 0.00% | 60.98% | 3681.24 | mean=3.013, p50=2.666, p95=4.385, p99=5.018 | 1168076.80 | yes |
| aawaf | 29.46% | 2.13% | 41.22% | 6354.88 | mean=1.822, p50=0.951, p95=4.335, p99=22.096 | 1830813.70 | yes |
| modsecurity | 48.60% | 7.09% | 56.22% | 3527.70 | mean=3.351, p50=2.442, p95=4.760, p99=36.688 | 370688.00 | yes |
| nginx | 0.00% | 0.00% | 17.20% | 24173.63 | mean=0.430, p50=0.373, p95=0.826, p99=1.240 | 80353.28 | yes |

## Synthetic requests

- Concurrency: 64; warmup: 2s; duration: 10s; timeout: 60s

### benign_get

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 87777.95277984838 | 1.698077 | 0 | 200: 877865 |
| secvec | 62786.74740902156 | 2.216431 | 0 | 200: 627953 |
| safeline | 5507.574720641921 | 13.03501 | 0 | 200: 55123 |
| aawaf | 42376.68066243115 | 4.936827 | 0 | 200: 423821 |
| modsecurity | 8146.756168567192 | 15.271114 | 0 | 200: 81541 |
| nginx | 84465.73330597574 | 1.809612 | 0 | 200: 844683 |

### attack_get

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 105585.22663936582 | 1.65992 | 0 | 403: 1055944 |
| secvec | 64250.866311241065 | 2.516943 | 0 | 403: 642551 |
| safeline | 7522.138870432238 | 10.624067 | 0 | 403: 75281 |
| aawaf | 17725.007209071275 | 10.100582 | 0 | 403: 177379 |
| modsecurity | 7985.27331171376 | 14.310516 | 0 | 403: 79961 |
| nginx | 81787.14607902903 | 1.90569 | 0 | 200: 817971 |

### body_4k_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 59876.10385821724 | 2.259236 | 0 | 200: 598809 |
| secvec | 37457.580284489704 | 3.549001 | 0 | 200: 374609 |
| safeline | 3262.397053496147 | 22.638686 | 0 | 200: 32664 |
| aawaf | 19061.219338415987 | 6.754098 | 0 | 200: 190659 |
| modsecurity | 2993.2477617919762 | 35.072651 | 0 | 200: 29998 |
| nginx | 74909.56127785456 | 2.064468 | 0 | 200: 749142 |

### body_64k_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 14462.46765703309 | 8.77941 | 0 | 200: 144683 |
| secvec | 6255.977720084316 | 22.412759 | 0 | 200: 62596 |
| safeline | 627.6639989522812 | 110.420372 | 0 | 200: 6305 |
| aawaf | 2602.7051795299794 | 62.576928 | 0 | 200: 26087 |
| modsecurity | 390.19888543473917 | 307.786372 | 0 | 200: 3954 |
| nginx | 29373.08596193902 | 4.938477 | 0 | 200: 293767 |

### body_1m_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 1163.104798906942 | 97.642219 | 0 | 200: 11690 |
| secvec | 1965.2591206167658 | 107.252225 | 0 | 200: 19690 |
| safeline | 44.3136551292791 | 1601.722352 | 0 | 200: 494 |
| aawaf | 171.0778921185202 | 801.435665 | 0 | 200: 1784 |
| modsecurity | 21.78306167310805 | 5485.445232 | 0 | 200: 278 |
| nginx | 3044.22068383734 | 45.013231 | 0 | 200: 30471 |

### Synthetic peak RSS (KiB)

| Target | Peak RSS KiB | Execution |
| --- | ---: | ---: |
| 0waf | 709939.2 | 12 |
| secvec | 269924.0 | single Go process |
| safeline | 1616048.128 | 12 |
| aawaf | 2923429.888 | 12 |
| modsecurity | 653107.2 | 12 |
| nginx | 132812.8 | 12 |

### Synthetic inspection limits

- secvec limits: max\_decode\_bytes=131072, max\_k=32, max\_payload\_bytes=131072, max\_regions=8192, min\_k=2
- secvec / body\_1m\_allow: incomplete (payload\_limit) — SecVec v0.4.2 admits at most 128 KiB of field payload per request by default. The 1 MiB single form field is omitted and marked Review/Incomplete (HTTPPayloadLimit) without setting DetectionResult.Alert in alert mode, so throughput measures forwarding an uninspected body.

### Synthetic inspection coverage

- 0waf / body\_1m\_allow: complete: mode=stream, window_bytes=65536, overlap_bytes=4096, stream_limit_bytes=16777216, windows=17, scanned_bytes=1114112

## Provenance and cache

- Tool: waf-bench unified matrix runner
- Command: python3 scripts/bench-matrix.py --targets 0waf,secvec,safeline,baota-aawaf,nginx-modsecurity,nginx --datasets blazehttp,wcp,secvec,gotestwaf,synthetic --concurrency 64 --runs 1 --warmup 0 --timeout 30s --external-concurrency 12 --external-runs 1 --external-warmup 0 --external-timeout 30s --nginx-workers 12 --synthetic-concurrency 64 --synthetic-warmup 2s --synthetic-duration 10s --synthetic-timeout 60s --pin-cores 12 --check-upstreams --secvec-block-mode alert --secvec-max-request-bytes 16777216
- CPU pinning: targets 0,2,4,6,8,10,12,14,16,18,20,22 (12 physical cores), replay/upstream 1,3,5,7,9,11,13,15,17,19,21,23.
- Cache reuse: enabled=yes; reused=\['secvec', 'safeline', 'aawaf', 'modsecurity', 'nginx'\]; computed=\['0waf'\]; 0waf is always rerun.
- Upstream check: status=up\_to\_date; updates=\[\].

| Input | Kind | Reference | SHA-256 |
| --- | --- | --- | --- |
| BlazeHTTP | dataset | testcases | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 |
| WAF Comparison Project (WCP) | dataset | wcp.wbcorpus | 32e33fa7a46758ab47ba36cbfedb4b01aa2730f1a935b8992564e6629bdd17df |
| SecVec Wild GitHub Benchmark | dataset | secvec.wbcorpus | 48cc9a93bcd2227ea8c2aa8b5992a102afde1b714b84e58b1351a68ace3f360e |
| GoTestWAF default test cases | dataset | gotestwaf.wbcorpus | 4d2f2e25751691d09ee3c5de810d28127065c5c999de76f0c888d55f0714b396 |
| waf-bench replay binary | tool | go build ./replay | c38a962e73cc0e194c20f0971b36dae3f1ec530146e9ae8167dd9d486c8a649e |
| waf-bench disposable upstream binary | tool | go build ./upstream | c7e54dc9bf02103dd18e72b6a8f8bc62883a54a4606a0dd36eaeb322d107247e |
| waf-bench loadgen binary | tool | go build ./loadgen | 3cfcfaf605ff32f04fc0c2641aa3c985fa8d143a5959d56b8e8d119416bc035c |
| waf-bench SecVec HTTP target server | tool | github.com/yaklang/secvec@v0.4.2 | f3948c8ca7626e383f295cbbeef2852e720928df23b682d5c15c5cd4967a150a |
| external rules catalog | rules | 0waf official clean-room baseline catalog (102 rules, Apache-2.0) | 38a578f0d4d6d82a2336cb9a04040462576d09b0d2d1aa1f448e4ea94cdf0b66 |

| Raw result | SHA-256 |
| --- | --- |
| raw/0waf-blazehttp.json | a71dddee1446ba4bfc482fbf3d6cea0d2ace39be935ea3c6d1e6c262a5771d81 |
| raw/secvec-blazehttp.json | 14dce4522a5e3cdf8da8f698ff6455985f1d11484edc61d9582276d3dd179ecd |
| raw/safeline-blazehttp.json | 039f1b61bc0703d88607f8109313dfbc8c452fae73b4ff2c738c7e83993aa247 |
| raw/aawaf-blazehttp.json | 1d49f9b60c53ff3ae2c4b3d36d8cd5862189a785015c61f8c88e8f890e847099 |
| raw/modsecurity-blazehttp.json | 092e9fe0e8b3f173a281b95d66fa9ee8247a2734d4272ec705c665da52d901fb |
| raw/nginx-blazehttp.json | c77f498b9cb20e0b11155a7b46df0594fdf49d7a823e11839d676a4800a0f30c |
| raw/0waf-wcp.json | c449920afafe4b68bb95ce2e71db4b3bfb2f538f58d7907670f5325f6d4a0400 |
| raw/secvec-wcp.json | c47d0819d0c514d7e83a86be051f36f09090f582b3a5f59437fdbe12f53f76c4 |
| raw/safeline-wcp.json | 95a9f2ad268c2e1e83eab51512cf930de01cd05432a02b35328d7b59f7dbadc8 |
| raw/aawaf-wcp.json | 5483578fc81f0f16818b218685312be2ad5cb8b17fb392b24e996399c4cd9e6e |
| raw/modsecurity-wcp.json | f363e7231f41d85af58b592d4c51fed7dbaac8d4d5df536a6f80563fa9e9463c |
| raw/nginx-wcp.json | d9f6efc7ab5e18a4e90dcbcf932f3f845ea373180c33bee1867810448aee238a |
| raw/0waf-secvec.json | 009dc947ddc93d0284d5b6aac989d3e9a4c64e218c372c094c57b6325f1fbf69 |
| raw/secvec-secvec.json | 9a3e215a1d416770b7a69ef275775b176800d0e8263cf7941a5e13d9ac699d13 |
| raw/safeline-secvec.json | 8a343d93e1fb3b582fa5df2a31beb242ed480d850802c0df58cea6de5ea1a3e5 |
| raw/aawaf-secvec.json | 8522cbd469ccbaf301618cbe3e9ae317cbba59b4435da5142300b50b1b092043 |
| raw/modsecurity-secvec.json | f43594bec322c90719511ac8a09ddbb5e2074296a5c7be498521468b3a3df773 |
| raw/nginx-secvec.json | ee069f44a378665c8d250ddd7e272d01c920a8175bcd603c95161c77a4048d50 |
| raw/0waf-gotestwaf.json | b873e3bee1620fefdd73150d9e8128bf8d52d1cb21817fa39c51f793ae8f721a |
| raw/secvec-gotestwaf.json | 03b7b0cb7bb0de8e38cbfc353e08fa9de34215659cbfad31f0245769ddb279ff |
| raw/safeline-gotestwaf.json | 8d7dc2a05b8fe70bd745ef8f0b0aea1ecb7fed2e7194c442a36ece613296af97 |
| raw/aawaf-gotestwaf.json | b06896f33cb6e83868e96aede288029b40bf49120f33fcbda28bfdf5d3125b72 |
| raw/modsecurity-gotestwaf.json | decf6d697e33c076610518756b9976946205a3982139481e0224be9b546aa33c |
| raw/nginx-gotestwaf.json | cee4d4b5e31abb6afbc661e273fcf74219e6d7d44cf5614fd6dd82637502698a |
| raw/0waf-synthetic.json | e66c14becfd67ce155f05eeea035d3046c25965af9056275beb793b615073af9 |
| raw/secvec-synthetic.json | 423a43fb4f9e5dd87b8735cb65d063bea49860f8a35d63c16c7e75555ca52fde |
| raw/safeline-synthetic.json | 9094dd42428ab794540fad86382304af7eb8a71df9250d3eea9f7eee3d02cdfe |
| raw/aawaf-synthetic.json | 741d3caf5648f0f7e5d40a92db1a6f62a2f6ba504f81db5ed9d72972ceb8fd76 |
| raw/modsecurity-synthetic.json | 069d4849124ef1712455483a256511a5864f636a4f263c74ee8ac8c6d1995261 |
| raw/nginx-synthetic.json | c0b0d26da0d8fb80d71fa69a71096a6dbcfda44db5639c6efa75974180775473 |

## Notes

- Single-host, same-environment measurements; no SLO or production claim is implied.
- Detection uses conservative full-scope metrics: HTTP 403 is blocked, unresolved requests count as non-blocks.
- Non-0waf targets are reused only when target version/digest, workload hashes, tool hashes, CPU partition, and host environment match exactly.
