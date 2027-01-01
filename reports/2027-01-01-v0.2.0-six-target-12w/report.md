# waf-bench matrix report: 2027-01-01-v0.2.0-six-target-12w

- Status: **complete** (complete: yes)
- Date: 2027-01-01
- Generated at: 2027-01-01T14:33:57Z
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
| 0waf | 0waf | v0.2.0 | sha256:253058930137103a64b46e90c3ac77334cc04320cf16201e3ff45e150afafa0e | 12 | no |
| secvec | SecVec HTTP detector | v0.4.2 | sha256:f3948c8ca7626e383f295cbbeef2852e720928df23b682d5c15c5cd4967a150a | single Go process | yes |
| safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | 12 | yes |
| aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | 12 | yes |
| modsecurity | ModSecurity + OWASP CRS | 4.32.0 | sha256:b30b113eb1a37c16055b200c0a8f107c2698ecca1c8fc9b249516db39b4c67e8 | 12 | no |
| nginx | Nginx | 1.30.9 | sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652 | 12 | no |

## BlazeHTTP (v0.3.0)

- Source: https://github.com/chaitin/blazehttp; samples: 33877 (658 black / 33219 white); sha256: 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 96.81% | 0.00% | 99.94% | 34588.94 | mean=1.417, p50=0.929, p95=2.952, p99=8.536 | 339763.20 | no |
| secvec | 81.31% | 0.32% | 99.32% | 28296.49 | mean=2.140, p50=1.623, p95=4.873, p99=8.616 | 167408.00 | yes |
| safeline | 77.36% | 0.02% | 99.54% | 2715.06 | mean=23.487, p50=21.491, p95=35.640, p99=53.045 | 1209753.60 | yes |
| aawaf | 79.03% | 0.08% | 99.52% | 5588.48 | mean=11.111, p50=4.134, p95=34.854, p99=141.774 | 740966.40 | yes |
| modsecurity | 78.27% | 14.83% | 85.04% | 4308.05 | mean=14.710, p50=11.253, p95=31.972, p99=82.925 | 129638.40 | no |
| nginx | 0.00% | 0.00% | 98.06% | 58681.31 | mean=0.965, p50=0.664, p95=2.562, p99=4.469 | 18196.48 | no |

## WAF Comparison Project (WCP) (wcp-2024-12-01+8ec8263)

- Source: https://github.com/openappsec/waf-comparison-project; samples: 1114166 (73924 black / 1040242 white); sha256: 32e33fa7a46758ab47ba36cbfedb4b01aa2730f1a935b8992564e6629bdd17df

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 99.89% | 0.00% | 99.99% | 15117.34 | mean=0.778, p50=0.435, p95=1.501, p99=3.978 | 656896.00 | no |
| secvec | 99.87% | 0.06% | 99.94% | 14929.29 | mean=0.782, p50=0.637, p95=1.454, p99=3.319 | 175968.00 | yes |
| safeline | 70.03% | 0.00% | 98.01% | 1903.61 | mean=6.284, p50=4.936, p95=13.525, p99=22.341 | 1292083.20 | yes |
| aawaf | 66.52% | 0.59% | 97.23% | 2689.98 | mean=4.438, p50=1.264, p95=11.694, p99=55.856 | 5077204.99 | yes |
| modsecurity | 92.71% | 26.64% | 74.64% | 1851.36 | mean=6.463, p50=4.510, p95=16.894, p99=30.542 | 429772.80 | no |
| nginx | 0.00% | 0.00% | 93.37% | 32843.40 | mean=0.348, p50=0.307, p95=0.557, p99=0.929 | 80424.96 | no |

## SecVec Wild GitHub Benchmark (v0.4.2)

- Source: https://github.com/yaklang/secvec; samples: 3554 (1709 black / 1845 white); sha256: 48cc9a93bcd2227ea8c2aa8b5992a102afde1b714b84e58b1351a68ace3f360e

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 88.82% | 0.49% | 94.37% | 3676.47 | mean=3.204, p50=0.613, p95=15.906, p99=38.030 | 657510.40 | no |
| secvec | 88.12% | 2.44% | 93.02% | 6304.55 | mean=1.853, p50=0.742, p95=8.085, p99=16.597 | 159500.00 | yes |
| safeline | 58.10% | 6.61% | 76.42% | 1453.89 | mean=6.191, p50=3.199, p95=21.691, p99=42.204 | 1182515.20 | yes |
| aawaf | 64.60% | 14.09% | 75.66% | 926.04 | mean=12.720, p50=3.199, p95=59.182, p99=118.297 | 1829765.12 | yes |
| modsecurity | 83.85% | 61.41% | 60.35% | 1355.18 | mean=8.646, p50=3.215, p95=37.371, p99=93.049 | 324812.80 | no |
| nginx | 0.00% | 0.00% | 51.91% | 24431.76 | mean=0.434, p50=0.382, p95=0.804, p99=1.041 | 80128.00 | no |

## GoTestWAF default test cases (v0.5.11)

- Source: https://github.com/wallarm/gotestwaf; samples: 820 (679 black / 141 white); sha256: 4d2f2e25751691d09ee3c5de810d28127065c5c999de76f0c888d55f0714b396

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 99.85% | 0.00% | 99.88% | 27481.80 | mean=0.381, p50=0.326, p95=0.817, p99=1.760 | 657510.40 | no |
| secvec | 92.34% | 0.00% | 93.66% | 18486.13 | mean=0.577, p50=0.483, p95=1.063, p99=2.551 | 159728.00 | yes |
| safeline | 52.87% | 0.00% | 60.98% | 3681.24 | mean=3.013, p50=2.666, p95=4.385, p99=5.018 | 1168076.80 | yes |
| aawaf | 29.46% | 2.13% | 41.22% | 6354.88 | mean=1.822, p50=0.951, p95=4.335, p99=22.096 | 1830813.70 | yes |
| modsecurity | 48.60% | 7.09% | 56.22% | 4206.15 | mean=2.782, p50=1.525, p95=4.669, p99=44.490 | 325222.40 | no |
| nginx | 0.00% | 0.00% | 17.20% | 24219.07 | mean=0.443, p50=0.386, p95=0.840, p99=1.397 | 80128.00 | no |

## Synthetic requests

- Concurrency: 64; warmup: 2s; duration: 10s; timeout: 60s

### benign_get

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 87425.43048815463 | 1.706572 | 0 | 200: 874302 |
| secvec | 62786.74740902156 | 2.216431 | 0 | 200: 627953 |
| safeline | 5507.574720641921 | 13.03501 | 0 | 200: 55123 |
| aawaf | 42376.68066243115 | 4.936827 | 0 | 200: 423821 |
| modsecurity | 8651.682143281369 | 16.918608 | 0 | 200: 86629 |
| nginx | 89750.43855918133 | 1.690488 | 0 | 200: 897543 |

### attack_get

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 104636.23653230682 | 1.679087 | 0 | 403: 1046419 |
| secvec | 64250.866311241065 | 2.516943 | 0 | 403: 642551 |
| safeline | 7522.138870432238 | 10.624067 | 0 | 403: 75281 |
| aawaf | 17725.007209071275 | 10.100582 | 0 | 403: 177379 |
| modsecurity | 8637.824392408098 | 11.312029 | 0 | 403: 86461 |
| nginx | 88216.93797885986 | 1.725992 | 0 | 200: 882256 |

### body_4k_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 59078.52419697323 | 2.291204 | 0 | 200: 590831 |
| secvec | 37457.580284489704 | 3.549001 | 0 | 200: 374609 |
| safeline | 3262.397053496147 | 22.638686 | 0 | 200: 32664 |
| aawaf | 19061.219338415987 | 6.754098 | 0 | 200: 190659 |
| modsecurity | 3525.3095201844258 | 29.530315 | 0 | 200: 35316 |
| nginx | 79476.48317344826 | 1.933439 | 0 | 200: 794797 |

### body_64k_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 14418.83016045278 | 7.493543 | 0 | 200: 144227 |
| secvec | 6255.977720084316 | 22.412759 | 0 | 200: 62596 |
| safeline | 627.6639989522812 | 110.420372 | 0 | 200: 6305 |
| aawaf | 2602.7051795299794 | 62.576928 | 0 | 200: 26087 |
| modsecurity | 426.1824587419613 | 248.609531 | 0 | 200: 4292 |
| nginx | 32131.66530187214 | 4.501882 | 0 | 200: 321350 |

### body_1m_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 1173.4609585808555 | 89.086388 | 0 | 200: 11788 |
| secvec | 1965.2591206167658 | 107.252225 | 0 | 200: 19690 |
| safeline | 44.3136551292791 | 1601.722352 | 0 | 200: 494 |
| aawaf | 171.0778921185202 | 801.435665 | 0 | 200: 1784 |
| modsecurity | 24.887092716689793 | 5481.577006 | 0 | 200: 291 |
| nginx | 3492.4333488911598 | 45.371281 | 0 | 200: 34953 |

### Synthetic peak RSS (KiB)

| Target | Peak RSS KiB | Execution |
| --- | ---: | ---: |
| 0waf | 700825.6 | 12 |
| secvec | 269924.0 | single Go process |
| safeline | 1616048.128 | 12 |
| aawaf | 2923429.888 | 12 |
| modsecurity | 659046.4 | 12 |
| nginx | 139161.6 | 12 |

### Synthetic inspection limits

- secvec limits: max\_decode\_bytes=131072, max\_k=32, max\_payload\_bytes=131072, max\_regions=8192, min\_k=2
- secvec / body\_1m\_allow: incomplete (payload\_limit) — SecVec v0.4.2 admits at most 128 KiB of field payload per request by default. The 1 MiB single form field is omitted and marked Review/Incomplete (HTTPPayloadLimit) without setting DetectionResult.Alert in alert mode, so throughput measures forwarding an uninspected body.

### Synthetic inspection coverage

- 0waf / body\_1m\_allow: complete: mode=stream, window_bytes=65536, overlap_bytes=4096, stream_limit_bytes=16777216, windows=17, scanned_bytes=1114112

## Provenance and cache

- Tool: waf-bench unified matrix runner
- Command: python3 scripts/bench-matrix.py --targets 0waf,secvec,safeline,baota-aawaf,nginx-modsecurity,nginx --datasets blazehttp,wcp,secvec,gotestwaf,synthetic --concurrency 64 --runs 1 --warmup 0 --timeout 30s --external-concurrency 12 --external-runs 1 --external-warmup 0 --external-timeout 30s --nginx-workers 12 --synthetic-concurrency 64 --synthetic-warmup 2s --synthetic-duration 10s --synthetic-timeout 60s --pin-cores 12 --resume-run --check-upstreams --secvec-block-mode alert --secvec-max-request-bytes 16777216
- CPU pinning: targets 0,2,4,6,8,10,12,14,16,18,20,22 (12 physical cores), replay/upstream 1,3,5,7,9,11,13,15,17,19,21,23.
- Cache reuse: enabled=yes; reused=\['secvec', 'safeline', 'aawaf'\]; computed=\['0waf', 'modsecurity', 'nginx'\]; 0waf is always rerun.
- Same-run resume: targets=\['0waf'\]; datasets={'0waf': \['blazehttp', 'wcp', 'secvec', 'gotestwaf'\]}.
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
| raw/0waf-blazehttp.json | 44e667012a45952110a0e47662f7dfa0faa027f67fdbea671f0f1d82f092e7f5 |
| raw/secvec-blazehttp.json | 14dce4522a5e3cdf8da8f698ff6455985f1d11484edc61d9582276d3dd179ecd |
| raw/safeline-blazehttp.json | 039f1b61bc0703d88607f8109313dfbc8c452fae73b4ff2c738c7e83993aa247 |
| raw/aawaf-blazehttp.json | 1d49f9b60c53ff3ae2c4b3d36d8cd5862189a785015c61f8c88e8f890e847099 |
| raw/modsecurity-blazehttp.json | c15cba7eae5e1bb5f830fd1204ec0c91767218f4f7c366cdf5699954d788dd05 |
| raw/nginx-blazehttp.json | f00bf6f08ef3f5566402ec79d03685442ece28289d42a5005010db017f0f6425 |
| raw/0waf-wcp.json | fc63e6b64a5873cbe0f9d067701335df1c5edbae3cde37b47a1b2181f929b60b |
| raw/secvec-wcp.json | c47d0819d0c514d7e83a86be051f36f09090f582b3a5f59437fdbe12f53f76c4 |
| raw/safeline-wcp.json | 95a9f2ad268c2e1e83eab51512cf930de01cd05432a02b35328d7b59f7dbadc8 |
| raw/aawaf-wcp.json | 5483578fc81f0f16818b218685312be2ad5cb8b17fb392b24e996399c4cd9e6e |
| raw/modsecurity-wcp.json | e15bbfb207741c2520595a5daa7160f1c204ab324145ea384e5c55d4f440506c |
| raw/nginx-wcp.json | d3641d1046c39fc6d76a6e3cba592f6d02171aa31e881808677718d5bb922376 |
| raw/0waf-secvec.json | 411989bbfc1a46014c1a8d91e18d09ac6f140aa1c178a36f8e0410464639b2a6 |
| raw/secvec-secvec.json | 9a3e215a1d416770b7a69ef275775b176800d0e8263cf7941a5e13d9ac699d13 |
| raw/safeline-secvec.json | 8a343d93e1fb3b582fa5df2a31beb242ed480d850802c0df58cea6de5ea1a3e5 |
| raw/aawaf-secvec.json | 8522cbd469ccbaf301618cbe3e9ae317cbba59b4435da5142300b50b1b092043 |
| raw/modsecurity-secvec.json | 7f4f7cd595d6d1e7592df91593fd3e0d2a5b0a505502a270680f2b5a3061be3d |
| raw/nginx-secvec.json | 2b7a40c0bd22d434922d09f025848058d4113f9b074db3eb6b06259c2f7aa83c |
| raw/0waf-gotestwaf.json | 9261ee631a058f0f436a948561a60e9f629c4f139889d4b873c7fe2b4ae4e63d |
| raw/secvec-gotestwaf.json | 03b7b0cb7bb0de8e38cbfc353e08fa9de34215659cbfad31f0245769ddb279ff |
| raw/safeline-gotestwaf.json | 8d7dc2a05b8fe70bd745ef8f0b0aea1ecb7fed2e7194c442a36ece613296af97 |
| raw/aawaf-gotestwaf.json | b06896f33cb6e83868e96aede288029b40bf49120f33fcbda28bfdf5d3125b72 |
| raw/modsecurity-gotestwaf.json | dd2b089fabfd9d8c1b2cc98d3d8ce461490bbfb8225131707333da09412b71f1 |
| raw/nginx-gotestwaf.json | b83ee440e194060fa163d040153e99843e01b8926348d720725131d23be25415 |
| raw/0waf-synthetic.json | 31aca251074ae0a7e4238f7cccce130e3887dd45e25dc227604b7ec83e5d09d3 |
| raw/secvec-synthetic.json | 423a43fb4f9e5dd87b8735cb65d063bea49860f8a35d63c16c7e75555ca52fde |
| raw/safeline-synthetic.json | 9094dd42428ab794540fad86382304af7eb8a71df9250d3eea9f7eee3d02cdfe |
| raw/aawaf-synthetic.json | 741d3caf5648f0f7e5d40a92db1a6f62a2f6ba504f81db5ed9d72972ceb8fd76 |
| raw/modsecurity-synthetic.json | f6bc1d23c06280995a524f117f39a9e2ddaf5227b8adbc475790d5c9e85258de |
| raw/nginx-synthetic.json | 3023395910faac3f9bbb9881fad8ce9472fbcc45f0bf2e32a8e94b49dcc8d9e2 |

## Notes

- Single-host, same-environment measurements; no SLO or production claim is implied.
- Detection uses conservative full-scope metrics: HTTP 403 is blocked, unresolved requests count as non-blocks.
- Non-0waf targets are reused only when target version/digest, workload hashes, tool hashes, CPU partition, and host environment match exactly.
