# waf-bench matrix report: 2026-12-31-v0.1.11-six-target

- Status: **complete** (complete: yes)
- Date: 2026-12-31
- Generated at: 2026-12-31T02:57:54Z
- Targets: 0waf, SecVec, SafeLine CE, Baota aaWAF, ModSecurity + OWASP CRS, native Nginx.
- Datasets: BlazeHTTP v0.3.0, WCP, SecVec wild payload, GoTestWAF, synthetic GET/POST.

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

| Target | Product | Version | Digest | Workers | Reused |
| --- | --- | --- | --- | ---: | --- |
| 0waf | 0waf | v0.1.11 | sha256:19092cb725b619c08d31ae56cae07aa2cd67d461616d02a4f4acfc21f856b980 | 8 | no |
| secvec | SecVec HTTP detector | v0.4.2 | sha256:599ac5947af574e8a6012e6642723899af29e4e00df6118677a45849b562d377 | 8 | yes |
| safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | 8 | yes |
| aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | 8 | yes |
| modsecurity | ModSecurity + OWASP CRS | 4.32.0 | sha256:b30b113eb1a37c16055b200c0a8f107c2698ecca1c8fc9b249516db39b4c67e8 | 8 | no |
| nginx | Nginx | 1.30.9 | sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652 | 8 | no |

## BlazeHTTP (v0.3.0)

- Source: https://github.com/chaitin/blazehttp; samples: 33877 (658 black / 33219 white); sha256: 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 96.81% | 0.00% | 99.94% | 32325.84 | mean=1.659, p50=1.071, p95=3.655, p99=11.017 | 285388.80 | no |
| secvec | 81.31% | 0.32% | 99.32% | 26738.09 | mean=2.291, p50=1.747, p95=5.506, p99=11.095 | 118744.00 | yes |
| safeline | 77.36% | 0.02% | 99.54% | 2716.38 | mean=23.479, p50=21.349, p95=36.963, p99=54.029 | 908083.20 | yes |
| aawaf | 79.03% | 0.08% | 99.52% | 5211.80 | mean=12.066, p50=5.403, p95=37.506, p99=139.760 | 510054.40 | yes |
| modsecurity | 78.27% | 14.83% | 85.04% | 3298.55 | mean=19.272, p50=15.617, p95=39.509, p99=81.515 | 111820.80 | no |
| nginx | 0.00% | 0.00% | 98.06% | 59347.35 | mean=0.963, p50=0.673, p95=2.634, p99=4.686 | 13547.52 | no |

## WAF Comparison Project (WCP) (wcp-2024-12-01+8ec8263)

- Source: https://github.com/openappsec/waf-comparison-project; samples: 1114166 (73924 black / 1040242 white); sha256: 32e33fa7a46758ab47ba36cbfedb4b01aa2730f1a935b8992564e6629bdd17df

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 99.89% | 0.00% | 99.99% | 10981.00 | mean=0.713, p50=0.384, p95=1.328, p99=3.531 | 560844.80 | no |
| secvec | 99.87% | 0.06% | 99.94% | 12740.69 | mean=0.611, p50=0.509, p95=1.081, p99=2.321 | 118744.00 | yes |
| safeline | 70.03% | 0.00% | 98.01% | 1881.24 | mean=4.233, p50=3.268, p95=9.241, p99=15.631 | 950988.80 | yes |
| aawaf | 66.52% | 0.59% | 97.23% | 2222.23 | mean=3.579, p50=1.037, p95=9.192, p99=45.815 | 4787798.02 | yes |
| modsecurity | 92.71% | 26.64% | 74.64% | 1369.65 | mean=5.823, p50=4.083, p95=15.198, p99=27.823 | 324608.00 | no |
| nginx | 0.00% | 0.00% | 93.37% | 23919.61 | mean=0.318, p50=0.287, p95=0.499, p99=0.703 | 58470.40 | no |

## SecVec Wild GitHub Benchmark (v0.4.2)

- Source: https://github.com/yaklang/secvec; samples: 3554 (1709 black / 1845 white); sha256: 48cc9a93bcd2227ea8c2aa8b5992a102afde1b714b84e58b1351a68ace3f360e

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 88.82% | 0.49% | 94.37% | 2736.34 | mean=2.871, p50=0.516, p95=14.683, p99=37.870 | 535859.20 | no |
| secvec | 88.12% | 2.44% | 93.02% | 5486.44 | mean=1.433, p50=0.545, p95=6.015, p99=12.237 | 91920.00 | yes |
| safeline | 58.10% | 6.61% | 76.42% | 1440.89 | mean=4.161, p50=2.222, p95=13.308, p99=32.169 | 900608.00 | yes |
| aawaf | 64.60% | 14.09% | 75.66% | 581.25 | mean=13.536, p50=3.803, p95=62.811, p99=117.054 | 1417674.75 | yes |
| modsecurity | 83.85% | 61.41% | 60.35% | 952.17 | mean=8.279, p50=3.192, p95=37.441, p99=84.804 | 233164.80 | no |
| nginx | 0.00% | 0.00% | 51.91% | 22595.82 | mean=0.323, p50=0.300, p95=0.545, p99=0.688 | 58142.72 | no |

## GoTestWAF default test cases (v0.5.11)

- Source: https://github.com/wallarm/gotestwaf; samples: 820 (679 black / 141 white); sha256: 4d2f2e25751691d09ee3c5de810d28127065c5c999de76f0c888d55f0714b396

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 99.85% | 0.00% | 99.88% | 24632.79 | mean=0.295, p50=0.254, p95=0.563, p99=1.005 | 535859.20 | no |
| secvec | 92.34% | 0.00% | 93.66% | 19564.69 | mean=0.377, p50=0.333, p95=0.578, p99=1.355 | 89956.00 | yes |
| safeline | 52.87% | 0.00% | 60.98% | 3679.82 | mean=2.001, p50=1.801, p95=2.987, p99=3.342 | 900812.80 | yes |
| aawaf | 29.46% | 2.13% | 41.22% | 5650.34 | mean=1.366, p50=0.802, p95=3.506, p99=11.572 | 1414529.02 | yes |
| modsecurity | 48.60% | 7.09% | 56.22% | 2855.89 | mean=2.768, p50=1.501, p95=3.416, p99=45.033 | 233164.80 | no |
| nginx | 0.00% | 0.00% | 17.20% | 21366.98 | mean=0.338, p50=0.305, p95=0.597, p99=0.867 | 58019.84 | no |

## Synthetic requests

- Concurrency: 64; warmup: 2s; duration: 10s; timeout: 60s

### benign_get

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 84968.7935304947 | 1.776491 | 0 | 200: 849748 |
| secvec | 72719.71354691625 | 1.89525 | 0 | 200: 727248 |
| safeline | 5550.320608757414 | 13.215026 | 0 | 200: 55548 |
| aawaf | 36536.37466617107 | 3.986837 | 0 | 200: 365419 |
| modsecurity | 6608.136504538549 | 15.79471 | 0 | 200: 66138 |
| nginx | 88374.23067355681 | 1.74333 | 0 | 200: 883829 |

### attack_get

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 92220.70815566671 | 1.653183 | 0 | 403: 922282 |
| secvec | 62284.528427044854 | 2.496433 | 0 | 403: 622885 |
| safeline | 7458.524072492253 | 11.000026 | 0 | 403: 74649 |
| aawaf | 14526.07160467489 | 9.512365 | 0 | 403: 145344 |
| modsecurity | 6695.0654760692605 | 13.600493 | 0 | 403: 67047 |
| nginx | 86584.52849855243 | 1.80143 | 0 | 200: 865954 |

### body_4k_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 54294.532004631845 | 2.318153 | 0 | 200: 543021 |
| secvec | 36011.5672317559 | 3.491343 | 0 | 200: 360160 |
| safeline | 3273.744795650293 | 23.041534 | 0 | 200: 32773 |
| aawaf | 15463.807219785938 | 8.394323 | 0 | 200: 154707 |
| modsecurity | 2850.9097711165323 | 35.734651 | 0 | 200: 28566 |
| nginx | 77076.54561303937 | 2.016488 | 0 | 200: 770842 |

### body_64k_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 12145.1534810465 | 8.840205 | 0 | 200: 121502 |
| secvec | 5507.14167747988 | 25.269752 | 0 | 200: 55131 |
| safeline | 628.5448142677253 | 110.882426 | 0 | 200: 6319 |
| aawaf | 2009.076708576423 | 62.162981 | 0 | 200: 20185 |
| modsecurity | 315.1356296426109 | 303.84587 | 0 | 200: 3238 |
| nginx | 31016.460305955417 | 4.685018 | 0 | 200: 310215 |

### body_1m_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 867.2309323803165 | 113.473212 | 0 | 200: 8714 |
| secvec | 2279.541927176777 | 49.617136 | 0 | 200: 22835 |
| safeline | 44.01158838645131 | 1651.481121 | 0 | 200: 496 |
| aawaf | 123.99815392398499 | 1562.649429 | 0 | 200: 1342 |
| modsecurity | 19.124071733651476 | 6076.177595 | 0 | 200: 239 |
| nginx | 3137.7688090081856 | 33.135263 | 0 | 200: 31417 |

### Synthetic peak RSS (KiB)

| Target | Peak RSS KiB | Workers |
| --- | ---: | ---: |
| 0waf | 588288.0 | 8 |
| secvec | 238632.0 | 8 |
| safeline | 1306624.0 | 8 |
| aawaf | 2306867.2 | 8 |
| modsecurity | 558182.4 | 8 |
| nginx | 111820.8 | 8 |

## Provenance and cache

- Tool: waf-bench unified matrix runner
- Command: python3 scripts/bench-matrix.py --targets 0waf,secvec,safeline,baota-aawaf,nginx-modsecurity,nginx --datasets blazehttp,wcp,secvec,gotestwaf,synthetic --concurrency 64 --runs 1 --warmup 0 --timeout 30s --external-concurrency 8 --external-runs 1 --external-warmup 0 --external-timeout 30s --nginx-workers 8 --synthetic-concurrency 64 --synthetic-warmup 2s --synthetic-duration 10s --synthetic-timeout 60s --pin-cores 12 --secvec-block-mode alert --secvec-max-request-bytes 16777216
- CPU pinning: targets 0,2,4,6,8,10,12,14,16,18,20,22 (12 physical cores), replay/upstream 1,3,5,7,9,11,13,15,17,19,21,23.
- Cache reuse: enabled=yes; reused=\['secvec', 'safeline', 'aawaf'\]; computed=\['0waf', 'modsecurity', 'nginx'\]; 0waf is always rerun.

| Input | Kind | Reference | SHA-256 |
| --- | --- | --- | --- |
| BlazeHTTP | dataset | testcases | 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291 |
| WAF Comparison Project (WCP) | dataset | wcp.wbcorpus | 32e33fa7a46758ab47ba36cbfedb4b01aa2730f1a935b8992564e6629bdd17df |
| SecVec Wild GitHub Benchmark | dataset | secvec.wbcorpus | 48cc9a93bcd2227ea8c2aa8b5992a102afde1b714b84e58b1351a68ace3f360e |
| GoTestWAF default test cases | dataset | gotestwaf.wbcorpus | 4d2f2e25751691d09ee3c5de810d28127065c5c999de76f0c888d55f0714b396 |
| waf-bench replay binary | tool | go build ./replay | c38a962e73cc0e194c20f0971b36dae3f1ec530146e9ae8167dd9d486c8a649e |
| waf-bench disposable upstream binary | tool | go build ./upstream | c7e54dc9bf02103dd18e72b6a8f8bc62883a54a4606a0dd36eaeb322d107247e |
| waf-bench loadgen binary | tool | go build ./loadgen | 3cfcfaf605ff32f04fc0c2641aa3c985fa8d143a5959d56b8e8d119416bc035c |
| waf-bench SecVec HTTP target server | tool | github.com/yaklang/secvec@v0.4.2 | 599ac5947af574e8a6012e6642723899af29e4e00df6118677a45849b562d377 |
| external rules catalog | rules | 0waf official clean-room baseline catalog (102 rules, Apache-2.0) | 38a578f0d4d6d82a2336cb9a04040462576d09b0d2d1aa1f448e4ea94cdf0b66 |

| Raw result | SHA-256 |
| --- | --- |
| raw/0waf-blazehttp.json | 59c7c5faa85de3cc1764b6907cd270ecfcc0fae15ee416464361cb557c9d051f |
| raw/secvec-blazehttp.json | 9e42f996668cbe68e8cc337ddfcc63544f60ca0f6807e1f54fe45be66ec17080 |
| raw/safeline-blazehttp.json | 6235057f5e52e33319ef9fb33e39ca39f8fd9d6294b8edb5c5174723f60268f6 |
| raw/aawaf-blazehttp.json | 8a406d8ac007a854e0e3239fb065180c1dc2ac5de2ad6af7b94db78063483af8 |
| raw/modsecurity-blazehttp.json | 8503d59668df45bde2f6effc86e062ab95ba40ee73d376b2f894a82818d30604 |
| raw/nginx-blazehttp.json | 0bb3944b34e6daa640cdbdbc614696676f85ad709b84a5088b4781327d62cef3 |
| raw/0waf-wcp.json | 0ff39a97306c2e45d35a85bd215796e41245285fdc37931e1d05567819771dc2 |
| raw/secvec-wcp.json | 74f9353752cad19f22d07c55ad79054ddb648425dfc83785011220a49d946c68 |
| raw/safeline-wcp.json | 6bda615c70cd791fbbc5993206636dff94bc6dc8eac6ef3c49973e7dc53c8c3c |
| raw/aawaf-wcp.json | cc9f7838893ff64f7722060a54f70401e4281383982171846bbe36bf710c855d |
| raw/modsecurity-wcp.json | f9f557588606a0c582d00dfce792dc160a2bed559214614bfc9dbd1e95b50f33 |
| raw/nginx-wcp.json | 843cc421d6056632ef0d220384c94d5051d9a7966116347391d066c2021c6961 |
| raw/0waf-secvec.json | ed8edc4599a3dff609ddc655cbcb424925dc49e3cbb7db6e44048812188c784d |
| raw/secvec-secvec.json | 2bbc5e66d5eef4b444e05f7f26e6c5f29af052536e9977a700774003ad12bf10 |
| raw/safeline-secvec.json | d8d8572cdc892b6787a8848c8d687d56d88deada7cd09015dbb768159f90ff10 |
| raw/aawaf-secvec.json | 0106e6f25c725ea63059e9d51ec3a690acf5b96d4622f9a693a058451c2f60d3 |
| raw/modsecurity-secvec.json | 5016c895514e91827e53948f993676a62ab7754b6a850bd42b11fc6f83836f44 |
| raw/nginx-secvec.json | 79729b922f9ceb1d75eaafb255d6b35c0141be43a2fbc93c0cdce36a17de04b7 |
| raw/0waf-gotestwaf.json | 1726d4f8ac9cc27288c2872aae11e63b07fbabb098c1deed3e4a07bd12dc401c |
| raw/secvec-gotestwaf.json | 800c2ba0ea60e130c2f8787f2816bed10f4dc050a6b4ccb7163831d1e38a3b2b |
| raw/safeline-gotestwaf.json | 178b6f27bc760adbf8fac7745dec63426bffb3d9f454b967cdeac086085fdbfa |
| raw/aawaf-gotestwaf.json | 1004c6a4215cd42c2754904486528a105543949962ed84172648c7d74b0036b8 |
| raw/modsecurity-gotestwaf.json | da740464ff0c46ac1d2d6022e958c1c8ca8c0462c3f17327bc4db947ae81c8a6 |
| raw/nginx-gotestwaf.json | aacca106c0e41a30fe472b2b1042ab7a8c8e02b59117c80b09100bc4278455cf |
| raw/0waf-synthetic.json | 602c03f8f02e50ad6f54c36fe758eb5662951811abab7e537c8e9827ca792d5d |
| raw/secvec-synthetic.json | 3083eeeaf022ef4ee873d7818e20389d2826cd2a488eca6fe5ccd40a5e0834c2 |
| raw/safeline-synthetic.json | 8b5e263c9a1163b73ac371873892c4ff58104000fc5ca01b97d83be0f02a84bb |
| raw/aawaf-synthetic.json | 4703a9bcadd5b063918b110e3fb28659cac2be27f375f5deeda659ea2a741454 |
| raw/modsecurity-synthetic.json | 1e2b80e426975c74c8a83a46d128278ede05d7ae8c7a12d31aede3bc861eafdc |
| raw/nginx-synthetic.json | db92c1e2a79ea1cec8a83abfcdf8e0c26860a8d4517592f0d24376d8acf47e03 |

## Notes

- Single-host, same-environment measurements; no SLO or production claim is implied.
- Detection uses conservative full-scope metrics: HTTP 403 is blocked, unresolved requests count as non-blocks.
- Non-0waf targets are reused only when target version/digest, workload hashes, tool hashes, CPU partition, and host environment match exactly.
