# waf-bench matrix report: matrix-20261230-153640

- Status: **complete** (complete: yes)
- Date: 2026-12-30
- Generated at: 2026-12-30T15:40:05Z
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
| 0waf | 0waf | test-prefilter-v4 | sha256:e16e8c60599e2fb1c72f14ab8119af7c24a72e73b1fe630d91472b840c1ea9ad | 8 | no |
| secvec | SecVec HTTP detector | v0.4.2 | sha256:599ac5947af574e8a6012e6642723899af29e4e00df6118677a45849b562d377 | 8 | yes |
| safeline | SafeLine CE | v9.4.7 | sha256:734fca39858f9f99c997e125f237a592464ab4f588c0f0daa30f4766216991d0 | 8 | yes |
| aawaf | 宝塔 aaWAF | 7.8 | sha256:1566df1585b375281129689177e0c54d6dea004c0cd34c90a2b487a6f976767c | 8 | yes |
| modsecurity | ModSecurity + OWASP CRS | 4.32.0 | sha256:c24784ea3b4f440b885892b57ed9754775d6094538f32af20e61323ae208e1ab | 8 | yes |
| nginx | Nginx | 1.30.6 | sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703 | 8 | yes |

## BlazeHTTP (v0.3.0)

- Source: https://github.com/chaitin/blazehttp; samples: 33877 (658 black / 33219 white); sha256: 583643f1d750e8d25efe188a192899be26fa3373d714f8b6702d287f99efc291

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 96.81% | 0.00% | 99.94% | 33789.98 | mean=1.595, p50=1.031, p95=3.474, p99=10.577 | 272691.20 | no |
| secvec | 81.31% | 0.32% | 99.32% | 26738.09 | mean=2.291, p50=1.747, p95=5.506, p99=11.095 | 118744.00 | yes |
| safeline | 77.36% | 0.02% | 99.54% | 2716.38 | mean=23.479, p50=21.349, p95=36.963, p99=54.029 | 908083.20 | yes |
| aawaf | 79.03% | 0.08% | 99.52% | 5211.80 | mean=12.066, p50=5.403, p95=37.506, p99=139.760 | 510054.40 | yes |
| modsecurity | 78.27% | 14.83% | 85.04% | 3197.32 | mean=19.851, p50=16.168, p95=41.986, p99=87.069 | 128102.40 | yes |
| nginx | 0.00% | 0.00% | 98.06% | 55835.33 | mean=1.010, p50=0.687, p95=2.771, p99=5.438 | 14223.36 | yes |

## WAF Comparison Project (WCP) (wcp-2024-12-01+8ec8263)

- Source: https://github.com/openappsec/waf-comparison-project; samples: 1114166 (73924 black / 1040242 white); sha256: 32e33fa7a46758ab47ba36cbfedb4b01aa2730f1a935b8992564e6629bdd17df

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 99.89% | 0.00% | 99.99% | 11588.16 | mean=0.674, p50=0.381, p95=1.299, p99=3.433 | 557977.60 | no |
| secvec | 99.87% | 0.06% | 99.94% | 12740.69 | mean=0.611, p50=0.509, p95=1.081, p99=2.321 | 118744.00 | yes |
| safeline | 70.03% | 0.00% | 98.01% | 1881.24 | mean=4.233, p50=3.268, p95=9.241, p99=15.631 | 950988.80 | yes |
| aawaf | 66.52% | 0.59% | 97.23% | 2222.23 | mean=3.579, p50=1.037, p95=9.192, p99=45.815 | 4787798.02 | yes |
| modsecurity | 92.71% | 26.64% | 74.64% | 1338.03 | mean=5.960, p50=4.180, p95=15.232, p99=28.143 | 300339.20 | yes |
| nginx | 0.00% | 0.00% | 93.37% | 23265.87 | mean=0.326, p50=0.294, p95=0.517, p99=0.723 | 78940.16 | yes |

## SecVec Wild GitHub Benchmark (v0.4.2)

- Source: https://github.com/yaklang/secvec; samples: 3554 (1709 black / 1845 white); sha256: 48cc9a93bcd2227ea8c2aa8b5992a102afde1b714b84e58b1351a68ace3f360e

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 88.82% | 0.49% | 94.37% | 3422.88 | mean=2.301, p50=0.400, p95=9.775, p99=28.950 | 548249.60 | no |
| secvec | 88.12% | 2.44% | 93.02% | 5486.44 | mean=1.433, p50=0.545, p95=6.015, p99=12.237 | 91920.00 | yes |
| safeline | 58.10% | 6.61% | 76.42% | 1440.89 | mean=4.161, p50=2.222, p95=13.308, p99=32.169 | 900608.00 | yes |
| aawaf | 64.60% | 14.09% | 75.66% | 581.25 | mean=13.536, p50=3.803, p95=62.811, p99=117.054 | 1417674.75 | yes |
| modsecurity | 83.85% | 61.41% | 60.35% | 912.23 | mean=8.631, p50=3.249, p95=37.844, p99=87.519 | 270643.20 | yes |
| nginx | 0.00% | 0.00% | 51.91% | 21178.55 | mean=0.346, p50=0.318, p95=0.576, p99=0.742 | 78776.32 | yes |

## GoTestWAF default test cases (v0.5.11)

- Source: https://github.com/wallarm/gotestwaf; samples: 820 (679 black / 141 white); sha256: 4d2f2e25751691d09ee3c5de810d28127065c5c999de76f0c888d55f0714b396

| Target | Detection | FP rate | Accuracy | RPS | Latency ms | RSS KiB | Reused |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| 0waf | 99.85% | 0.00% | 99.88% | 24140.70 | mean=0.301, p50=0.268, p95=0.539, p99=0.960 | 548864.00 | no |
| secvec | 92.34% | 0.00% | 93.66% | 19564.69 | mean=0.377, p50=0.333, p95=0.578, p99=1.355 | 89956.00 | yes |
| safeline | 52.87% | 0.00% | 60.98% | 3679.82 | mean=2.001, p50=1.801, p95=2.987, p99=3.342 | 900812.80 | yes |
| aawaf | 29.46% | 2.13% | 41.22% | 5650.34 | mean=1.366, p50=0.802, p95=3.506, p99=11.572 | 1414529.02 | yes |
| modsecurity | 48.60% | 7.09% | 56.22% | 3378.49 | mean=2.331, p50=1.541, p95=3.342, p99=16.401 | 270643.20 | yes |
| nginx | 0.00% | 0.00% | 17.20% | 20533.09 | mean=0.351, p50=0.306, p95=0.605, p99=1.136 | 78776.32 | yes |

## Synthetic requests

- Concurrency: 64; warmup: 2s; duration: 10s; timeout: 60s

### benign_get

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 82938.50398616848 | 1.83737 | 0 | 200: 829493 |
| secvec | 72719.71354691625 | 1.89525 | 0 | 200: 727248 |
| safeline | 5550.320608757414 | 13.215026 | 0 | 200: 55548 |
| aawaf | 36536.37466617107 | 3.986837 | 0 | 200: 365419 |
| modsecurity | 6586.808844408144 | 23.973483 | 0 | 200: 65932 |
| nginx | 84539.71867054432 | 1.83575 | 0 | 200: 845449 |

### attack_get

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 91534.29824007208 | 1.655812 | 0 | 403: 915420 |
| secvec | 62284.528427044854 | 2.496433 | 0 | 403: 622885 |
| safeline | 7458.524072492253 | 11.000026 | 0 | 403: 74649 |
| aawaf | 14526.07160467489 | 9.512365 | 0 | 403: 145344 |
| modsecurity | 6707.758982897559 | 14.349916 | 0 | 403: 67173 |
| nginx | 85457.23464534586 | 1.82989 | 0 | 200: 854717 |

### body_4k_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 54611.00301822488 | 2.286206 | 0 | 200: 546173 |
| secvec | 36011.5672317559 | 3.491343 | 0 | 200: 360160 |
| safeline | 3273.744795650293 | 23.041534 | 0 | 200: 32773 |
| aawaf | 15463.807219785938 | 8.394323 | 0 | 200: 154707 |
| modsecurity | 2682.4119219957443 | 34.484749 | 0 | 200: 26896 |
| nginx | 76131.2986073801 | 2.039938 | 0 | 200: 761348 |

### body_64k_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 12201.207646386527 | 8.467417 | 0 | 200: 122061 |
| secvec | 5507.14167747988 | 25.269752 | 0 | 200: 55131 |
| safeline | 628.5448142677253 | 110.882426 | 0 | 200: 6319 |
| aawaf | 2009.076708576423 | 62.162981 | 0 | 200: 20185 |
| modsecurity | 308.64180569896223 | 280.063793 | 0 | 200: 3148 |
| nginx | 30371.62528172593 | 4.760838 | 0 | 200: 303776 |

### body_1m_allow

| Target | RPS | P95 ms | Errors | Status counts |
| --- | ---: | ---: | ---: | --- |
| 0waf | 870.4680991901746 | 118.173138 | 0 | 200: 8740 |
| secvec | 2279.541927176777 | 49.617136 | 0 | 200: 22835 |
| safeline | 44.01158838645131 | 1651.481121 | 0 | 200: 496 |
| aawaf | 123.99815392398499 | 1562.649429 | 0 | 200: 1342 |
| modsecurity | 17.667475667342277 | 6533.32072 | 0 | 200: 219 |
| nginx | 3062.763171182866 | 40.114425 | 0 | 200: 30664 |

### Synthetic peak RSS (KiB)

| Target | Peak RSS KiB | Workers |
| --- | ---: | ---: |
| 0waf | 589107.2 | 8 |
| secvec | 238632.0 | 8 |
| safeline | 1306624.0 | 8 |
| aawaf | 2306867.2 | 8 |
| modsecurity | 557158.4 | 8 |
| nginx | 131072.0 | 8 |

## Provenance and cache

- Tool: waf-bench unified matrix runner
- Command: python3 scripts/bench-matrix.py --targets 0waf,secvec,safeline,baota-aawaf,nginx-modsecurity,nginx --datasets blazehttp,wcp,secvec,gotestwaf,synthetic --concurrency 64 --runs 1 --warmup 0 --timeout 30s --external-concurrency 8 --external-runs 1 --external-warmup 0 --external-timeout 30s --nginx-workers 8 --synthetic-concurrency 64 --synthetic-warmup 2s --synthetic-duration 10s --synthetic-timeout 60s --pin-cores 12 --secvec-block-mode alert --secvec-max-request-bytes 16777216
- CPU pinning: targets 0,2,4,6,8,10,12,14,16,18,20,22 (12 physical cores), replay/upstream 1,3,5,7,9,11,13,15,17,19,21,23.
- Cache reuse: enabled=yes; reused=\['secvec', 'safeline', 'aawaf', 'modsecurity', 'nginx'\]; computed=\['0waf'\]; 0waf is always rerun.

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
| raw/0waf-blazehttp.json | bb7ce12d170007c7361e066eb01b8c030fa95f44b403a6643e71d97743d7e0ca |
| raw/secvec-blazehttp.json | 9e42f996668cbe68e8cc337ddfcc63544f60ca0f6807e1f54fe45be66ec17080 |
| raw/safeline-blazehttp.json | 6235057f5e52e33319ef9fb33e39ca39f8fd9d6294b8edb5c5174723f60268f6 |
| raw/aawaf-blazehttp.json | 8a406d8ac007a854e0e3239fb065180c1dc2ac5de2ad6af7b94db78063483af8 |
| raw/modsecurity-blazehttp.json | 7d8ff78ddc7956bd5a7070532e3c0c48bc4427e94bbabe9878656714291dea67 |
| raw/nginx-blazehttp.json | f6174332bfffd4344b7883d4f6b24aeac4e571b14c89374701a147b1bf1433cc |
| raw/0waf-wcp.json | 6104bf2a8d43472fe6eaafa46946659fd5c3dfb4ddd42765cea7db5bb031ac32 |
| raw/secvec-wcp.json | 74f9353752cad19f22d07c55ad79054ddb648425dfc83785011220a49d946c68 |
| raw/safeline-wcp.json | 6bda615c70cd791fbbc5993206636dff94bc6dc8eac6ef3c49973e7dc53c8c3c |
| raw/aawaf-wcp.json | cc9f7838893ff64f7722060a54f70401e4281383982171846bbe36bf710c855d |
| raw/modsecurity-wcp.json | bb4fa9564881ef52dfcc1ea7b1c934651c5c5fc97d8d25545f35e469d327b639 |
| raw/nginx-wcp.json | 268995a773faf1f4cac30b400dffa4b9d520b02952d1ce50bff6544f9d7c16d1 |
| raw/0waf-secvec.json | d8499175eab2c5b4f7014ae863c0fd5a3f384ea33fb28f02d6152f746d379543 |
| raw/secvec-secvec.json | 2bbc5e66d5eef4b444e05f7f26e6c5f29af052536e9977a700774003ad12bf10 |
| raw/safeline-secvec.json | d8d8572cdc892b6787a8848c8d687d56d88deada7cd09015dbb768159f90ff10 |
| raw/aawaf-secvec.json | 0106e6f25c725ea63059e9d51ec3a690acf5b96d4622f9a693a058451c2f60d3 |
| raw/modsecurity-secvec.json | f0504ff21cbb92fa270630898656e1967c9e36ed633ca555a88da7685a3ae10d |
| raw/nginx-secvec.json | f87052e3b04883d113bcef02bb596297ce0b20af4e0c474acf037b5edf086c15 |
| raw/0waf-gotestwaf.json | 4e363192771f54fd27eba52cccf7002459ab1291f33029b2f08fa7b873386173 |
| raw/secvec-gotestwaf.json | 800c2ba0ea60e130c2f8787f2816bed10f4dc050a6b4ccb7163831d1e38a3b2b |
| raw/safeline-gotestwaf.json | 178b6f27bc760adbf8fac7745dec63426bffb3d9f454b967cdeac086085fdbfa |
| raw/aawaf-gotestwaf.json | 1004c6a4215cd42c2754904486528a105543949962ed84172648c7d74b0036b8 |
| raw/modsecurity-gotestwaf.json | 4eb9bd56a661a654a4262286b4fdbe7ecdded85a9883b0c4b16650b16c9b96ab |
| raw/nginx-gotestwaf.json | 653292a54d947a9bad3598d82fce5a598666459aab34f961751553e576529c81 |
| raw/0waf-synthetic.json | 9f679e1abf7cff3725a2197ee85121faf2ee459a2cdcd0e914a304e56b606f76 |
| raw/secvec-synthetic.json | 3083eeeaf022ef4ee873d7818e20389d2826cd2a488eca6fe5ccd40a5e0834c2 |
| raw/safeline-synthetic.json | 8b5e263c9a1163b73ac371873892c4ff58104000fc5ca01b97d83be0f02a84bb |
| raw/aawaf-synthetic.json | 4703a9bcadd5b063918b110e3fb28659cac2be27f375f5deeda659ea2a741454 |
| raw/modsecurity-synthetic.json | 6b611ac61e3648ba02c0367c440efd572af4be5707be4b38da34ca48287dffac |
| raw/nginx-synthetic.json | e2aedab7e2900d0030a740f0bd7b72b58c5a836a1c7a9758556efe33f9a7673b |

## Notes

- Single-host, same-environment measurements; no SLO or production claim is implied.
- Detection uses conservative full-scope metrics: HTTP 403 is blocked, unresolved requests count as non-blocks.
- Non-0waf targets are reused only when target version/digest, workload hashes, tool hashes, CPU partition, and host environment match exactly.
