# 宝塔 aaWAF target

This target resolves the official public Baota aaWAF packages and records
their exact hashes, `.ver` values, and embedded Docker image IDs. Downloads
and extracted files live only in ignored external caches/runtime directories;
none of them are committed or redistributed.

## Official inputs and overrides

Defaults:

- Program package:
  `https://download.bt.cn/cloudwaf/package/cloudwaf-latest.tar.gz`
- MySQL/OpenResty image package:
  `https://download.bt.cn/cloudwaf/package/btwaf_mysql_openresty-latest.tar.gz`

Overrides:

| Setting | Environment | CLI |
| --- | --- | --- |
| Program URL | `WAF_BENCH_AAWAF_CLOUDWAF_URL` | `--cloudwaf-url` |
| Image URL | `WAF_BENCH_AAWAF_IMAGES_URL` | `--images-url` |
| Local program package | `WAF_BENCH_AAWAF_CLOUDWAF_PACKAGE` | `--cloudwaf-package` |
| Local image package | `WAF_BENCH_AAWAF_IMAGES_PACKAGE` | `--images-package` |
| Cache directory | `WAF_BENCH_AAWAF_CACHE_DIR` | `--cache-dir` |

Default cache: `.data/cache/baota-aawaf` (git-ignored). Online runs refresh
the latest package URLs; `--offline` uses local packages or the existing
cache, and `--use-cache` reuses an already downloaded cache without contacting
the network.

## What is recorded

- SHA-256 and size of both official `.tar.gz` packages.
- `console/.ver` from the program archive (target version).
- `nginx/conf.d/waf/version` when present (bundled WAF engine/rules version).
- Every nested `*.tar` image archive found in the image package:
  - archive member name and SHA-256;
  - `manifest.json` repo tags and config blob;
  - verified config digest/image ID (`sha256:<config>`);
  - architecture, OS, creation time, and labels when present.

The canonical target `digest` is the program package SHA-256; both package
hashes and every image ID are also recorded in the report.

## Lifecycle

```sh
python3 scripts/targetctl.py resolve baota-aawaf
python3 scripts/targetctl.py prepare baota-aawaf
python3 scripts/targetctl.py start baota-aawaf
python3 scripts/targetctl.py stop baota-aawaf
python3 scripts/targetctl.py cleanup baota-aawaf
```

`prepare` downloads (or reads) both packages, validates them, and safely
extracts the cloudwaf tree and nested image archives into an external runtime
workspace. It rejects absolute paths, `..` segments, any member that is not a
regular file or directory, and archives that exceed hard limits on total and
per-member bytes, member count, path depth, nested archive count,
temporary-directory bytes, or processing time. `start` loads the nested image
archives with `docker load`, starts the MySQL and OpenResty containers using
dynamically discovered repo tags, and records their names for
`status`/`stop`. `cleanup` removes the adapter-owned containers and runtime
workspace while preserving the package cache.

## Host requirements and ports

- Linux amd64 with Docker.
- Host networking for OpenResty (default proxy ports 80/443); management
  console on 8379; MySQL published on a loopback port.
- Roughly 1.5 GiB for packages/extracted files plus loaded images, at least
  2 GiB RAM, and a writable external runtime directory.
- Network access to `download.bt.cn` for online resolution.
- Host-network exposure: the package's OpenResty/console templates can bind
  all host interfaces; run on an isolated workstation or restrict
  non-loopback access to host-network ports with the host firewall.

Only one benchmark target may run at a time; the persistent lease rejects
starting another target until `stop` or `cleanup`.

## Live site bootstrap

`scripts/bench-four-targets.py` passes an allocated `site_port` and a
disposable `upstream_url` to the adapter. Before starting OpenResty, the
adapter moves the package's default 80/443 vhost templates aside and writes a
benchmark vhost listening on `127.0.0.1:<site_port>` and forwarding to the
loopback disposable upstream. MySQL is published only on a loopback port. The
official packages are still never copied into this repository; unit tests use
tiny temporary archives and mocked Docker calls only.

## Benchmark runtime profile

The BlazeHTTP corpus is replayed from a single loopback client, while aaWAF's
default stateful defenses assume many distinct clients. During `prepare`, the
adapter rewrites the extracted runtime copy (never the cached package) with a
benchmark profile:

- disable basic CC (`cc.open=false`) and raise `number_attacks.retry` so a
  single-source benchmark is not rate-limited after repeated probes;
- disable aaWAF's persistent `drop_ip` ban check (`IpInfo.drop`) so one
  hard-block detection cannot turn every later sample into a connection close;
- map aaWAF's silent-drop `ngx.exit(444)` block transport to its configured
  `black_status` (403) block response, and set `file_upload.status`/`cc.status`
  to 403, so block decisions are observable as HTTP 403 just like the other
  targets;
- keep all detection rules and modules enabled; only stateful single-IP bans
  and the no-response transport are adapted.

The applied profile is recorded in the prepared state under
`artifacts.benchmark_profile` and noted in generated reports.
