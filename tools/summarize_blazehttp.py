#!/usr/bin/env python3
"""Generate summary JSON and Markdown for the BlazeHTTP benchmark."""

import datetime
import json
import os
import platform
import socket
import sys

try:
    from .bench_common import load_json, usage_error
except ImportError:
    from bench_common import load_json, usage_error


def read_cpu_model():
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def read_mem_total_kib():
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


def fmt_num(value, digits=2):
    return f"{value:.{digits}f}"


def fmt_pct(value):
    return f"{value * 100.0:.2f}%"


def status_text(counts):
    if not counts:
        return "-"
    return ", ".join(
        f"{code}:{count}"
        for code, count in sorted(counts.items(), key=lambda item: int(item[0]))
    )


def error_kind_text(counts):
    if not counts:
        return "-"
    return ", ".join(f"{kind}:{count}" for kind, count in sorted(counts.items()))


def render_summary_markdown(results_dir, summary):
    environment = summary["environment"]
    settings = summary["settings"]
    pack = summary["pack"]
    policy_meta = summary["policy"]
    status_after = summary["runtime_status_after"]
    keepalive_report = summary["keepalive_rps"]
    keep_output = settings.get("keep_output")
    cleanup = summary["cleanup"]
    full_replay = summary["keepalive_full_corpus_replay"]
    corpus = full_replay.get("corpus", {})
    full_runs = full_replay.get("runs", [])
    warmups = full_replay.get("warmup", [])
    aggregate = full_replay.get("aggregate", {})
    effective = corpus.get("effective_exclusions") or {}
    breakdown = effective.get("exclusion_breakdown") or {}

    lines = []
    lines.append("# BlazeHTTP real-HTTP NGINX measurement")
    lines.append("")
    lines.append("Descriptive baseline only; no SLO or pass/fail gate is implied.")
    lines.append("")
    lines.append(f"- Generated (UTC): {summary['generated_at_utc']}")
    lines.append(f"- Host: {environment['hostname']}")
    lines.append(f"- OS: {environment['os']}")
    lines.append(
        f"- CPU: {environment['cpu_model']} ({environment['cpu_count_online']} online)"
    )
    lines.append(
        f"- Memory: {environment['memory_total_kib']} KiB total "
        f"({environment['memory_total_kib'] / 1024.0:.1f} MiB)"
    )
    lines.append(f"- NGINX: {environment['nginx_version']}")
    lines.append(f"- NGINX image: {environment.get('nginx_image')}")
    target_image = environment.get("target_image")
    if isinstance(target_image, dict):
        lines.append(
            f"- Target image: {target_image.get('image')} "
            f"(ID: {target_image.get('image_id')}, "
            f"digest: {target_image.get('digest') or 'unknown'})"
        )
    lines.append(f"- Go: {environment['go_version']}")
    lines.append("")
    lines.append("## NGINX, pack, and policy")
    lines.append("")
    lines.append(
        f"- worker_processes: {settings['nginx_workers_requested']} requested, "
        f"{settings['nginx_workers_observed']} observed via /proc; "
        f"PIDs before: {', '.join(str(pid) for pid in settings['nginx_worker_pids_before'])}; "
        f"stable after measurement: {settings['workers_stable']}"
    )
    lines.append(
        f"- worker_connections: {settings['worker_connections']}; "
        f"client concurrency: {settings['client_concurrency']}; timeout: {settings['timeout']}"
    )
    lines.append(
        f"- Loopback ports: NGINX {settings['nginx_port']}, upstream {settings['upstream_port']}"
    )
    lines.append(
        f"- Policy: site={policy_meta.get('site_id')}, mode={policy_meta.get('mode')}, "
        f"block_level={policy_meta.get('block_level')}, "
        f"common={policy_meta.get('common_enabled')}, vuln={policy_meta.get('vuln_enabled')}"
    )
    body = policy_meta.get("body") or {}
    lines.append(
        f"- Body: mode={body.get('mode')}, window={body.get('window_bytes')}, "
        f"overlap={body.get('overlap_bytes')}, stream_limit={body.get('stream_limit')}, "
        f"stream_forward={body.get('stream_forward')}, overflow={body.get('overflow')}"
    )
    lines.append(
        f"- Pack: format {pack.get('format_version')}, vuln_rules={pack.get('vuln_rules')}, "
        f"vectorscan={pack.get('vectorscan')}, xs_patterns={pack.get('xs_patterns')}"
    )
    lines.append(f"- Pack file SHA-256: {pack.get('pack_sha256')}")
    lines.append(f"- Pack payload ID: {pack.get('payload_sha256')}")
    lines.append(f"- Pack build ID: {pack.get('build_id')}")
    lines.append(f"- NGINX config SHA-256: {settings['nginx_config_sha256']}")
    lines.append(
        "- Runtime /__waf/status verified before and after measurement "
        f"(pack_id={status_after.get('pack_id')}, mode={status_after.get('mode')}, "
        f"body_mode={status_after.get('body_mode')}, stream_forward={status_after.get('stream_forward')})"
    )
    lines.append("")
    lines.append("## Corpus and scopes")
    lines.append("")
    lines.append(
        f"- Corpus: total={corpus.get('total')} "
        f"(black={corpus.get('black')}, white={corpus.get('white')}); "
        f"selected={corpus.get('selected')} "
        f"(black={corpus.get('selected_black')}, white={corpus.get('selected_white')}); "
        f"selection={corpus.get('selection')}"
    )
    lines.append(
        f"- Effective exclusions: {effective.get('excluded_black', 0)} black samples "
        f"(missing_body_framing={breakdown.get('missing_body_framing', 0)}, "
        f"url_fragment={breakdown.get('url_fragment', 0)}). "
        "Full scope is primary; exclusions are never removed from full scope."
    )
    lines.append(
        "- Conservative metrics count timeouts, resets, and protocol errors as non-blocks; "
        "valid-response-only metrics exclude unresolved requests from denominators."
    )
    lines.append("")
    lines.append("## Keep-alive full-corpus replay")
    lines.append("")
    lines.append(
        "Replays each corpus sample with persistent per-worker loopback TCP connections. "
        "Only the Connection header is normalized to `keep-alive` (replacing existing "
        "Connection values); the request line, target, other headers, and body are sent "
        "byte-for-byte. Complete framed requests reuse connections; samples with incomplete "
        "or invalid framing, responses that require close, or early responses with an "
        "in-flight write close and reconnect before the next sample. Incomplete body framing "
        "triggers a write half-close so NGINX does not wait indefinitely for missing bytes."
    )
    lines.append("")
    lines.append("### Warmup runs")
    lines.append("")
    lines.append("| Run | Attempted | Completed | Errors | Timeouts | Connections | Elapsed s | RPS |")
    lines.append("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for run in warmups:
        lines.append(
            f"| {run.get('run')} | {run.get('attempted')} | {run.get('completed')} | "
            f"{run.get('errors')} | {run.get('timeout_count')} | "
            f"{run.get('connections_opened', 0)} | "
            f"{fmt_num(run.get('elapsed_seconds', 0.0), 3)} | "
            f"{fmt_num(run.get('requests_per_sec', 0.0), 2)} |"
        )
    if not warmups:
        lines.append("| - | - | - | - | - | - | - | - |")
    lines.append("")
    lines.append("### Measured runs: full scope (primary, conservative)")
    lines.append("")
    lines.append(
        "| Run | Attempted | Completed | Errors | Timeouts | Connections | Elapsed s | RPS | "
        "TP | FN | FP | TN | Detection | FP rate | Accuracy |"
    )
    lines.append(
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    for run in full_runs:
        metrics = run["metrics"]["full"]["conservative"]
        lines.append(
            f"| {run.get('run')} | {run.get('attempted')} | {run.get('completed')} | "
            f"{run.get('errors')} | {run.get('timeout_count')} | "
            f"{run.get('connections_opened', 0)} | "
            f"{fmt_num(run.get('elapsed_seconds', 0.0), 3)} | "
            f"{fmt_num(run.get('requests_per_sec', 0.0), 2)} | "
            f"{metrics.get('tp')} | {metrics.get('fn')} | {metrics.get('fp')} | {metrics.get('tn')} | "
            f"{fmt_pct(metrics.get('detection_rate', 0.0))} | "
            f"{fmt_pct(metrics.get('fp_rate', 0.0))} | "
            f"{fmt_pct(metrics.get('accuracy', 0.0))} |"
        )
    lines.append("")
    lines.append(
        f"- Aggregate over {aggregate.get('measured_runs', 0)} measured runs: "
        f"median RPS={fmt_num(aggregate.get('median_rps', 0.0), 2)}, "
        f"min={fmt_num(aggregate.get('min_rps', 0.0), 2)}, "
        f"max={fmt_num(aggregate.get('max_rps', 0.0), 2)}, "
        f"mean={fmt_num(aggregate.get('mean_rps', 0.0), 2)}, "
        f"median elapsed={fmt_num(aggregate.get('median_elapsed_seconds', 0.0), 3)} s"
    )
    lines.append("")
    lines.append("### Effective scope (documented framing exclusions removed)")
    lines.append("")
    lines.append(
        "| Run | Total | TP | FN | FP | TN | Detection | FP rate | Accuracy |"
    )
    lines.append("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for run in full_runs:
        metrics = run["metrics"]["effective"]["conservative"]
        lines.append(
            f"| {run.get('run')} | {metrics.get('total')} | {metrics.get('tp')} | "
            f"{metrics.get('fn')} | {metrics.get('fp')} | {metrics.get('tn')} | "
            f"{fmt_pct(metrics.get('detection_rate', 0.0))} | "
            f"{fmt_pct(metrics.get('fp_rate', 0.0))} | "
            f"{fmt_pct(metrics.get('accuracy', 0.0))} |"
        )
    lines.append("")
    lines.append("### Valid-response-only metrics (unresolved requests excluded)")
    lines.append("")
    lines.append(
        "| Run | Scope | Total | TP | FN | FP | TN | Detection | FP rate | Accuracy |"
    )
    lines.append("| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for run in full_runs:
        for scope_name, label in (("full", "full"), ("effective", "effective")):
            metrics = run["metrics"][scope_name]["valid_response_only"]
            lines.append(
                f"| {run.get('run')} | {label} | {metrics.get('total')} | {metrics.get('tp')} | "
                f"{metrics.get('fn')} | {metrics.get('fp')} | {metrics.get('tn')} | "
                f"{fmt_pct(metrics.get('detection_rate', 0.0))} | "
                f"{fmt_pct(metrics.get('fp_rate', 0.0))} | "
                f"{fmt_pct(metrics.get('accuracy', 0.0))} |"
            )
    lines.append("")
    lines.append("### Latency and response/error counts")
    lines.append("")
    lines.append(
        "Latency is computed over valid HTTP responses and includes TCP dial only when "
        "a connection is opened or reconnected."
    )
    lines.append("")
    lines.append(
        "| Run | Count | Min ms | Mean ms | p50 ms | p95 ms | p99 ms | Max ms | "
        "Status counts | Errors by kind | Hit timeout |"
    )
    lines.append(
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |"
    )
    for run in full_runs:
        lat = run.get("latency_ms", {})
        lines.append(
            f"| {run.get('run')} | {lat.get('count', 0)} | "
            f"{fmt_num(lat.get('min', 0.0), 3)} | {fmt_num(lat.get('mean', 0.0), 3)} | "
            f"{fmt_num(lat.get('p50', 0.0), 3)} | {fmt_num(lat.get('p95', 0.0), 3)} | "
            f"{fmt_num(lat.get('p99', 0.0), 3)} | {fmt_num(lat.get('max', 0.0), 3)} | "
            f"{status_text(run.get('status_counts', {}))} | "
            f"{error_kind_text(run.get('errors_by_kind', {}))} | "
            f"{run.get('hit_client_timeout', False)} |"
        )
    lines.append("")
    for run in full_runs:
        missed = run.get("effective_black_missed") or []
        if missed:
            lines.append(
                f"- Run {run.get('run')} effective-scope black non-block IDs (up to 20): "
                + ", ".join(f"`{sample_id}`" for sample_id in missed)
            )
        nonstandard = run.get("nonstandard_status_samples") or []
        if nonstandard:
            lines.append(
                f"- Run {run.get('run')} non-200/403 valid responses (up to 20): "
                + ", ".join(
                    f"`{sample['id']}` ({sample['status']})" for sample in nonstandard
                )
            )
    if any(
        (run.get("effective_black_missed") or run.get("nonstandard_status_samples"))
        for run in full_runs
    ):
        lines.append("")
    lines.append("## Separate sustained keep-alive RPS scenario")
    lines.append("")
    if keepalive_report is None:
        lines.append("Not run (RPS_DURATION was unset or zero).")
    else:
        lines.append(
            "This scenario is reported separately from full-corpus keep-alive RPS "
            "and is not directly comparable to it."
        )
        lines.append("")
        ka_runs = keepalive_report.get("runs", [])
        ka_agg = keepalive_report.get("aggregate", {})
        lines.append(
            f"- Duration per run: {fmt_num(keepalive_report.get('duration_seconds', 0.0), 3)} s; "
            f"concurrency: {keepalive_report.get('concurrency')}; "
            f"selected corpus GET samples: {len(keepalive_report.get('selected_samples', []))}"
        )
        lines.append(f"- Selection: {keepalive_report.get('selection_method')}")
        lines.append("")
        lines.append(
            "| Run | Attempted | Completed | Errors | Timeouts | Connections opened | Elapsed s | RPS | Status counts |"
        )
        lines.append(
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"
        )
        for run in ka_runs:
            lines.append(
                f"| {run.get('run')} | {run.get('attempted')} | {run.get('completed')} | "
                f"{run.get('errors')} | {run.get('timeout_count')} | "
                f"{run.get('connections_opened')} | "
                f"{fmt_num(run.get('elapsed_seconds', 0.0), 3)} | "
                f"{fmt_num(run.get('requests_per_sec', 0.0), 2)} | "
                f"{status_text(run.get('status_counts', {}))} |"
            )
        lines.append("")
        lines.append(
            f"- Keep-alive median RPS: {fmt_num(ka_agg.get('median_rps', 0.0), 2)}"
        )
        for run in ka_runs:
            lat = run.get("latency_ms", {})
            lines.append(
                f"- Keep-alive run {run.get('run')} latency: min={fmt_num(lat.get('min', 0.0), 3)} ms, "
                f"mean={fmt_num(lat.get('mean', 0.0), 3)} ms, p50={fmt_num(lat.get('p50', 0.0), 3)} ms, "
                f"p95={fmt_num(lat.get('p95', 0.0), 3)} ms, p99={fmt_num(lat.get('p99', 0.0), 3)} ms, "
                f"max={fmt_num(lat.get('max', 0.0), 3)} ms"
            )
    lines.append("")
    lines.append("## Cleanup")
    lines.append("")
    lines.append(
        f"- NGINX master stopped: {cleanup.get('nginx_master_stopped')} "
        f"(PID {cleanup.get('nginx_master_pid')}); worker PIDs stopped: "
        f"{cleanup.get('workers_stopped')}; upstream stopped: "
        f"{cleanup.get('upstream_stopped')} (PID {cleanup.get('upstream_pid')})."
    )
    if "nginx_container" in cleanup:
        lines.append(
            f"- NGINX container removed: {cleanup.get('nginx_container_removed')} "
            f"({cleanup.get('nginx_container')})."
        )
    lines.append(
        "- The temporary workspace (builds, pack, configs, raw results, logs) is removed "
        "during cleanup after this summary is printed."
    )
    if keep_output:
        lines.append(f"- Selected artifacts copied to: {keep_output}")
    else:
        lines.append(
            "- No --keep-output directory was requested; temporary results are removed on exit."
        )
    lines.append("")

    summary_md_path = os.path.join(results_dir, "summary.md")
    with open(summary_md_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))

    with open(summary_md_path, "r", encoding="utf-8") as handle:
        return handle.read()


def generate_summary(
    tmp,
    results_dir,
    corpus_dir,
    nginx_image,
    nginx_workers_raw,
    concurrency_raw,
    runs_raw,
    warmup_raw,
    block_level,
    limit_raw,
    timeout_text,
    rps_duration_text,
    keepalive_raw,
    nginx_port_raw,
    upstream_port_raw,
    worker_connections_raw,
    http_conf_sha,
    go_version,
    keep_output,
):
    policy_meta = load_json(os.path.join(tmp, "policy-meta.json"))
    pack_meta = load_json(os.path.join(tmp, "pack-meta.json"))
    pack_check = load_json(os.path.join(tmp, "pack-check.json"))
    status_before = load_json(os.path.join(tmp, "status-before.json"))
    status_after = load_json(os.path.join(tmp, "status-after.json"))
    workers_before = load_json(os.path.join(tmp, "workers-before.json"))
    workers_after = load_json(os.path.join(tmp, "workers-after.json"))
    cleanup = load_json(os.path.join(tmp, "cleanup.json"))
    full_replay = load_json(os.path.join(results_dir, "full-corpus.json"))
    keepalive_report = (
        load_json(os.path.join(results_dir, "keepalive.json"))
        if keepalive_raw == "1"
        else None
    )
    image_path = os.path.join(tmp, "image.json")
    image_info = load_json(image_path) if os.path.exists(image_path) else None

    uname = os.uname()
    environment = {
        "hostname": socket.gethostname(),
        "os": f"{uname.sysname} {uname.release} {uname.machine}",
        "kernel": uname.release,
        "cpu_model": read_cpu_model(),
        "cpu_count_online": os.cpu_count() or 0,
        "memory_total_kib": read_mem_total_kib(),
        "go_version": go_version,
        "nginx_version": status_before.get("nginx_version"),
        "nginx_image": nginx_image,
    }
    if image_info is not None:
        environment["target_image"] = image_info

    pack = dict(pack_meta)
    pack["waf_pack_check"] = pack_check
    pack["vectorscan"] = pack_check.get("vectorscan")
    pack["xs_patterns"] = pack_check.get("xs_patterns")

    settings = {
        "nginx_workers_requested": int(nginx_workers_raw),
        "nginx_workers_observed": workers_before.get("observed_workers"),
        "nginx_worker_pids_before": [
            w["pid"] for w in workers_before.get("workers", [])
        ],
        "nginx_worker_pids_after": [
            w["pid"] for w in workers_after.get("workers", [])
        ],
        "workers_stable": [w["pid"] for w in workers_before.get("workers", [])]
        == [w["pid"] for w in workers_after.get("workers", [])],
        "worker_connections": int(worker_connections_raw),
        "client_concurrency": int(concurrency_raw),
        "timeout": timeout_text,
        "measured_runs": int(runs_raw),
        "warmup_runs": int(warmup_raw),
        "limit": int(limit_raw) if limit_raw else None,
        "rps_duration": rps_duration_text or None,
        "block_level": block_level,
        "nginx_port": int(nginx_port_raw),
        "upstream_port": int(upstream_port_raw),
        "nginx_config_sha256": "sha256:" + http_conf_sha,
        "keep_output": keep_output or None,
    }

    summary = {
        "schema_version": 1,
        "kind": "waf-blazehttp-nginx-measurement",
        "slo_claim": False,
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "environment": environment,
        "settings": settings,
        "policy": policy_meta,
        "pack": pack,
        "runtime_status_before": status_before,
        "runtime_status_after": status_after,
        "workers_before": workers_before,
        "workers_after": workers_after,
        "corpus": full_replay.get("corpus"),
        "keepalive_full_corpus_replay": full_replay,
        "keepalive_rps": keepalive_report,
        "cleanup": cleanup,
        "notes": [
            "Descriptive baseline only; no SLO pass/fail gate is implied.",
            "Full-corpus keep-alive RPS and the separate sustained GET-subset keep-alive RPS scenario are not directly comparable.",
            "Full-corpus replay normalizes only the Connection header to keep-alive and reuses persistent per-worker connections; incomplete or invalid framing and responses requiring close trigger reconnect.",
            "Full scope is primary. Effective scope excludes documented black samples (missing_body_framing and url_fragment) and reports the exclusions explicitly.",
            "Primary conservative metrics count timeouts/resets/protocol errors as non-blocks; valid-response-only metrics exclude unresolved requests from denominators.",
            "Client load generator, NGINX, and loopback upstream share the same host and CPUs; results are machine-specific.",
        ],
    }

    summary_json_path = os.path.join(results_dir, "summary.json")
    summary_md_path = os.path.join(results_dir, "summary.md")
    with open(summary_json_path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
        handle.write("\n")

    return render_summary_markdown(results_dir, summary)


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 19:
        usage_error(
            "expected TMP RESULTS_DIR CORPUS_DIR NGINX_IMAGE "
            "NGINX_WORKERS CLIENT_CONCURRENCY RUNS WARMUP_RUNS BLOCK_LEVEL "
            "LIMIT TIMEOUT RPS_DURATION KEEPALIVE_RAN NGINX_PORT UPSTREAM_PORT "
            "WORKER_CONNECTIONS HTTP_CONF_SHA GO_VERSION KEEP_OUTPUT"
        )
    text = generate_summary(*args)
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
