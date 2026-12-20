#!/usr/bin/env python3
"""Generate summary JSON and Markdown for the performance benchmark."""

import datetime
import json
import os
import sys

try:
    from .bench_common import load_json, usage_error
except ImportError:
    from bench_common import load_json, usage_error


def fmt_seconds(seconds):
    return f"{seconds:.4f}"


def fmt_num(value, digits=2):
    return f"{value:.{digits}f}"


def status_text(counts):
    if not counts:
        return "-"
    return ", ".join(
        f"{code}:{count}"
        for code, count in sorted(counts.items(), key=lambda item: int(item[0]))
    )


def process_rows(label, snapshot):
    rows = []
    master = snapshot.get("master")
    if master:
        rows.append(
            (
                f"{label} master",
                master.get("pid", "-"),
                master.get("vm_rss_kib", 0),
                master.get("vm_hwm_kib", 0),
            )
        )
    for index, worker in enumerate(snapshot.get("workers", []), start=1):
        rows.append(
            (
                f"{label} worker {index}",
                worker.get("pid", "-"),
                worker.get("vm_rss_kib", 0),
                worker.get("vm_hwm_kib", 0),
            )
        )
    return rows


def render_summary_markdown(tmp, summary):
    env = summary["environment"]
    settings = summary["settings"]
    pack = summary["pack"]
    runtime_status = summary["runtime_status"]
    scenarios = summary["scenarios"]
    rss_initial = summary["rss"]["initial"]
    rss_final = summary["rss"]["final"]
    peak_rss = summary["rss"]["observed_peak_total_rss_kib"]
    load = pack["load_seconds"]
    workers_before = (summary.get("workers") or {}).get("before") or {}
    workers_requested = settings.get("nginx_workers")
    workers_observed = workers_before.get("observed_workers")
    worker_count = (
        workers_observed
        if workers_observed is not None
        else workers_requested
    )
    if worker_count is None:
        worker_label = "NGINX workers"
    elif worker_count == 1:
        worker_label = "1 NGINX worker"
    else:
        worker_label = f"{worker_count} NGINX workers"

    lines = []
    lines.append("# WAF NGINX performance baseline")
    lines.append("")
    lines.append(
        "Descriptive baseline only; no SLO pass/fail is implied. "
        "Single-host loopback HTTP/1.1 keep-alive (client and upstream), "
        f"{worker_label}, disposable Go upstream."
    )
    lines.append("")
    lines.append("## Environment")
    lines.append("")
    lines.append(f"- NGINX: {env.get('nginx_version')}")
    target_image = summary.get("target_image")
    if isinstance(target_image, dict):
        lines.append(
            f"- Target image: {target_image.get('image')} "
            f"(ID: {target_image.get('image_id')}, "
            f"digest: {target_image.get('digest') or 'unknown'})"
        )
    lines.append(f"- OS: {env.get('os')}")
    lines.append(f"- CPUs: {env.get('cpu_count')}")
    lines.append(f"- Go: {env.get('go_version')}")
    lines.append(
        f"- Scenario loop: duration={settings.get('scenario_duration')}, "
        f"concurrency={settings.get('concurrency')}, "
        f"timeout={settings.get('request_timeout')}"
    )
    if workers_requested is not None or workers_observed is not None:
        if workers_observed is not None and workers_requested is not None:
            lines.append(
                f"- NGINX workers: {workers_observed} observed "
                f"(requested {workers_requested})"
            )
        elif workers_observed is not None:
            lines.append(f"- NGINX workers: {workers_observed} observed")
        else:
            lines.append(f"- NGINX workers: {workers_requested}")
    body_16m_requests = settings.get("body_16m_requests")
    if body_16m_requests is None:
        body_16m_text = "disabled"
    else:
        body_16m_text = (
            f"{body_16m_requests} "
            f"(concurrency={settings.get('body_16m_concurrency')})"
        )
    lines.append(
        f"- Optional loops: 16 MiB requests={body_16m_text}, "
        f"CC duration={settings.get('cc_duration') or 'disabled'}, "
        f"observe duration={settings.get('observe_duration') or 'disabled'}"
    )
    if settings.get("ban_only"):
        lines.append("- Ban-only run: yes (only ban scenarios executed)")
    lines.append(
        f"- Pack: {pack['vuln_rules']} vuln rules, format {pack['format_version']}, "
        f"vectorscan={pack['vectorscan']}, xs_patterns={pack['xs_patterns']}"
    )
    lines.append(f"- Pack ID: {pack['payload_sha256']}")
    lines.append(f"- Pack file SHA-256: {pack['pack_sha256']}")
    lines.append(f"- Pack size: {pack['size_bytes']} bytes")
    lines.append(f"- NGINX config SHA-256: {runtime_status['config_sha256']}")
    lines.append(
        f"- CC shared-memory zone: configured={runtime_status['cc_zone_configured']}, "
        f"name={runtime_status['cc_zone_name']}, size={runtime_status['cc_zone_size']}, "
        f"entries={runtime_status['cc_zone_entries']}, "
        f"used_bytes={runtime_status['cc_zone_used_bytes']}, "
        f"full_total={runtime_status['cc_shm_full_total']}"
    )
    if runtime_status.get("ban_zone_configured"):
        lines.append(
            f"- Ban shared-memory zone: name={runtime_status.get('ban_zone_name')}, "
            f"size={runtime_status.get('ban_zone_size')}, "
            f"capacity={runtime_status.get('ban_zone_capacity')}, "
            f"policy_enabled={runtime_status.get('ban_policy_enabled')}, "
            f"manual_rules={runtime_status.get('ban_manual_rule_count')}"
        )
    lines.append("")
    lines.append("## Pack load (`waf-pack-check`)")
    lines.append("")
    lines.append("| Runs | Min s | Median s | Mean s | Max s |")
    lines.append("| ---: | ---: | ---: | ---: | ---: |")
    lines.append(
        f"| {load['runs']} | {fmt_seconds(load['min'])} | {fmt_seconds(load['median'])} | "
        f"{fmt_seconds(load['mean'])} | {fmt_seconds(load['max'])} |"
    )
    lines.append("")
    lines.append(
        "Samples (s): "
        + ", ".join(fmt_seconds(sample) for sample in (load.get("samples") or []))
    )
    lines.append("")
    lines.append("## Scenarios")
    lines.append("")
    lines.append(
        "| Scenario | Mode | Body / params | Completed | RPS | Mean ms | "
        "p50 ms | p95 ms | p99 ms | Errors | Status |"
    )
    lines.append(
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"
    )
    for item in scenarios:
        res = item["result"]
        lat = res.get("latency_ms", {})
        body = item.get("body") or "-"
        params = item.get("params") or "-"
        if body == "-":
            body_params = params
        elif params == "-":
            body_params = body
        else:
            body_params = f"{body} / {params}"
        lines.append(
            f"| {item['name']} | {item.get('mode') or '-'} | {body_params} | "
            f"{res.get('completed_requests', 0)} | "
            f"{fmt_num(res.get('requests_per_sec', 0.0), 2)} | "
            f"{fmt_num(lat.get('mean', 0.0), 3)} | "
            f"{fmt_num(lat.get('p50', 0.0), 3)} | "
            f"{fmt_num(lat.get('p95', 0.0), 3)} | "
            f"{fmt_num(lat.get('p99', 0.0), 3)} | "
            f"{res.get('error_count', 0)} | {status_text(res.get('status_counts', {}))} |"
        )
    lines.append("")
    warnings = []
    for item in scenarios:
        if (
            item.get("expected_status") is not None
            and not item.get("expected_status_ok")
        ):
            res = item["result"]
            warnings.append(
                f"- WARNING: {item['name']} expected HTTP {item['expected_status']} "
                f"for all completed requests, observed {status_text(res.get('status_counts', {}))} "
                f"with {res.get('error_count', 0)} error(s)."
            )
    for warning in warnings:
        lines.append(warning)
    if warnings:
        lines.append("")
    cpu_items = [item for item in scenarios if item.get("cpu")]
    if cpu_items:
        lines.append("## NGINX CPU (`/proc`)")
        lines.append("")
        lines.append(
            "| Scenario | CPU s | Avg CPU cores | CPU ms/request |"
        )
        lines.append("| --- | ---: | ---: | ---: |")
        for item in cpu_items:
            cpu = item["cpu"]
            ms_per_request = cpu.get("ms_per_request")
            ms_text = (
                fmt_num(ms_per_request, 3)
                if ms_per_request is not None
                else "-"
            )
            lines.append(
                f"| {item['name']} | {fmt_num(cpu.get('cpu_seconds', 0.0), 4)} | "
                f"{fmt_num(cpu.get('avg_cores', 0.0), 3)} | {ms_text} |"
            )
        lines.append("")
        lines.append(
            "CPU time is summed from `/proc/<pid>/stat` utime+stime for the "
            "NGINX master and workers during each scenario; load generator and "
            "upstream CPU are excluded."
        )
        lines.append("")
    ban_hot_update = summary.get("ban_hot_update")
    if isinstance(ban_hot_update, dict):
        operations = ban_hot_update.get("operations")
        if isinstance(operations, dict) and operations:
            lines.append("## Ban hot update (`waf_ban_sock`)")
            lines.append("")
            lines.append(
                "| Operation | Rules | Body bytes | Iterations | Warmup | "
                "Min ms | Median ms | Mean ms | p95 ms | Max ms |"
            )
            lines.append(
                "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
            )
            def operation_key(name):
                if name.startswith("manual_"):
                    try:
                        return (0, int(name.split("_", 1)[1]), name)
                    except ValueError:
                        return (0, 0, name)
                return (1, 0, name)
            for name, op in sorted(operations.items(), key=lambda kv: operation_key(kv[0])):
                if not isinstance(op, dict):
                    continue
                lines.append(
                    f"| {name} | {op.get('rules') or '-'} | "
                    f"{op.get('body_bytes') or '-'} | {op.get('iterations', 0)} | "
                    f"{op.get('warmup', 0)} | "
                    f"{fmt_num(op.get('min_ms', 0.0), 3)} | "
                    f"{fmt_num(op.get('median_ms', 0.0), 3)} | "
                    f"{fmt_num(op.get('mean_ms', 0.0), 3)} | "
                    f"{fmt_num(op.get('p95_ms', 0.0), 3)} | "
                    f"{fmt_num(op.get('max_ms', 0.0), 3)} |"
                )
            lines.append("")
            workers_before = ban_hot_update.get("workers_before") or []
            workers_after = ban_hot_update.get("workers_after") or []
            lines.append(
                "Worker PIDs unchanged: "
                f"{ban_hot_update.get('workers_unchanged')} "
                f"({workers_before} -> {workers_after})."
            )
            lines.append("")
    lines.append("## NGINX RSS (`/proc`)")
    lines.append("")
    lines.append("| Snapshot/process | PID | VmRSS KiB | VmHWM KiB |")
    lines.append("| --- | ---: | ---: | ---: |")
    for label, snapshot in (
        ("initial", rss_initial),
        ("final", rss_final),
    ):
        for proc_label, pid, rss, hwm in process_rows(label, snapshot):
            lines.append(f"| {proc_label} | {pid} | {rss} | {hwm} |")
    lines.append("")
    lines.append(
        f"Observed peak sampled master+worker RSS total: {peak_rss} KiB "
        "(summing per-process RSS double-counts shared pages such as the mapped pack and libraries)."
    )
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    for note in summary["notes"]:
        lines.append(f"- {note}")
    lines.append("")

    with open(os.path.join(tmp, "summary.md"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


def generate_summary(tmp):
    meta = load_json(os.path.join(tmp, "run-meta.json"))
    pack_build = load_json(os.path.join(tmp, "pack-build.json"))
    pack_load = load_json(os.path.join(tmp, "pack-load.json"))
    status_before = load_json(os.path.join(tmp, "status-before.json"))
    status_after = load_json(os.path.join(tmp, "status-after.json"))
    workers_before_path = os.path.join(tmp, "workers-before.json")
    workers_after_path = os.path.join(tmp, "workers-after.json")
    workers_before = (
        load_json(workers_before_path)
        if os.path.exists(workers_before_path)
        else {}
    )
    workers_after = (
        load_json(workers_after_path)
        if os.path.exists(workers_after_path)
        else {}
    )
    scenario_meta_path = os.path.join(tmp, "scenario-meta.json")
    scenario_meta = (
        load_json(scenario_meta_path)
        if os.path.exists(scenario_meta_path)
        else {}
    )
    image_path = os.path.join(tmp, "image.json")
    image_info = load_json(image_path) if os.path.exists(image_path) else None

    with open(os.path.join(tmp, "scenario-order.txt"), "r", encoding="utf-8") as handle:
        scenario_order = [line.strip() for line in handle if line.strip()]

    scenario_info = {
        "header_baseline": {
            "description": "header-only baseline location without waf_site",
            "expected_status": 200,
            "mode": "none",
            "body": "-",
            "params": "-",
        },
        "header_waf_allow": {
            "description": "header-only WAF allow (non-matching literal, common+vuln)",
            "expected_status": 200,
            "mode": "header_only",
            "body": "-",
            "params": "-",
        },
        "header_waf_block": {
            "description": "header-only WAF block (literal match in target)",
            "expected_status": 403,
            "mode": "header_only",
            "body": "-",
            "params": "-",
        },
        "header_waf_cc": {
            "description": "header-only WAF allow with shared-memory CC increment",
            "expected_status": 200,
            "mode": "header_only",
            "body": "-",
            "params": "-",
        },
        "header_waf_observe": {
            "description": "header-only WAF observe (literal match, would_block)",
            "expected_status": 200,
            "mode": "header_only",
            "body": "-",
            "params": "-",
        },
    }

    scenarios = []
    for name in scenario_order:
        res = load_json(os.path.join(tmp, "results", name + ".json"))
        info = scenario_meta.get(name, scenario_info.get(name, {}))
        expected = info.get("expected_status")
        expected_count = None
        expected_ok = None
        if expected is not None:
            expected_count = int(res.get("status_counts", {}).get(str(expected), 0))
            expected_ok = (
                res.get("completed_requests", 0) == expected_count
                and res.get("error_count", 0) == 0
            )
        cpu_path = os.path.join(tmp, "cpu", name + ".json")
        cpu = None
        if os.path.exists(cpu_path):
            cpu_doc = load_json(cpu_path)
            delta_ticks = max(0, int(cpu_doc.get("delta_ticks", 0)))
            clock_ticks = int(cpu_doc.get("clock_ticks", 100))
            cpu_seconds = (
                delta_ticks / clock_ticks if clock_ticks > 0 else 0.0
            )
            elapsed = float(res.get("elapsed_seconds") or 0.0)
            completed = int(res.get("completed_requests") or 0)
            cpu = {
                "delta_ticks": delta_ticks,
                "clock_ticks": clock_ticks,
                "cpu_seconds": cpu_seconds,
                "avg_cores": cpu_seconds / elapsed if elapsed > 0 else 0.0,
                "ms_per_request": (
                    cpu_seconds * 1000.0 / completed
                    if completed > 0
                    else None
                ),
            }
        scenarios.append(
            {
                "name": name,
                "description": info.get("description", ""),
                "mode": info.get("mode"),
                "body": info.get("body"),
                "params": info.get("params"),
                "concurrency": info.get("concurrency"),
                "ban_state": info.get("ban_state"),
                "expected_status": expected,
                "expected_status_count": expected_count,
                "expected_status_ok": expected_ok,
                "result": res,
                "cpu": cpu,
            }
        )

    rss_initial = load_json(os.path.join(tmp, "rss", "initial.json"))
    rss_final = load_json(os.path.join(tmp, "rss", "final.json"))
    peak_rss = max(
        rss_initial.get("total_rss_kib", 0),
        rss_final.get("total_rss_kib", 0),
    )
    for name in scenario_order:
        snapshot_path = os.path.join(tmp, "rss", name + ".json")
        if os.path.exists(snapshot_path):
            snap = load_json(snapshot_path)
            peak_rss = max(peak_rss, snap.get("total_rss_kib", 0))

    pack_check = pack_load.get("waf_pack_check", {})
    pack = {
        "format_version": pack_build.get("format_version"),
        "size_bytes": pack_build.get("size_bytes"),
        "pack_sha256": pack_build.get("pack_sha256"),
        "payload_sha256": pack_build.get("payload_sha256"),
        "build_id": pack_build.get("build_id"),
        "vuln_rules": pack_build.get("vuln_rules"),
        "vectorscan": pack_check.get("vectorscan"),
        "xs_patterns": pack_check.get("xs_patterns"),
        "load_seconds": {
            "runs": pack_load.get("runs"),
            "min": pack_load.get("min_seconds"),
            "median": pack_load.get("median_seconds"),
            "mean": pack_load.get("mean_seconds"),
            "max": pack_load.get("max_seconds"),
            "samples": pack_load.get("samples_seconds"),
        },
    }

    runtime_status = {
        "pack_id": status_after.get("pack_id"),
        "pack_format": status_after.get("pack_format"),
        "config_sha256": status_after.get("config_sha256"),
        "mode": status_after.get("mode"),
        "body_mode": status_after.get("body_mode"),
        "body_window_bytes": status_after.get("body_window_bytes"),
        "body_overlap_bytes": status_after.get("body_overlap_bytes"),
        "body_stream_limit_bytes": status_after.get("body_stream_limit_bytes"),
        "stream_forward": status_after.get("stream_forward"),
        "cc_zone_configured": status_after.get("cc_zone_configured"),
        "cc_zone_name": status_after.get("cc_zone_name"),
        "cc_zone_size": status_after.get("cc_zone_size"),
        "cc_zone_entries": status_after.get("cc_zone_entries"),
        "cc_zone_used_bytes": status_after.get("cc_zone_used_bytes"),
        "cc_shm_full_total": status_after.get("cc_shm_full_total"),
        "ban_zone_configured": status_after.get("ban_zone_configured"),
        "ban_zone_name": status_after.get("ban_zone_name"),
        "ban_zone_size": status_after.get("ban_zone_size"),
        "ban_zone_capacity": status_after.get("ban_zone_capacity"),
        "ban_zone_entries": status_after.get("ban_zone_entries"),
        "ban_zone_full_total": status_after.get("ban_zone_full_total"),
        "ban_manual_rule_count": status_after.get("ban_manual_rule_count"),
        "ban_policy_enabled": status_after.get("ban_policy_enabled"),
        "ban_policy_scope": status_after.get("ban_policy_scope"),
        "geoip_configured": status_after.get("geoip_configured"),
        "event_socket_configured": status_after.get("event_socket_configured"),
        "nginx_version": status_after.get("nginx_version"),
        "config_sha256_before": status_before.get("config_sha256"),
    }
    ban_hot_update_path = os.path.join(tmp, "ban-hot-update.json")
    ban_hot_update = (
        load_json(ban_hot_update_path)
        if os.path.exists(ban_hot_update_path)
        else None
    )

    summary = {
        "schema_version": 1,
        "kind": "waf-nginx-performance-baseline",
        "slo_claim": False,
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "environment": meta["environment"],
        "settings": meta["settings"],
        "pack": pack,
        "runtime_status": runtime_status,
        "scenarios": scenarios,
        "ban_hot_update": ban_hot_update,
        "workers": {
            "before": workers_before or None,
            "after": workers_after or None,
        },
        "rss": {
            "initial": rss_initial,
            "final": rss_final,
            "observed_peak_total_rss_kib": peak_rss,
            "note": "summing per-process RSS double-counts shared pages",
        },
        "notes": [
            "Descriptive baseline only; no SLO pass/fail is implied.",
            "Single-host loopback HTTP/1.1 keep-alive (client and upstream) "
            "baseline; TLS and HTTP/2 are not exercised.",
            "Body scenarios cover header_only, stream, and buffer modes with "
            "client_body_buffer_size 20m and proxy_request_buffering on so "
            "bodies stay in memory and only WAF body parameters differ.",
            "NGINX worker count is verified from /proc before and after scenarios.",
            "NGINX and the disposable Go upstream share CPU with the load generator.",
            "Pack load time is measured in standalone waf-pack-check, including process startup.",
            "Per-process VmRSS values double-count shared pages when summed.",
            "Ban scenarios use waf_ban_zone 16m and waf_ban_sock; ban state changes "
            "are applied over the admin socket without NGINX reload.",
            "CPU time is measured from /proc/<pid>/stat (utime+stime) for NGINX "
            "master and workers during each scenario; load generator and upstream "
            "CPU are excluded.",
            "Ban hot-update timing covers request encoding, Unix socket round-trip, "
            "and shared-memory snapshot apply; SQLite/audit work is excluded.",
        ],
    }
    if image_info is not None:
        summary["target_image"] = image_info

    with open(os.path.join(tmp, "summary.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
        handle.write("\n")

    render_summary_markdown(tmp, summary)


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        usage_error("expected TMP_DIR")
    generate_summary(args[0])


if __name__ == "__main__":
    main()
