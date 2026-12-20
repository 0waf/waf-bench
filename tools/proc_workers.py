#!/usr/bin/env python3
"""Inspect NGINX workers and per-process RSS through /proc."""

import json
import os
import sys
import time

try:
    from .bench_common import load_json, require_args, usage_error, write_json
except ImportError:
    from bench_common import load_json, require_args, usage_error, write_json

DEFAULT_PROC_ROOT = "/proc"


def parse_proc_stat(pid, data):
    open_paren = data.find("(")
    close_paren = data.rfind(")")
    if open_paren < 0 or close_paren < 0:
        return None
    fields = data[close_paren + 2 :].split()
    if len(fields) < 2:
        return None
    parsed = {
        "pid": pid,
        "comm": data[open_paren + 1 : close_paren],
        "state": fields[0],
        "ppid": int(fields[1]),
    }
    if len(fields) >= 13:
        try:
            utime = int(fields[11])
            stime = int(fields[12])
        except ValueError:
            pass
        else:
            parsed["utime_ticks"] = utime
            parsed["stime_ticks"] = stime
            parsed["cpu_ticks"] = utime + stime
    return parsed


def read_proc_stat(pid, proc_root=DEFAULT_PROC_ROOT):
    try:
        with open(f"{proc_root}/{pid}/stat", "r", encoding="utf-8") as handle:
            data = handle.read()
    except OSError:
        return None
    return parse_proc_stat(pid, data)


def children_of(pid, proc_root=DEFAULT_PROC_ROOT, exclude_zombies=True):
    children = []
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return children
    for entry in entries:
        if not entry.isdigit():
            continue
        child = int(entry)
        info = read_proc_stat(child, proc_root)
        if info is not None and info["ppid"] == pid:
            if exclude_zombies and info["state"] == "Z":
                continue
            children.append(info)
    children.sort(key=lambda item: item["pid"])
    return children


def check_workers(master_pid, requested, proc_root=DEFAULT_PROC_ROOT, timeout=5.0):
    deadline = time.time() + timeout
    children = []
    while time.time() < deadline:
        master = read_proc_stat(master_pid, proc_root)
        if master is None or master["state"] == "Z":
            break
        children = children_of(master_pid, proc_root, exclude_zombies=True)
        nginx_children = [item for item in children if item["comm"] == "nginx"]
        if len(nginx_children) == requested:
            children = nginx_children
            break
        time.sleep(0.05)

    master = read_proc_stat(master_pid, proc_root)
    nginx_children = [item for item in children if item["comm"] == "nginx"]
    return {
        "master_pid": master_pid,
        "master_alive": master is not None and master["state"] != "Z",
        "master_comm": master["comm"] if master else None,
        "requested_workers": requested,
        "observed_workers": len(nginx_children),
        "workers": nginx_children,
        "other_children": [item for item in children if item["comm"] != "nginx"],
        "source": "/proc/<pid>/stat",
    }


def print_worker_pids(path):
    workers = load_json(path)["workers"]
    print("\n".join(str(worker["pid"]) for worker in workers))


def read_process(pid, proc_root=DEFAULT_PROC_ROOT):
    path = f"{proc_root}/{pid}/status"
    values = {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                key, sep, rest = line.partition(":")
                if not sep:
                    continue
                if key in (
                    "VmRSS",
                    "VmHWM",
                    "RssAnon",
                    "RssFile",
                    "RssShmem",
                    "VmSize",
                ):
                    parts = rest.strip().split()
                    if parts:
                        values[key] = int(parts[0])
    except OSError:
        return None
    result = {
        "pid": pid,
        "vm_rss_kib": values.get("VmRSS", 0),
        "vm_hwm_kib": values.get("VmHWM", 0),
        "rss_anon_kib": values.get("RssAnon", 0),
        "rss_file_kib": values.get("RssFile", 0),
        "rss_shmem_kib": values.get("RssShmem", 0),
        "vm_size_kib": values.get("VmSize", 0),
    }
    stat = read_proc_stat(pid, proc_root)
    if stat is not None and "cpu_ticks" in stat:
        result["utime_ticks"] = stat["utime_ticks"]
        result["stime_ticks"] = stat["stime_ticks"]
        result["cpu_ticks"] = stat["cpu_ticks"]
    return result


def child_pids(master_pid, proc_root=DEFAULT_PROC_ROOT):
    return [
        item["pid"]
        for item in children_of(master_pid, proc_root, exclude_zombies=False)
    ]


def snapshot_rss(master_pid, proc_root=DEFAULT_PROC_ROOT):
    master = read_process(master_pid, proc_root)
    if master is None:
        raise SystemExit(f"process {master_pid} is not running")
    workers = []
    for pid in child_pids(master_pid, proc_root):
        item = read_process(pid, proc_root)
        if item is not None:
            workers.append(item)
    total_rss = master["vm_rss_kib"] + sum(
        worker["vm_rss_kib"] for worker in workers
    )
    total_cpu = master.get("cpu_ticks", 0) + sum(
        worker.get("cpu_ticks", 0) for worker in workers
    )
    return {
        "master": master,
        "workers": workers,
        "total_rss_kib": total_rss,
        "total_cpu_ticks": total_cpu,
        "note": "summing per-process RSS double-counts shared pages",
    }


def write_cleanup_record(
    dest,
    nginx_pid_raw,
    nginx_stopped_raw,
    workers_stopped_raw,
    upstream_pid_raw,
    upstream_stopped_raw,
    worker_pids_raw,
):
    nginx_pid = int(nginx_pid_raw) if nginx_pid_raw else None
    nginx_stopped = nginx_stopped_raw == "1"
    workers_stopped = workers_stopped_raw == "1"
    upstream_pid = int(upstream_pid_raw) if upstream_pid_raw else None
    upstream_stopped = upstream_stopped_raw == "1"
    worker_pids = [int(value) for value in worker_pids_raw if value]
    payload = {
        "nginx_master_pid": nginx_pid,
        "nginx_master_stopped": nginx_stopped,
        "worker_pids": worker_pids,
        "workers_stopped": workers_stopped,
        "upstream_pid": upstream_pid,
        "upstream_stopped": upstream_stopped,
        "verification": "checked via /proc/<pid>/stat",
    }
    write_json(dest, payload)
    return payload


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        usage_error("expected subcommand: check | pids | rss | cleanup-record")
    command = args[0]
    rest = args[1:]
    if command == "check":
        require_args(rest, 2, "proc_workers.py check MASTER_PID REQUESTED")
        result = check_workers(int(rest[0]), int(rest[1]))
        print(json.dumps(result, indent=2))
        if not result["master_alive"] or result["observed_workers"] != int(rest[1]):
            raise SystemExit(1)
    elif command == "pids":
        require_args(rest, 1, "proc_workers.py pids WORKERS_JSON")
        print_worker_pids(rest[0])
    elif command == "rss":
        require_args(rest, 1, "proc_workers.py rss MASTER_PID")
        print(json.dumps(snapshot_rss(int(rest[0])), indent=2))
    elif command == "cleanup-record":
        if len(rest) < 6:
            usage_error(
                "expected DEST NGINX_PID NGINX_STOPPED WORKERS_STOPPED "
                "UPSTREAM_PID UPSTREAM_STOPPED [WORKER_PIDS...]"
            )
        write_cleanup_record(
            rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6:]
        )
    else:
        usage_error(f"unknown subcommand: {command}")


if __name__ == "__main__":
    main()
