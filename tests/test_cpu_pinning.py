"""Tests for strict CPU affinity planning and verification."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import cpu_pinning
from harness.errors import PerfFailure, UsageError


def write_topology(root: Path, *, cores: int, threads_per_core: int) -> None:
    cpu = 0
    for core in range(cores):
        for _ in range(threads_per_core):
            topology = root / f"cpu{cpu}" / "topology"
            topology.mkdir(parents=True)
            (topology / "physical_package_id").write_text("0", encoding="utf-8")
            (topology / "core_id").write_text(str(core), encoding="utf-8")
            cpu += 1


class CpuListTests(unittest.TestCase):
    def test_parse_and_format(self) -> None:
        self.assertEqual(cpu_pinning.parse_cpu_list("0,2-4,2"), (0, 2, 3, 4))
        self.assertEqual(
            cpu_pinning.format_cpu_list((0, 1, 2, 4, 6, 7)),
            "0-2,4,6-7",
        )
        for value in ("", ",", "1-", "-2", "3-2", "a", "1-2-3"):
            with self.assertRaises(ValueError):
                cpu_pinning.parse_cpu_list(value)


class CpuPartitionTests(unittest.TestCase):
    def test_twelve_physical_cores_use_smt_siblings_for_clients(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_topology(root, cores=12, threads_per_core=2)
            partition = cpu_pinning.plan_cpu_partition(
                12,
                allowed=range(24),
                sys_cpu_root=root,
            )
        self.assertEqual(
            partition.target_cpus,
            (0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22),
        )
        self.assertEqual(
            partition.client_cpus,
            (1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23),
        )
        self.assertTrue(partition.shared_physical_cores)
        self.assertEqual(partition.target_physical_cores, 12)
        self.assertEqual(partition.client_physical_cores, 12)

    def test_eight_physical_cores_leave_other_cores_for_clients(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_topology(root, cores=12, threads_per_core=2)
            partition = cpu_pinning.plan_cpu_partition(
                8,
                allowed=range(24),
                sys_cpu_root=root,
            )
        self.assertEqual(
            partition.target_cpus,
            (0, 2, 4, 6, 8, 10, 12, 14),
        )
        self.assertEqual(partition.client_cpus, tuple(range(16, 24)))
        self.assertFalse(partition.shared_physical_cores)
        self.assertEqual(partition.target_physical_cores, 8)
        self.assertEqual(partition.client_physical_cores, 4)

    def test_rejects_insufficient_physical_cores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_topology(root, cores=11, threads_per_core=2)
            with self.assertRaises(UsageError):
                cpu_pinning.plan_cpu_partition(
                    12,
                    allowed=range(22),
                    sys_cpu_root=root,
                )

    def test_rejects_partition_without_client_cpus(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_topology(root, cores=12, threads_per_core=1)
            with self.assertRaises(UsageError):
                cpu_pinning.plan_cpu_partition(
                    12,
                    allowed=range(12),
                    sys_cpu_root=root,
                )


class AffinityVerificationTests(unittest.TestCase):
    def test_affinity_command_uses_taskset_without_separator(self) -> None:
        with mock.patch.object(
            cpu_pinning, "taskset_path", return_value="/usr/bin/taskset"
        ):
            command = cpu_pinning.affinity_command(
                ["/bin/echo", "ok"], (1, 3, 5)
            )
        self.assertEqual(
            command,
            ["/usr/bin/taskset", "-c", "1,3,5", "/bin/echo", "ok"],
        )

    def test_verify_current_process_affinity(self) -> None:
        allowed = tuple(sorted(os.sched_getaffinity(0)))
        evidence = cpu_pinning.verify_pid_affinity(
            os.getpid(),
            allowed,
            label="current process",
            require_exact=True,
        )
        self.assertGreaterEqual(int(evidence["verified_threads"]), 1)
        self.assertEqual(evidence["observed_cpus"], [cpu_pinning.format_cpu_list(allowed)])
        if len(allowed) > 1:
            with self.assertRaises(PerfFailure):
                cpu_pinning.verify_pid_affinity(
                    os.getpid(),
                    (allowed[0],),
                    label="current process",
                )

    def test_pin_and_verify_containers_updates_and_checks(self) -> None:
        calls: list[list[object]] = []

        def fake_docker(args, *, timeout=30.0):
            calls.append(list(args))
            if list(args[:1]) == ["inspect"]:
                return subprocess.CompletedProcess(
                    ["docker", *args],
                    0,
                    "0,2\n",
                    "",
                )
            if list(args[:1]) == ["top"]:
                return subprocess.CompletedProcess(
                    ["docker", *args],
                    0,
                    "PID\n100\n101\n",
                    "",
                )
            return subprocess.CompletedProcess(["docker", *args], 0, "", "")

        with mock.patch.object(
            cpu_pinning, "_docker", side_effect=fake_docker
        ), mock.patch.object(
            cpu_pinning,
            "verify_pid_affinity",
            return_value={
                "pid": 100,
                "verified_threads": 2,
                "observed_cpus": ["0,2"],
            },
        ):
            evidence = cpu_pinning.pin_and_verify_containers(
                ["waf-test"], (0, 2)
            )
        self.assertEqual(evidence["container_count"], 1)
        self.assertEqual(evidence["container_names"], ["waf-test"])
        self.assertEqual(evidence["containers"]["waf-test"]["pids"], 2)
        self.assertIn(
            ["update", "--cpuset-cpus", "0,2", "waf-test"],
            calls,
        )
        self.assertIn(
            ["top", "waf-test", "-eo", "pid"],
            calls,
        )


if __name__ == "__main__":
    unittest.main()
