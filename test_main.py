#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic tests: no root, no network, no live procfs assumptions."""

import csv
import json
import pathlib
import tempfile
import unittest

from main import (
    BaselineTracker, CounterSample, CsvWriter, DeltaEngine, DeviceMatcher,
    JsonlWriter, LinuxReader, RuleEvaluator, SCHEMA, SnapshotStore,
    capacity, difference, rate, safe_sum, safe_text,
)


def sample(mono, **kwargs):
    defaults = {
        "wall": 1700000000 + mono,
        "mono": mono,
        "boot_id": "boot-a",
        "host": "fixture",
        "system": {
            "clock_ticks": 100,
            "cpu_count": 2,
            "load": [0.1, 0.2, 0.3],
            "kernel": "test",
            "availability": {"disks": True, "network": True},
        },
        "process_scan": {"enabled": True, "complete": True},
    }
    defaults.update(kwargs)
    return CounterSample(**defaults)


def disk(**kwargs):
    values = {
        "major": 8, "minor": 0, "diskseq": 7,
        "reads": 100, "writes": 100,
        "sectors_read": 1000, "sectors_written": 1000,
        "read_ms": 500, "write_ms": 500,
        "io_ms": 500, "weighted_ms": 1000,
        "inflight": 0, "partition": False, "stacked": False,
        "aggregate_eligible": True, "discards": 0,
    }
    values.update(kwargs)
    return values


def process(pid, starttime, **kwargs):
    values = {
        "pid": pid, "name": "worker", "state": "S", "threads": 1,
        "starttime": starttime, "utime": 100, "stime": 20,
        "rss": 1024, "read_bytes": 100, "write_bytes": 100,
    }
    values.update(kwargs)
    return values


class TestMath(unittest.TestCase):
    def test_reset_and_zero(self):
        self.assertIsNone(difference(10, 5))
        self.assertIsNone(rate(None, 3, 1))
        self.assertIsNone(rate(1, 2, 0))
        self.assertEqual(rate(3, 3, 2), 0)
        self.assertIsNone(safe_sum([0, None]))
        self.assertEqual(safe_sum([0, 0]), 0)

    def test_memory_unknown(self):
        self.assertEqual(capacity(1024, 512), (512, 50.0))
        self.assertEqual(capacity(1024, None), (None, None))
        self.assertEqual(capacity(0, 0), (0, None))
        self.assertEqual(capacity(100, 110), (None, None))

    def test_matcher(self):
        matcher = DeviceMatcher("nvme*,vd*", "nvme*p*")
        self.assertTrue(matcher.matches("vda"))
        self.assertFalse(matcher.matches("nvme0n1p2"))
        self.assertFalse(matcher.matches("sda"))

    def test_terminal_sanitization(self):
        self.assertNotIn("\x1b", safe_text("a\x1b[31m"))


class TestCollector(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name) / "proc"
        self.sys = pathlib.Path(self.temp.name) / "sys"
        self.root.mkdir()
        self.sys.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def put(self, base, name, text):
        path = base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_cpu_ignores_guest_overlap(self):
        values = LinuxReader.parse_cpu("cpu 100 2 50 1000 2 3 4 5 10 2")
        self.assertEqual(values["cpu"]["total"], 1166)
        self.assertEqual(values["cpu"]["guest"], 10)

    def test_memory_units(self):
        values = LinuxReader.parse_memory("MemTotal: 1024 kB\nHugePages_Total: 5\n")
        self.assertEqual(values, {"MemTotal": 1024 * 1024})

    def test_fixture_collection(self):
        self.put(self.root, "sys/kernel/random/boot_id", "boot-a\n")
        self.put(self.root, "stat", "cpu 100 0 50 1000 10 0 0 0 0 0\ncpu0 100 0 50 1000 10 0 0 0 0 0\nctxt 123\nprocesses 5\n")
        self.put(self.root, "meminfo", "MemTotal: 1024 kB\nMemAvailable: 512 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
        self.put(self.root, "loadavg", "0.10 0.15 0.20 1/100 10\n")
        self.put(self.root, "uptime", "123.4 50.0\n")
        self.put(self.root, "vmstat", "pgfault 200\nnr_dirty 10\n")
        self.put(self.root, "diskstats", "8 0 sda 1 0 2 3 4 0 5 6 0 7 8\n8 1 sda1 1 0 2 3 4 0 5 6 0 7 8\n")
        self.put(self.sys, "class/block/sda/diskseq", "7\n")
        (self.sys / "class/block/sda/slaves").mkdir()
        self.put(self.sys, "class/block/sda1/partition", "1\n")
        self.put(self.root, "net/dev", "header\nheader\neth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n")
        self.put(self.sys, "class/net/eth0/ifindex", "5\n")
        self.put(self.root, "pressure/cpu", "some avg10=0.2 avg60=0.1 avg300=0.0 total=1000\n")
        collected = LinuxReader(str(self.root), str(self.sys)).collect(False)
        self.assertEqual(set(collected.disks), {"sda"})
        self.assertEqual(collected.disks["sda"]["diskseq"], 7)
        self.assertTrue(collected.disks["sda"]["aggregate_eligible"])
        self.assertEqual(collected.network["eth0"]["ifindex"], 5)
        self.assertEqual(collected.memory["MemAvailable"], 524288)
        self.assertEqual(collected.system["cpu_count"], 1)
        self.assertEqual(collected.boot_id, "boot-a")
        self.assertEqual(collected.pressure["cpu"]["some"]["total"], 1000)

    def test_missing_process_io_is_unknown(self):
        fields = ["S"] + ["0"] * 21
        fields[11] = "10"
        fields[12] = "5"
        fields[17] = "1"
        fields[19] = "1234"
        fields[21] = "2"
        self.put(self.root, "44/stat", "44 (a ) name) " + " ".join(fields) + "\n")
        reader = LinuxReader(str(self.root), str(self.sys))
        records, scan = reader.process_stats()
        self.assertEqual(records["44"]["name"], "a ) name")
        self.assertEqual(records["44"]["starttime"], 1234)
        self.assertIsNone(records["44"]["read_bytes"])
        self.assertEqual(scan["io_unavailable"], 1)


class TestEngine(unittest.TestCase):
    def setUp(self):
        self.engine = DeltaEngine(top=8)

    def test_latency_reset(self):
        before = {"sda": disk()}
        after = {"sda": disk(reads=110, read_ms=10)}
        result = self.engine.disks(before, after, 2)["sda"]
        self.assertEqual(result["read_iops"], 5)
        self.assertIsNone(result["read_latency_ms"])
        self.assertEqual(result["status"], "partial_or_reset")

    def test_disk_normal(self):
        before = {"sda": disk()}
        after = {"sda": disk(reads=110, read_ms=550, sectors_read=1100, io_ms=1000)}
        result = self.engine.disks(before, after, 2)["sda"]
        self.assertEqual(result["read_iops"], 5)
        self.assertEqual(result["read_latency_ms"], 5)
        self.assertEqual(result["read_Bps"], 25600)
        self.assertEqual(result["util_pct"], 25)

    def test_device_replacement(self):
        old = sample(10, disks={"sda": disk()}, network={"eth0": {"ifindex": 2}})
        new = sample(12, disks={"sda": disk(diskseq=8, reads=400)}, network={"eth0": {"ifindex": 3}})
        snapshot = self.engine.derive(old, new)
        self.assertEqual(snapshot["device_changes"]["disks_replaced"], ["sda"])
        self.assertEqual(snapshot["device_changes"]["interfaces_replaced"], ["eth0"])
        self.assertIsNone(snapshot["disks"]["sda"]["read_iops"])
        self.assertIsNone(snapshot["network"]["eth0"]["rx_bytes_per_s"])

    def test_missing_and_gauges(self):
        old = sample(10, vmstat={"nr_dirty": 25, "pgfault": 100})
        new = sample(12, vmstat={"nr_dirty": 30, "pgfault": 120}, memory={"MemTotal": 1000})
        snapshot = self.engine.derive(old, new)
        self.assertIsNone(snapshot["memory"]["used_pct"])
        self.assertEqual(snapshot["vmstat"]["pgfault"]["rate"], 10)
        self.assertIsNone(snapshot["vmstat"]["nr_dirty"]["rate"])
        self.assertIsNone(snapshot["aggregates"]["disk_read_iops"])

    def test_cpu_reset_and_psi(self):
        old = LinuxReader.parse_cpu("cpu 100 0 50 1000 10 0 0 0 0 0")
        new = LinuxReader.parse_cpu("cpu 120 0 60 1050 5 0 0 0 0 0")
        row = self.engine.cpu(old, new)["cpu"]
        self.assertIsNone(row["usage_pct"])
        self.assertEqual(row["status"], "reset_or_missing")
        psi = self.engine.psi({"cpu": {"some": {"total": 100}}}, {"cpu": {"some": {"total": 200100}}}, 2)
        self.assertEqual(psi["cpu"]["some"]["stall_pct_interval"], 10)

    def test_pid_reuse(self):
        before = sample(10, processes={"1": process(1, 100)})
        after = sample(12, processes={"1": process(1, 200)})
        result = self.engine.processes(before, after, 2)
        self.assertEqual(result["new_count"], 1)
        self.assertEqual(result["exited_count"], 1)
        self.assertEqual(result["tracked"], 0)
        self.assertEqual(len(result["top_memory"]), 1)
        self.assertIsNone(result["top_memory"][0]["cpu_pct_one_core"])

    def test_partial_process_inventory(self):
        before = sample(10, processes={"1": process(1, 100)})
        after = sample(12, processes={}, process_scan={"enabled": True, "complete": False})
        result = self.engine.processes(before, after, 2)
        self.assertIsNone(result["exited_count"])
        self.assertEqual(result["exited"], [])

    def test_process_io_missing_then_available(self):
        old = sample(10, processes={"1": process(1, 100, read_bytes=None)})
        new = sample(12, processes={"1": process(1, 100, utime=300, read_bytes=800)})
        result = self.engine.processes(old, new, 2)["top_cpu"][0]
        self.assertEqual(result["cpu_pct_one_core"], 100)
        self.assertEqual(result["cpu_pct_host"], 50)
        self.assertIsNone(result["read_Bps"])

    def test_failed_inventory(self):
        before = sample(10, disks={"sda": disk()})
        after = sample(12)
        after.system["availability"]["disks"] = False
        result = self.engine.derive(before, after)
        self.assertEqual(result["device_changes"]["disks_removed"], [])
        self.assertFalse(result["device_inventory_complete"]["disks"])

    def test_cpu_hotplug_suppresses_aggregate(self):
        old = LinuxReader.parse_cpu("cpu 100 0 50 1000 10 0 0 0 0 0\ncpu0 100 0 50 1000 10 0 0 0 0 0")
        new = LinuxReader.parse_cpu("cpu 120 0 60 1050 10 0 0 0 0 0\ncpu0 120 0 60 1050 10 0 0 0 0 0\ncpu1 10 0 5 50 0 0 0 0 0 0")
        snapshot = self.engine.derive(sample(10, cpu=old), sample(12, cpu=new))
        self.assertIsNone(snapshot["cpu"]["cpu"]["usage_pct"])
        self.assertEqual(snapshot["cpu"]["cpu"]["status"], "cpu_topology_changed")

    def test_boot_changes(self):
        with self.assertRaises(ValueError):
            self.engine.derive(sample(10), sample(12, boot_id="boot-b"))


class TestAnalysisAndExports(unittest.TestCase):
    def test_zero_threshold_does_not_raise_on_missing(self):
        findings = RuleEvaluator(cpu_warn=0, memory_warn=0).evaluate({
            "cpu": {}, "memory": {"used_pct": None}
        })
        self.assertEqual(findings, [])

    def test_rolling_baseline(self):
        tracker = BaselineTracker(window=6, min_samples=3)
        for _ in range(3):
            tracker.update({"cpu": {"cpu": {"usage_pct": 5}}})
        anomalies = tracker.update({"cpu": {"cpu": {"usage_pct": 40}}})
        self.assertEqual(len(anomalies), 1)
        tracker.update({})
        self.assertEqual(len(tracker.series), 0)

    def test_topology_only_comparison(self):
        base = DeltaEngine().derive(sample(10), sample(12))
        current = dict(base, disks={"sda": {}})
        result = SnapshotStore.compare(base, current)
        self.assertTrue(result["changed"])
        self.assertEqual(result["new_disks"], ["sda"])
        self.assertEqual(result["metric_change_count"], 0)

    def test_comparison_rejects_another_host(self):
        base = DeltaEngine().derive(sample(10), sample(12))
        with self.assertRaises(ValueError):
            SnapshotStore.compare(base, dict(base, host="other"))

    def test_comparison_ignores_replaced_device_metrics(self):
        base = DeltaEngine().derive(sample(10), sample(12))
        old = dict(base, disks={"sda": {"major": 8, "minor": 0, "diskseq": 1, "read_iops": 1}})
        new = dict(base, disks={"sda": {"major": 8, "minor": 0, "diskseq": 2, "read_iops": 500}})
        comparison = SnapshotStore.compare(old, new)
        self.assertTrue(comparison["changed"])
        self.assertEqual(comparison["replaced_disks"], ["sda"])
        self.assertEqual(comparison["metric_change_count"], 0)

    def test_snapshot_rejects_nonfinite(self):
        snapshot = DeltaEngine().derive(sample(10), sample(12))
        snapshot["timestamp"] = float("inf")
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "bad.json"
            path.write_text(json.dumps(snapshot))
            with self.assertRaises(ValueError):
                SnapshotStore.load(str(path))

    def test_exports(self):
        snapshot = DeltaEngine().derive(sample(10), sample(12))
        snapshot.update(findings=[], anomalies=[])
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            path = root / "snapshot.json"
            SnapshotStore.save(str(path), snapshot)
            self.assertEqual(SnapshotStore.load(str(path))["schema"], SCHEMA)
            jsonl = JsonlWriter(str(root / "telemetry.jsonl"))
            jsonl.write(snapshot)
            self.assertEqual(json.loads((root / "telemetry.jsonl").read_text())["schema"], SCHEMA)
            writer = CsvWriter(str(root / "telemetry.csv"))
            writer.write(snapshot)
            writer.write(snapshot)
            with (root / "telemetry.csv").open(newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["read_iops"], "")
            self.assertEqual(rows[0]["cpu_pct"], "")

    def test_v2_snapshot_load(self):
        snapshot = DeltaEngine().derive(sample(10), sample(12))
        snapshot["schema"] = "deltamon.snapshot.v2"
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "old.json"
            SnapshotStore.save(str(path), snapshot)
            self.assertEqual(SnapshotStore.load(str(path))["schema"], "deltamon.snapshot.v2")


if __name__ == "__main__":
    unittest.main()
