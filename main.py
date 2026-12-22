#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""DeltaMon: read-only Linux differential performance observatory."""

from __future__ import annotations

import argparse
import collections
import csv
import json
import math
import os
import pathlib
import platform
import re
import signal
import socket
import statistics
import sys
import tempfile
import textwrap
import time

from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, Optional, Sequence


VERSION = "3.0.0"
SCHEMA = "deltamon.snapshot.v3"
COMPATIBLE_SCHEMAS = {SCHEMA, "deltamon.snapshot.v2"}
MAX_READ = 4 * 1024 * 1024
MAX_SNAPSHOT = 64 * 1024 * 1024
MAX_ERRORS = 80
DEFAULT_DISK_EXCLUSIONS = "loop*,ram*,zram*"
CPU_FIELDS = (
    "user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal",
)
DISK_FIELDS = (
    "reads", "reads_merged", "sectors_read", "read_ms",
    "writes", "writes_merged", "sectors_written", "write_ms",
    "inflight", "io_ms", "weighted_ms", "discards", "discards_merged",
    "discard_sectors", "discard_ms", "flushes", "flush_ms",
)
NET_FIELDS = (
    "rx_bytes", "rx_packets", "rx_errors", "rx_drops",
    "rx_fifo", "rx_frame", "rx_compressed", "rx_multicast",
    "tx_bytes", "tx_packets", "tx_errors", "tx_drops",
    "tx_fifo", "tx_collisions", "tx_carrier", "tx_compressed",
)
VM_COUNTERS = (
    "pswpin", "pswpout", "pgfault", "pgmajfault", "pgscan_kswapd",
    "pgscan_direct", "pgsteal_kswapd", "pgsteal_direct",
    "oom_kill", "allocstall",
)
VM_GAUGES = ("nr_dirty", "nr_writeback")
NET_RATE_FIELDS = (
    "rx_bytes", "tx_bytes", "rx_packets", "tx_packets",
    "rx_errors", "tx_errors", "rx_drops", "tx_drops",
)

Number = int | float
Metric = Optional[Number]
Record = dict[str, Any]


def finite(value: Any) -> bool:
    """Reject booleans, NaN and infinity; accept measured zero."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def nonnegative_int(value: str) -> Optional[int]:
    try:
        number = int(value)
    except (ValueError, TypeError):
        return None
    return number if number >= 0 else None


def finite_float(value: str) -> Optional[float]:
    try:
        number = float(value)
    except (ValueError, TypeError):
        return None
    return number if math.isfinite(number) and number >= 0 else None


def difference(before: Metric, after: Metric) -> Metric:
    """Counters that reset or disappear establish a new baseline."""
    if not finite(before) or not finite(after) or before < 0 or after < before:
        return None
    return after - before


def rate(before: Metric, after: Metric, elapsed: float) -> Optional[float]:
    delta = difference(before, after)
    if delta is None or not finite(elapsed) or elapsed <= 0:
        return None
    return delta / elapsed


def ratio(numerator: Metric, denominator: Metric, scale: float = 1.0) -> Optional[float]:
    if not finite(numerator) or not finite(denominator) or denominator <= 0:
        return None
    return numerator / denominator * scale


def safe_sum(values: Sequence[Metric]) -> Metric:
    """An incomplete total is unknown, not a misleading partial sum."""
    if not values or not all(finite(value) for value in values):
        return None
    return sum(values)


def safe_text(value: Any, limit: int = 160) -> str:
    """Prevent unusual kernel/process names from injecting terminal control codes."""
    text = str(value)
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in text)
    return cleaned[:limit]


def utc_timestamp(value: float) -> str:
    return datetime.fromtimestamp(value, timezone.utc).isoformat()


def retain_finite(value: Any) -> Any:
    """Recursively make JSON snapshots strictly serializable."""
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {key: retain_finite(item) for key, item in value.items()}
    if isinstance(value, list):
        return [retain_finite(item) for item in value]
    return value


class DeviceMatcher:
    """Comma-separated shell-style include/exclude patterns."""

    def __init__(self, include: Optional[str] = None, exclude: Optional[str] = None):
        self.include_patterns = self.parse(include)
        self.exclude_patterns = self.parse(exclude)

    @staticmethod
    def parse(value: Optional[str]) -> list[str]:
        if not value:
            return []
        return [part.strip() for part in value.split(",") if part.strip()]

    def matches(self, name: str) -> bool:
        included = not self.include_patterns or any(
            fnmatchcase(name, pattern) for pattern in self.include_patterns
        )
        excluded = any(fnmatchcase(name, pattern) for pattern in self.exclude_patterns)
        return included and not excluded


@dataclass(slots=True)
class CounterSample:
    """One bounded, read-only snapshot of kernel counters."""

    wall: float
    mono: float
    boot_id: Optional[str]
    host: str
    cpu: dict[str, Record] = field(default_factory=dict)
    disks: dict[str, Record] = field(default_factory=dict)
    network: dict[str, Record] = field(default_factory=dict)
    memory: dict[str, int] = field(default_factory=dict)
    vmstat: dict[str, int] = field(default_factory=dict)
    pressure: dict[str, Record] = field(default_factory=dict)
    processes: dict[str, Record] = field(default_factory=dict)
    system: Record = field(default_factory=dict)
    process_scan: Record = field(default_factory=dict)
    collection_s: float = 0.0
    errors: list[str] = field(default_factory=list)
    error_count: int = 0


class LinuxReader:
    """Collect independently readable procfs and sysfs metrics."""

    def __init__(
        self,
        root: str = "/proc",
        sysroot: str = "/sys",
        disk_matcher: Optional[DeviceMatcher] = None,
        net_matcher: Optional[DeviceMatcher] = None,
        include_loopback: bool = False,
        max_processes: int = 20000,
    ):
        self.root = pathlib.Path(root)
        self.sysroot = pathlib.Path(sysroot)
        self.disk_matcher = disk_matcher or DeviceMatcher(None, DEFAULT_DISK_EXCLUSIONS)
        self.net_matcher = net_matcher or DeviceMatcher()
        self.include_loopback = include_loopback
        self.max_processes = max_processes
        self.errors: list[str] = []
        self.error_count = 0
        self.availability: dict[str, bool] = {}
        self.page_size = os.sysconf("SC_PAGE_SIZE")
        self.clock_ticks = os.sysconf("SC_CLK_TCK")

    def record_error(self, label: str, reason: str) -> None:
        self.error_count += 1
        if len(self.errors) < MAX_ERRORS:
            self.errors.append(safe_text(f"{label}: {reason}", 240))

    def read(
        self, path: pathlib.Path, limit: int = MAX_READ, optional: bool = False
    ) -> Optional[str]:
        try:
            with path.open("rb") as stream:
                data = stream.read(limit + 1)
            if len(data) > limit:
                raise ValueError("file exceeds configured read limit")
            return data.decode("utf-8", errors="replace")
        except (OSError, ValueError) as exc:
            if not optional:
                self.record_error(str(path), str(exc))
            return None

    def proc(self, name: str, limit: int = MAX_READ, optional: bool = False) -> Optional[str]:
        return self.read(self.root / name, limit, optional)

    @staticmethod
    def parse_pairs(content: Optional[str], separator: Optional[str] = None) -> dict[str, int]:
        result = {}
        for line in (content or "").splitlines():
            if separator:
                if separator not in line:
                    continue
                key, raw = line.split(separator, 1)
                fields = raw.split()
            else:
                fields_all = line.split()
                if len(fields_all) < 2:
                    continue
                key, fields = fields_all[0], fields_all[1:]
            if not fields:
                continue
            value = nonnegative_int(fields[0])
            if value is not None:
                result[key.strip()] = value
        return result

    @staticmethod
    def parse_memory(content: Optional[str]) -> dict[str, int]:
        """Only convert explicitly KiB-valued meminfo entries into bytes."""
        result = {}
        for line in (content or "").splitlines():
            if ":" not in line:
                continue
            key, raw = line.split(":", 1)
            fields = raw.split()
            if len(fields) != 2 or fields[1] != "kB":
                continue
            value = nonnegative_int(fields[0])
            if value is not None:
                result[key.strip()] = value * 1024
        return result

    @staticmethod
    def parse_cpu(content: Optional[str]) -> dict[str, Record]:
        result = {}
        for line in (content or "").splitlines():
            fields = line.split()
            if len(fields) < 9 or not re.fullmatch(r"cpu\d*", fields[0]):
                continue
            values = [nonnegative_int(value) for value in fields[1:]]
            if any(value is None for value in values[:8]):
                continue
            row = dict(zip(CPU_FIELDS, values[:8]))
            row["guest"] = values[8] if len(values) > 8 else None
            row["guest_nice"] = values[9] if len(values) > 9 else None
            # Guest times are already counted in user and nice.
            row["total"] = sum(values[:8])
            row["idle_all"] = row["idle"] + row["iowait"]
            result[fields[0]] = row
        return result

    def disk_identity(self, name: str, major: int, minor: int) -> Record:
        block = self.sysroot / "class" / "block" / name
        known = block.is_dir()
        partition = (block / "partition").is_file() if known else None
        sequence = self.read(block / "diskseq", 256, optional=True)
        diskseq = nonnegative_int(sequence.strip()) if sequence else None
        stacked = None
        if known:
            try:
                stacked = any((block / "slaves").iterdir())
            except OSError:
                pass
        return {
            "major": major,
            "minor": minor,
            "diskseq": diskseq,
            "partition": partition,
            "stacked": stacked,
        }

    def disk_stats(self) -> dict[str, Record]:
        result = {}
        content = self.proc("diskstats")
        self.availability["disks"] = content is not None
        for line in (content or "").splitlines():
            fields = line.split()
            if len(fields) < 14:
                if fields:
                    self.availability["disks"] = False
                continue
            major = nonnegative_int(fields[0])
            minor = nonnegative_int(fields[1])
            name = fields[2]
            if major is None or minor is None or not self.disk_matcher.matches(name):
                continue
            if "/" in name or name in (".", ".."):
                continue
            values = [nonnegative_int(value) for value in fields[3:]]
            if any(value is None for value in values[:11]):
                self.availability["disks"] = False
                continue
            identity = self.disk_identity(name, major, minor)
            if identity["partition"] is True and not self.disk_matcher.include_patterns:
                continue
            row = dict(zip(DISK_FIELDS, values))
            row.update(identity)
            # Default aggregate excludes known layers and unverifiable devices.
            # Explicit filters describe a user-selected set, which may overlap.
            row["aggregate_eligible"] = bool(self.disk_matcher.include_patterns) or (
                identity["partition"] is False and identity["stacked"] is False
            )
            result[name] = row
        if any(row["partition"] is None for row in result.values()):
            self.record_error("disk inventory", "some device topology is unavailable")
        return result

    def network_stats(self) -> dict[str, Record]:
        result = {}
        content = self.proc("net/dev")
        self.availability["network"] = content is not None and len(content.splitlines()) >= 2
        for line in (content or "").splitlines()[2:]:
            if ":" not in line:
                continue
            name, data = line.rsplit(":", 1)
            name = name.strip()
            if name == "lo" and not self.include_loopback:
                continue
            if not self.net_matcher.matches(name) or "/" in name or name in (".", ".."):
                continue
            values = [nonnegative_int(value) for value in data.split()]
            if len(values) < 16 or any(value is None for value in values[:16]):
                self.availability["network"] = False
                continue
            row = dict(zip(NET_FIELDS, values[:16]))
            index = self.read(self.sysroot / "class" / "net" / name / "ifindex", 128, True)
            row["ifindex"] = nonnegative_int(index.strip()) if index else None
            result[name] = row
        return result

    def pressure_stats(self) -> dict[str, Record]:
        result = {}
        for resource in ("cpu", "memory", "io"):
            content = self.proc("pressure/" + resource, 4096, optional=True)
            groups = {}
            for line in (content or "").splitlines():
                parts = line.split()
                if not parts or parts[0] not in ("some", "full"):
                    continue
                metrics = {}
                for item in parts[1:]:
                    if "=" not in item:
                        continue
                    key, value = item.split("=", 1)
                    if key == "total":
                        metrics[key] = nonnegative_int(value)
                    elif key in ("avg10", "avg60", "avg300"):
                        measured = finite_float(value)
                        metrics[key] = measured if measured is not None and measured <= 100 else None
                groups[parts[0]] = metrics
            result[resource] = groups
        return result

    def parse_process_stat(self, content: Optional[str], pid: int) -> Optional[Record]:
        if not content:
            return None
        opening = content.find("(")
        closing = content.rfind(")")
        if opening < 1 or closing <= opening:
            return None
        if nonnegative_int(content[:opening].strip()) != pid:
            return None
        fields = content[closing + 1:].split()
        if len(fields) < 22:
            return None
        values = {
            "ppid": nonnegative_int(fields[1]),
            "utime": nonnegative_int(fields[11]),
            "stime": nonnegative_int(fields[12]),
            "threads": nonnegative_int(fields[17]),
            "starttime": nonnegative_int(fields[19]),
            "rss_pages": nonnegative_int(fields[21]),
        }
        if any(values[key] is None for key in ("utime", "stime", "starttime")):
            return None
        pages = values.pop("rss_pages")
        return {
            "pid": pid,
            "name": content[opening + 1:closing],
            "state": fields[0],
            **values,
            "rss": pages * self.page_size if pages is not None else None,
        }

    def process_stats(self) -> tuple[dict[str, Record], Record]:
        result = {}
        scan = {
            "enabled": True,
            "complete": False,
            "visible_candidates": 0,
            "collected": 0,
            "truncated": False,
            "unreadable_or_raced": 0,
            "io_unavailable": 0,
        }
        try:
            pids = sorted(int(entry.name) for entry in self.root.iterdir() if entry.name.isdigit())
        except OSError as exc:
            self.record_error("process inventory", str(exc))
            return result, scan

        scan["visible_candidates"] = len(pids)
        scan["truncated"] = len(pids) > self.max_processes

        for pid in pids[:self.max_processes]:
            base = self.root / str(pid)
            before = self.parse_process_stat(self.read(base / "stat", 32768, True), pid)
            if before is None:
                scan["unreadable_or_raced"] += 1
                continue
            raw_io = self.read(base / "io", 4096, True)
            io = self.parse_pairs(raw_io, ":")
            after = self.parse_process_stat(self.read(base / "stat", 32768, True), pid)
            if after is None or before["starttime"] != after["starttime"]:
                scan["unreadable_or_raced"] += 1
                continue
            after["read_bytes"] = io.get("read_bytes")
            after["write_bytes"] = io.get("write_bytes")
            if after["read_bytes"] is None or after["write_bytes"] is None:
                scan["io_unavailable"] += 1
            result[str(pid)] = after

        scan["collected"] = len(result)
        scan["complete"] = not scan["truncated"] and scan["unreadable_or_raced"] == 0
        return result, scan

    def system_stats(self, stat: Optional[str], cpu: dict[str, Record]) -> Record:
        load_parts = (self.proc("loadavg", 256) or "").split()
        load = [finite_float(value) for value in load_parts[:3]]
        load += [None] * (3 - len(load))
        uptime_parts = (self.proc("uptime", 256) or "").split()
        values = self.parse_pairs(stat)
        count = sum(1 for name in cpu if name != "cpu")
        return {
            "load": load,
            "uptime": finite_float(uptime_parts[0]) if uptime_parts else None,
            "context_switches": values.get("ctxt"),
            "forks": values.get("processes"),
            "running": values.get("procs_running"),
            "blocked": values.get("procs_blocked"),
            "cpu_count": count or None,
            "clock_ticks": self.clock_ticks,
            "page_size": self.page_size,
            "kernel": platform.release(),
        }

    def collect(self, with_processes: bool = True) -> CounterSample:
        self.errors = []
        self.error_count = 0
        self.availability = {}
        beginning = time.monotonic()
        wall = time.time()
        boot = (self.proc("sys/kernel/random/boot_id", 256) or "").strip() or None
        stat = self.proc("stat")
        cpu = self.parse_cpu(stat)
        disks = self.disk_stats()
        network = self.network_stats()
        memory = self.parse_memory(self.proc("meminfo"))
        vmstat = self.parse_pairs(self.proc("vmstat"))
        pressure = self.pressure_stats()
        if with_processes:
            processes, scan = self.process_stats()
        else:
            processes, scan = {}, {"enabled": False, "complete": False}
        system = self.system_stats(stat, cpu)
        system["availability"] = dict(self.availability)
        duration = time.monotonic() - beginning
        return CounterSample(
            wall=wall + duration / 2,
            mono=beginning + duration / 2,
            boot_id=boot,
            host=socket.gethostname(),
            cpu=cpu,
            disks=disks,
            network=network,
            memory=memory,
            vmstat=vmstat,
            pressure=pressure,
            processes=processes,
            system=system,
            process_scan=scan,
            collection_s=duration,
            errors=list(self.errors),
            error_count=self.error_count,
        )


def disk_replaced(before: Record, after: Record) -> bool:
    for key in ("major", "minor", "diskseq"):
        old, new = before.get(key), after.get(key)
        if old is not None and new is not None and old != new:
            return True
    return False


def interface_replaced(before: Record, after: Record) -> bool:
    old, new = before.get("ifindex"), after.get("ifindex")
    return old is not None and new is not None and old != new


def capacity(total: Metric, available: Metric) -> tuple[Metric, Optional[float]]:
    if not finite(total) or not finite(available) or available < 0 or total < available:
        return None, None
    used = total - available
    return used, ratio(used, total, 100.0)


class DeltaEngine:
    """Derive rates only from continuous, measurable counter pairs."""

    def __init__(self, top: int = 8):
        self.top = top

    @staticmethod
    def cpu(before: dict[str, Record], after: dict[str, Record]) -> dict[str, Record]:
        result = {}
        for name, current in after.items():
            previous = before.get(name)
            row = {
                "usage_pct": None,
                "iowait_pct": None,
                "steal_pct": None,
                "user_pct": None,
                "system_pct": None,
                "status": "new",
            }
            if previous is not None:
                deltas = {key: difference(previous.get(key), current.get(key)) for key in CPU_FIELDS}
                total = safe_sum(list(deltas.values()))
                if total is None:
                    row["status"] = "reset_or_missing"
                elif total == 0:
                    row["status"] = "no_ticks"
                else:
                    idle = deltas["idle"] + deltas["iowait"]
                    row.update({
                        "usage_pct": ratio(total - idle, total, 100.0),
                        "iowait_pct": ratio(deltas["iowait"], total, 100.0),
                        "steal_pct": ratio(deltas["steal"], total, 100.0),
                        "user_pct": ratio(deltas["user"], total, 100.0),
                        "system_pct": ratio(deltas["system"], total, 100.0),
                        "status": "ok",
                    })
            result[name] = row
        return result

    @staticmethod
    def disks(before: dict[str, Record], after: dict[str, Record], elapsed: float) -> dict[str, Record]:
        result = {}
        counter_keys = (
            "reads", "writes", "sectors_read", "sectors_written",
            "read_ms", "write_ms", "io_ms", "weighted_ms", "discards",
        )
        for name, current in after.items():
            previous = before.get(name)
            reset_identity = previous is not None and disk_replaced(previous, current)
            comparable = previous is not None and not reset_identity

            rates = {
                key: rate(previous.get(key), current.get(key), elapsed) if comparable else None
                for key in counter_keys
            }
            read_iops, write_iops = rates["reads"], rates["writes"]
            io_ms = rates["io_ms"]
            weighted_ms = rates["weighted_ms"]
            if previous is None:
                status = "new"
            elif reset_identity:
                status = "replaced"
            elif any(rates[key] is None for key in counter_keys[:-1]):
                status = "partial_or_reset"
            else:
                status = "ok"

            result[name] = {
                "status": status,
                "major": current.get("major"),
                "minor": current.get("minor"),
                "diskseq": current.get("diskseq"),
                "partition": current.get("partition"),
                "stacked": current.get("stacked"),
                "aggregate_eligible": bool(current.get("aggregate_eligible")),
                "read_iops": read_iops,
                "write_iops": write_iops,
                "read_Bps": rates["sectors_read"] * 512 if rates["sectors_read"] is not None else None,
                "write_Bps": rates["sectors_written"] * 512 if rates["sectors_written"] is not None else None,
                "read_latency_ms": ratio(rates["read_ms"], read_iops),
                "write_latency_ms": ratio(rates["write_ms"], write_iops),
                "util_pct": min(100.0, io_ms / 10.0) if io_ms is not None else None,
                "queue_depth": weighted_ms / 1000.0 if weighted_ms is not None else None,
                "inflight": current.get("inflight"),
                "discards_per_s": rates["discards"],
            }

        return result

    @staticmethod
    def network(before: dict[str, Record], after: dict[str, Record], elapsed: float) -> dict[str, Record]:
        result = {}
        for name, current in after.items():
            previous = before.get(name)
            replaced = previous is not None and interface_replaced(previous, current)
            comparable = previous is not None and not replaced
            metrics = {
                key + "_per_s": rate(previous.get(key), current.get(key), elapsed) if comparable else None
                for key in NET_RATE_FIELDS
            }
            if previous is None:
                status = "new"
            elif replaced:
                status = "replaced"
            elif any(value is None for value in metrics.values()):
                status = "partial_or_reset"
            else:
                status = "ok"
            result[name] = {
                **metrics,
                "ifindex": current.get("ifindex"),
                "status": status,
            }
        return result

    @staticmethod
    def psi(before: dict[str, Record], after: dict[str, Record], elapsed: float) -> dict[str, Record]:
        result = {}
        for resource, groups in after.items():
            measurements = {}
            for kind, current in groups.items():
                previous = before.get(resource, {}).get(kind, {})
                total = difference(previous.get("total"), current.get("total"))
                fraction = ratio(total, elapsed * 1_000_000, 100.0)
                measurements[kind] = {
                    "avg10": current.get("avg10"),
                    "avg60": current.get("avg60"),
                    "avg300": current.get("avg300"),
                    # PSI cumulative totals are microseconds of stalled time.
                    "stall_pct_interval": min(100.0, fraction) if fraction is not None else None,
                }
            result[resource] = measurements
        return result

    def processes(self, before: CounterSample, after: CounterSample, elapsed: float) -> Record:
        if not after.process_scan.get("enabled"):
            return {"enabled": False}
        results = []
        started = []
        exited = []
        lifecycle_complete = bool(
            before.process_scan.get("complete") and after.process_scan.get("complete")
        )
        old_ticks = before.system.get("clock_ticks")
        new_ticks = after.system.get("clock_ticks")
        tick_hz = new_ticks if old_ticks == new_ticks and finite(new_ticks) and new_ticks > 0 else None
        old_cpu_count = before.system.get("cpu_count")
        cpu_count = after.system.get("cpu_count")
        stable_cpu_count = cpu_count if old_cpu_count == cpu_count else None

        for pid, current in after.processes.items():
            previous = before.processes.get(pid)
            same_process = previous is not None and previous.get("starttime") == current.get("starttime")
            if not same_process:
                if lifecycle_complete:
                    started.append({"pid": current["pid"], "name": current["name"]})
                    if previous is not None:
                        exited.append({"pid": previous["pid"], "name": previous["name"]})
                cpu = rss_delta = read_bps = write_bps = None
            else:
                old_total = safe_sum([previous.get("utime"), previous.get("stime")])
                new_total = safe_sum([current.get("utime"), current.get("stime")])
                ticks = difference(old_total, new_total)
                cpu = ratio(ticks, tick_hz * elapsed, 100.0) if tick_hz else None
                old_rss, new_rss = previous.get("rss"), current.get("rss")
                rss_delta = new_rss - old_rss if finite(old_rss) and finite(new_rss) else None
                read_bps = rate(previous.get("read_bytes"), current.get("read_bytes"), elapsed)
                write_bps = rate(previous.get("write_bytes"), current.get("write_bytes"), elapsed)

            results.append({
                "pid": current["pid"],
                "name": current["name"],
                "state": current.get("state"),
                "threads": current.get("threads"),
                "starttime": current.get("starttime"),
                "rss_bytes": current.get("rss"),
                "rss_delta_bytes": rss_delta,
                "cpu_pct_one_core": cpu,
                "cpu_pct_host": ratio(cpu, stable_cpu_count),
                "read_Bps": read_bps,
                "write_Bps": write_bps,
                "matched": same_process,
            })

        if lifecycle_complete:
            for pid, previous in before.processes.items():
                if pid not in after.processes:
                    exited.append({"pid": previous["pid"], "name": previous["name"]})

        def top_by(key: str) -> list[Record]:
            valid = [item for item in results if finite(item.get(key))]
            return sorted(valid, key=lambda item: (-item[key], item["pid"]))[:self.top]

        io_known = [
            item for item in results
            if finite(item.get("read_Bps")) and finite(item.get("write_Bps"))
        ]
        io_known.sort(key=lambda item: (-(item["read_Bps"] + item["write_Bps"]), item["pid"]))
        return {
            "enabled": True,
            "scan": after.process_scan,
            "lifecycle_complete": lifecycle_complete,
            "top_cpu": top_by("cpu_pct_one_core"),
            "top_memory": top_by("rss_bytes"),
            "top_io": io_known[:self.top],
            "tracked": sum(1 for item in results if item["matched"]),
            "visible": len(results),
            "started": started[:self.top],
            "exited": exited[:self.top],
            "new_count": len(started) if lifecycle_complete else None,
            "exited_count": len(exited) if lifecycle_complete else None,
        }

    @staticmethod
    def memory(values: dict[str, int]) -> Record:
        total = values.get("MemTotal")
        available = values.get("MemAvailable")
        swap_total = values.get("SwapTotal")
        swap_free = values.get("SwapFree")
        used, used_pct = capacity(total, available)
        swap_used, swap_pct = capacity(swap_total, swap_free)
        return {
            "total_bytes": total,
            "available_bytes": available,
            "used_bytes": used,
            "used_pct": used_pct,
            "swap_total_bytes": swap_total,
            "swap_free_bytes": swap_free,
            "swap_used_bytes": swap_used,
            "swap_used_pct": swap_pct,
            "dirty_bytes": values.get("Dirty"),
            "writeback_bytes": values.get("Writeback"),
            "slab_bytes": values.get("Slab"),
            "reclaimable_bytes": values.get("SReclaimable"),
            "commit_bytes": values.get("Committed_AS"),
        }

    @staticmethod
    def vmstat(after: dict[str, int]) -> dict[str, Record]:
        # Elapsed is supplied by the caller for monotonic counters.
        result = {}
        for key in VM_COUNTERS:
            if key in after:
                result[key] = {"value": after[key], "kind": "counter"}
        for key in VM_GAUGES:
            if key in after:
                result[key] = {"value": after[key], "kind": "gauge", "rate": None}
        return result

    @staticmethod
    def device_changes(before: CounterSample, after: CounterSample) -> Record:
        changes = {}
        availability = {}
        for resource, old, new, replacement in (
            ("disks", before.disks, after.disks, disk_replaced),
            ("interfaces", before.network, after.network, interface_replaced),
        ):
            key = "network" if resource == "interfaces" else resource
            complete = (
                before.system.get("availability", {}).get(key, True)
                and after.system.get("availability", {}).get(key, True)
            )
            availability[resource] = bool(complete)
            changes[resource + "_added"] = sorted(set(new) - set(old)) if complete else []
            changes[resource + "_removed"] = sorted(set(old) - set(new)) if complete else []
            changes[resource + "_replaced"] = (
                sorted(name for name in set(old) & set(new) if replacement(old[name], new[name]))
                if complete else []
            )
        return {"changes": changes, "complete": availability}

    def derive(self, before: CounterSample, after: CounterSample) -> Record:
        elapsed = after.mono - before.mono
        if not finite(elapsed) or elapsed <= 0:
            raise ValueError("non-positive monotonic interval")
        if before.host != after.host:
            raise ValueError("host changed; counter continuity invalid")
        if before.boot_id and after.boot_id and before.boot_id != after.boot_id:
            raise ValueError("system reboot detected; counter continuity invalid")

        vm = self.vmstat(after.vmstat)
        for key in VM_COUNTERS:
            if key in vm:
                vm[key]["rate"] = rate(before.vmstat.get(key), after.vmstat.get(key), elapsed)

        cpu = self.cpu(before.cpu, after.cpu)
        if set(before.cpu) - {"cpu"} != set(after.cpu) - {"cpu"} and "cpu" in cpu:
            cpu["cpu"] = {
                "usage_pct": None, "iowait_pct": None, "steal_pct": None,
                "user_pct": None, "system_pct": None, "status": "cpu_topology_changed",
            }
        disks = self.disks(before.disks, after.disks, elapsed)
        network = self.network(before.network, after.network, elapsed)
        changes = self.device_changes(before, after)
        aggregate_disks = [device for device in disks.values() if device["aggregate_eligible"]]
        aggregate = {
            "disk_read_iops": safe_sum([item.get("read_iops") for item in aggregate_disks]),
            "disk_write_iops": safe_sum([item.get("write_iops") for item in aggregate_disks]),
            "disk_read_Bps": safe_sum([item.get("read_Bps") for item in aggregate_disks]),
            "disk_write_Bps": safe_sum([item.get("write_Bps") for item in aggregate_disks]),
            "disk_devices": len(aggregate_disks),
            "network_rx_Bps": safe_sum([item.get("rx_bytes_per_s") for item in network.values()]),
            "network_tx_Bps": safe_sum([item.get("tx_bytes_per_s") for item in network.values()]),
            "network_interfaces": len(network),
        }
        system_rates = {
            key + "_per_s": rate(before.system.get(key), after.system.get(key), elapsed)
            for key in ("context_switches", "forks")
        }
        return {
            "schema": SCHEMA,
            "version": VERSION,
            "timestamp": after.wall,
            "timestamp_iso": utc_timestamp(after.wall),
            "host": after.host,
            "kernel": after.system.get("kernel"),
            "boot_id": after.boot_id,
            "boot_continuity": "verified" if before.boot_id and after.boot_id else "unknown",
            "elapsed_s": elapsed,
            "collection_s": after.collection_s,
            "load": after.system.get("load", [None, None, None]),
            "running_tasks": after.system.get("running"),
            "blocked_tasks": after.system.get("blocked"),
            "cpu_count": after.system.get("cpu_count"),
            "uptime": after.system.get("uptime"),
            "cpu": cpu,
            "memory": self.memory(after.memory),
            "vmstat": vm,
            "pressure": self.psi(before.pressure, after.pressure, elapsed),
            "disks": disks,
            "network": network,
            "processes": self.processes(before, after, elapsed),
            "system_rates": system_rates,
            "aggregates": aggregate,
            "collector_errors": after.errors,
            "collector_error_count": after.error_count,
            "device_changes": changes["changes"],
            "device_inventory_complete": changes["complete"],
        }


def mapping(value: Any) -> Record:
    return value if isinstance(value, dict) else {}


class BaselineTracker:
    """A bounded rolling baseline of measurable metrics only."""

    MAX_SERIES = 4096

    def __init__(self, window: int = 30, min_samples: int = 6, zscore: float = 3.0):
        self.window = window
        self.min_samples = min_samples
        self.zscore = zscore
        self.series: dict[str, collections.deque[float]] = {}

    @staticmethod
    def flatten(snapshot: Record) -> dict[str, Number]:
        values = {}

        def add_group(prefix: str, data: Any, keys: Sequence[str]) -> None:
            row = mapping(data)
            for key in keys:
                if finite(row.get(key)):
                    values[prefix + "." + key] = row[key]

        add_group("cpu", mapping(snapshot.get("cpu")).get("cpu"), (
            "usage_pct", "iowait_pct", "steal_pct",
        ))
        add_group("memory", snapshot.get("memory"), ("used_pct", "swap_used_pct"))
        for resource, groups in mapping(snapshot.get("pressure")).items():
            for kind, data in mapping(groups).items():
                add_group(f"pressure.{resource}.{kind}", data, ("stall_pct_interval",))
        for name, row in mapping(snapshot.get("disks")).items():
            add_group(f"disk.{name}", row, (
                "read_iops", "write_iops", "read_latency_ms", "write_latency_ms", "util_pct",
            ))
        for name, row in mapping(snapshot.get("network")).items():
            add_group(f"network.{name}", row, (
                "rx_bytes_per_s", "tx_bytes_per_s", "rx_errors_per_s", "tx_errors_per_s",
                "rx_drops_per_s", "tx_drops_per_s",
            ))
        for name in ("pgmajfault", "oom_kill", "pswpin", "pswpout"):
            row = mapping(mapping(snapshot.get("vmstat")).get(name))
            if finite(row.get("rate")):
                values["vmstat." + name] = row["rate"]
        return values

    def clear(self) -> None:
        self.series.clear()

    def update(self, snapshot: Record) -> list[Record]:
        metrics = self.flatten(snapshot)
        # Reappearing gauges and devices require a fresh baseline.
        for key in list(self.series):
            if key not in metrics:
                del self.series[key]
        anomalies = []
        for key, value in metrics.items():
            if key not in self.series:
                if len(self.series) >= self.MAX_SERIES:
                    continue
                self.series[key] = collections.deque(maxlen=self.window)
            history = self.series[key]

            if len(history) >= self.min_samples:
                mean = statistics.fmean(history)
                stdev = statistics.stdev(history)
                delta = value - mean
                if delta > 0.01 and value > mean * 1.5:
                    z = delta / stdev if stdev > 1e-12 else None
                    if z is None or z >= self.zscore:
                        anomalies.append({
                            "metric": key,
                            "value": value,
                            "baseline": mean,
                            "zscore": z,
                            "samples": len(history),
                            "severity": "critical" if z is None or z >= 2 * self.zscore else "warning",
                        })
            history.append(value)
        return sorted(anomalies, key=lambda x: (x["severity"] != "critical", x["metric"]))


class RuleEvaluator:
    """Operational warnings. Missing measurements never trigger thresholds."""

    def __init__(
        self, cpu_warn: float = 85.0, memory_warn: float = 90.0,
        disk_warn: float = 85.0, psi_warn: float = 15.0,
    ):
        self.cpu_warn = cpu_warn
        self.memory_warn = memory_warn
        self.disk_warn = disk_warn
        self.psi_warn = psi_warn

    def evaluate(self, snapshot: Record) -> list[Record]:
        findings = []

        def add(severity: str, code: str, subject: str, value: Metric, message: str) -> None:
            findings.append({
                "severity": severity, "code": code, "subject": subject,
                "value": value, "message": message,
            })

        def threshold(
            value: Metric, limit: float, code: str, subject: str, message: str
        ) -> None:
            if finite(value) and value >= limit:
                add("warning", code, subject, value, message)

        cpu = snapshot.get("cpu", {}).get("cpu", {})
        threshold(cpu.get("usage_pct"), self.cpu_warn, "CPU_UTILIZATION", "cpu", "aggregate busy CPU time elevated")
        threshold(cpu.get("iowait_pct"), 20, "CPU_IOWAIT", "cpu", "CPU I/O wait elevated")
        threshold(cpu.get("steal_pct"), 10, "CPU_STEAL", "cpu", "virtual CPU steal time elevated")

        memory = snapshot.get("memory", {})
        threshold(memory.get("used_pct"), self.memory_warn, "MEMORY_UTILIZATION", "memory", "memory utilization elevated")
        threshold(memory.get("swap_used_pct"), 90, "SWAP_CAPACITY", "swap", "swap space nearly exhausted")
        for name, disk in snapshot.get("disks", {}).items():
            threshold(disk.get("util_pct"), self.disk_warn, "DISK_BUSY", name, "disk busy time elevated")
            threshold(disk.get("read_latency_ms"), 100, "DISK_READ_LATENCY", name, "average read latency elevated")
            threshold(disk.get("write_latency_ms"), 100, "DISK_WRITE_LATENCY", name, "average write latency elevated")
            if disk.get("status") in ("replaced", "partial_or_reset"):
                add("info", "DISK_COUNTER_DISCONTINUITY", name, None, "affected rates are unavailable")

        for name, iface in snapshot.get("network", {}).items():
            for key in ("rx_errors_per_s", "tx_errors_per_s", "rx_drops_per_s", "tx_drops_per_s"):
                threshold(iface.get(key), 1, "NET_" + key.upper(), name, "network error or drop counter increasing")
            if iface.get("status") in ("replaced", "partial_or_reset"):
                add("info", "NET_COUNTER_DISCONTINUITY", name, None, "affected rates are unavailable")

        for resource, groups in snapshot.get("pressure", {}).items():
            threshold(groups.get("some", {}).get("stall_pct_interval"), self.psi_warn,
                      "PSI_STALL", resource, "resource stall pressure elevated")
        oom = snapshot.get("vmstat", {}).get("oom_kill", {}).get("rate")
        if finite(oom) and oom > 0:
            add("critical", "OOM_KILL", "memory", oom, "out-of-memory kills observed")

        error_count = snapshot.get("collector_error_count", 0)
        if error_count:
            add("info", "COLLECTION_ERRORS", "collector", error_count, "some kernel data could not be collected")
        if snapshot.get("boot_continuity") == "unknown":
            add("info", "BOOT_ID_UNAVAILABLE", "collector", None, "boot identity could not be verified")
        for resource, complete in snapshot.get("device_inventory_complete", {}).items():
            if not complete:
                add("info", "INCOMPLETE_INVENTORY", resource, None, "device lifecycle comparison unavailable")
        for name, items in snapshot.get("device_changes", {}).items():
            if items:
                add("info", "DEVICE_CHANGE", name, len(items), ", ".join(items[:5]))
        scan = snapshot.get("processes", {}).get("scan", {})
        if scan.get("truncated") or scan.get("unreadable_or_raced"):
            add("info", "PROCESS_SCAN_PARTIAL", "processes", scan.get("collected"), "process lifecycle counts unavailable")
        if scan.get("io_unavailable"):
            add("info", "PROCESS_IO_UNAVAILABLE", "processes", scan["io_unavailable"], "some process I/O counters were inaccessible")

        order = {"critical": 0, "warning": 1, "info": 2}
        return sorted(findings, key=lambda finding: order[finding["severity"]])


class CosmosRenderer:
    """Compact terminal view with plain output for logs and pipes."""

    COLORS = {
        "reset": "\033[0m",
        "purple": "\033[38;5;141m",
        "cyan": "\033[38;5;81m",
        "blue": "\033[38;5;75m",
        "green": "\033[38;5;120m",
        "amber": "\033[38;5;221m",
        "red": "\033[38;5;203m",
        "dim": "\033[38;5;245m",
    }

    def __init__(self, theme: str, color: str, width: int, top: int):
        self.enabled = theme == "cosmos" and (
            color == "always" or (color == "auto" and sys.stdout.isatty() and "NO_COLOR" not in os.environ)
        )
        self.theme = theme
        self.width = max(60, min(width, 180))
        self.top = top

    def paint(self, text: str, shade: str) -> str:
        if not self.enabled:
            return text
        return self.COLORS.get(shade, "") + text + self.COLORS["reset"]

    @staticmethod
    def number(value: Metric, digits: int = 2, suffix: str = "") -> str:
        return f"{value:,.{digits}f}{suffix}" if finite(value) else "n/a"

    @staticmethod
    def human(value: Metric, suffix: str = "") -> str:
        if not finite(value):
            return "n/a"
        units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
        scaled = float(value)
        index = 0
        while abs(scaled) >= 1024 and index < len(units) - 1:
            scaled /= 1024
            index += 1
        return f"{scaled:.2f} {units[index]}{suffix}"

    def line(self, title: str, content: str, shade: str = "cyan") -> str:
        label = f"{safe_text(title, 15):<15}"
        text = safe_text(content, 1200)
        chunks = textwrap.wrap(text, max(20, self.width - 16), break_long_words=True)
        if not chunks:
            return self.paint(label, shade)
        output = [self.paint(label, shade) + " " + chunks[0]]
        output.extend(" " * 16 + chunk for chunk in chunks[1:])
        return "\n".join(output)

    def render(self, snapshot: Record) -> str:
        n, h = self.number, self.human
        border = ("─" if self.theme == "cosmos" else "-") * self.width
        lines = [
            self.paint(border, "purple"),
            self.paint(f"DELTAMON {VERSION}  |  PERFORMANCE FORENSICS", "purple"),
            self.line("SAMPLE", f"{snapshot['host']}  {snapshot['timestamp_iso']}"),
            self.line("INTERVAL", f"{n(snapshot['elapsed_s'], 3, 's')} · collection {n(snapshot['collection_s'], 3, 's')}"),
            self.paint(border, "purple"),
        ]

        cpu = snapshot.get("cpu", {}).get("cpu", {})
        lines.append(self.line("CPU", f"busy {n(cpu.get('usage_pct'), 1, '%')}  iowait {n(cpu.get('iowait_pct'), 1, '%')}  steal {n(cpu.get('steal_pct'), 1, '%')}", "purple"))
        lines.append(self.line("LOAD", " / ".join(n(value) for value in snapshot.get("load", []))))
        memory = snapshot["memory"]
        lines.append(self.line("MEMORY", f"{h(memory['used_bytes'])} / {h(memory['total_bytes'])}  {n(memory['used_pct'], 1, '%')}"))
        swap_pct = "not configured" if memory["swap_total_bytes"] == 0 else n(memory["swap_used_pct"], 1, "%")
        lines.append(self.line("SWAP", f"{h(memory['swap_used_bytes'])} / {h(memory['swap_total_bytes'])}  {swap_pct}"))
        for resource in ("cpu", "memory", "io"):
            pressure = snapshot.get("pressure", {}).get(resource, {}).get("some", {})
            lines.append(self.line("PSI " + resource.upper(), f"avg10 {n(pressure.get('avg10'), 2, '%')}  interval {n(pressure.get('stall_pct_interval'), 2, '%')}", "blue"))

        if snapshot["disks"]:
            lines.append(self.paint("DISK I/O", "purple"))
            items = sorted(snapshot["disks"].items(), key=lambda item: (
                -(item[1].get("util_pct") or 0), item[0]
            ))
            for name, row in items[:self.top]:
                lines.append(self.line(name,
                    f"R {n(row['read_iops'])} IOPS {h(row['read_Bps'], '/s')} "
                    f"W {n(row['write_iops'])} IOPS {h(row['write_Bps'], '/s')} "
                    f"busy {n(row['util_pct'], 1, '%')} await R/W {n(row['read_latency_ms'])}/{n(row['write_latency_ms'])} ms"))
            if len(items) > self.top:
                lines.append(self.line("", f"{len(items) - self.top} more devices in JSON output", "dim"))
        if snapshot["network"]:
            lines.append(self.paint("NETWORK", "purple"))
            for name, row in sorted(snapshot["network"].items())[:self.top]:
                lines.append(self.line(name,
                    f"RX {h(row['rx_bytes_per_s'], '/s')}  TX {h(row['tx_bytes_per_s'], '/s')} "
                    f"drops {n(row['rx_drops_per_s'])}/{n(row['tx_drops_per_s'])} per second", "green"))

        processes = snapshot.get("processes", {})
        if processes.get("enabled"):
            scan = processes.get("scan", {})
            lifecycle = (
                f"started {processes['new_count']} exited {processes['exited_count']}"
                if processes.get("lifecycle_complete") else "lifecycle unavailable (partial scan)"
            )
            lines.append(self.line("PROCESSES", f"{processes['visible']} visible · {processes['tracked']} matched · {lifecycle}"))
            for title, key in (
                ("TOP CPU", "top_cpu"), ("TOP MEMORY", "top_memory"), ("TOP I/O", "top_io"),
            ):
                rows = processes.get(key, [])
                if not rows:
                    continue
                lines.append(self.paint(title, "purple"))
                for item in rows[:self.top]:
                    if key == "top_io":
                        detail = f"R {h(item['read_Bps'], '/s')}  W {h(item['write_Bps'], '/s')}"
                    else:
                        detail = f"CPU {n(item['cpu_pct_one_core'], 1, '%')}  RSS {h(item['rss_bytes'])}"
                    lines.append(self.line(str(item["pid"]), f"{safe_text(item['name'], 28):<28} {detail}", "blue"))

        if snapshot.get("findings"):
            lines.append(self.paint("FINDINGS", "amber"))
            for finding in snapshot["findings"][:20]:
                shade = "red" if finding["severity"] == "critical" else "amber" if finding["severity"] == "warning" else "dim"
                lines.append(self.line(finding["severity"].upper(), f"{finding['code']} · {finding['subject']}: {finding['message']}", shade))
        if snapshot.get("anomalies"):
            lines.append(self.paint("BASELINE ANOMALIES", "amber"))
            for anomaly in snapshot["anomalies"][:20]:
                lines.append(self.line(anomaly["severity"].upper(), f"{anomaly['metric']}: {n(anomaly['value'])} (baseline {n(anomaly['baseline'])})", "amber"))
        if snapshot.get("comparison"):
            comparison = snapshot["comparison"]
            lines.append(self.paint("SNAPSHOT COMPARISON", "purple"))
            lines.append(self.line("CHANGED", "yes" if comparison["changed"] else "no"))
            lines.append(self.line("METRICS", f"{comparison['metric_change_count']} differing values · {len(comparison['metrics_added'])} added · {len(comparison['metrics_removed'])} removed"))
            for key in ("new_disks", "removed_disks", "new_interfaces", "removed_interfaces", "replaced_disks", "replaced_interfaces"):
                if comparison[key]:
                    lines.append(self.line(key, ", ".join(comparison[key])))
        lines.append(self.paint(border, "purple"))
        return "\n".join(lines)


class SnapshotStore:
    """Versioned, bounded snapshots with atomic replacement."""

    @staticmethod
    def save(path: str, data: Record) -> None:
        destination = pathlib.Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".deltamon-", dir=destination.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream, indent=2, ensure_ascii=False, allow_nan=False)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    @staticmethod
    def load(path: str) -> Record:
        def reject_nonfinite(value: str) -> None:
            raise ValueError(f"non-finite JSON value: {value}")

        with pathlib.Path(path).open("rb") as stream:
            raw = stream.read(MAX_SNAPSHOT + 1)
        if len(raw) > MAX_SNAPSHOT:
            raise ValueError("snapshot exceeds size limit")
        def checked_float(value: str) -> float:
            number = float(value)
            if not math.isfinite(number):
                raise ValueError("snapshot contains an out-of-range numeric value")
            return number

        result = json.loads(raw, parse_constant=reject_nonfinite, parse_float=checked_float)
        if not isinstance(result, dict) or result.get("schema") not in COMPATIBLE_SCHEMAS:
            raise ValueError("incompatible DeltaMon snapshot")
        if not isinstance(result.get("host"), str) or not result["host"]:
            raise ValueError("snapshot does not identify a host")
        for key in ("cpu", "memory", "disks", "network", "pressure", "vmstat"):
            if not isinstance(result.get(key), dict):
                raise ValueError(f"snapshot has invalid {key} section")
        return result

    @staticmethod
    def compare(old: Record, new: Record) -> Record:
        if old.get("host") != new.get("host"):
            raise ValueError("snapshot belongs to another host")
        old_boot, new_boot = old.get("boot_id"), new.get("boot_id")
        if old_boot and new_boot and old_boot != new_boot:
            raise ValueError("snapshot belongs to another boot; compare within one boot")

        before = BaselineTracker.flatten(old)
        after = BaselineTracker.flatten(new)
        changes = []
        for key in sorted(set(before) & set(after)):
            a, b = before[key], after[key]
            delta = b - a
            if finite(delta) and abs(delta) > 1e-9:
                changes.append({
                    "metric": key,
                    "before": a,
                    "after": b,
                    "delta": delta,
                    "percent": ratio(delta, abs(a), 100.0) if a else None,
                })
        changes.sort(key=lambda item: -abs(item["delta"]))
        old_disks, new_disks = mapping(old.get("disks")), mapping(new.get("disks"))
        old_network, new_network = mapping(old.get("network")), mapping(new.get("network"))
        topology = {}
        comparison_complete = {}
        for label, key, earlier, later, replacement in (
            ("disks", "disks", old_disks, new_disks, disk_replaced),
            ("interfaces", "interfaces", old_network, new_network, interface_replaced),
        ):
            complete = (
                mapping(old.get("device_inventory_complete")).get(key, True)
                and mapping(new.get("device_inventory_complete")).get(key, True)
            )
            comparison_complete[label] = bool(complete)
            topology["new_" + label] = sorted(set(later) - set(earlier)) if complete else []
            topology["removed_" + label] = sorted(set(earlier) - set(later)) if complete else []
            topology["replaced_" + label] = (
                sorted(name for name in set(earlier) & set(later)
                       if replacement(mapping(earlier[name]), mapping(later[name])))
                if complete else []
            )

        replacement_prefixes = tuple(
            ["disk." + name + "." for name in topology["replaced_disks"]]
            + ["network." + name + "." for name in topology["replaced_interfaces"]]
        )
        if replacement_prefixes:
            changes = [
                item for item in changes
                if not item["metric"].startswith(replacement_prefixes)
            ]
        added = sorted(set(after) - set(before))
        removed = sorted(set(before) - set(after))
        return retain_finite({
            "old_timestamp": old.get("timestamp_iso"),
            "new_timestamp": new.get("timestamp_iso"),
            "changed": bool(changes or added or removed or any(topology.values())),
            "boot_continuity": "verified" if old_boot and new_boot else "unknown",
            "source_schema": old.get("schema"),
            "metric_change_count": len(changes),
            "metric_changes": changes[:200],
            "metrics_added": added,
            "metrics_removed": removed,
            "inventory_comparison_complete": comparison_complete,
            **topology,
        })


def private_append(path: pathlib.Path):
    """Create new exported telemetry files with owner-only permissions."""
    fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
    return os.fdopen(fd, "a", encoding="utf-8", newline="")


class JsonlWriter:
    def __init__(self, path: str):
        self.path = pathlib.Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, snapshot: Record) -> None:
        with private_append(self.path) as stream:
            stream.write(json.dumps(snapshot, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n")


class CsvWriter:
    # Preserve the v2 column names. Blank means unavailable, rather than zero.
    COLUMNS = (
        "timestamp_iso", "host", "elapsed_s", "cpu_pct", "cpu_iowait_pct",
        "memory_used_pct", "swap_used_pct", "load1", "read_iops", "write_iops",
        "rx_Bps", "tx_Bps", "findings", "anomalies",
    )

    def __init__(self, path: str):
        self.path = pathlib.Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.header_pending = not self.path.exists() or self.path.stat().st_size == 0
        if not self.header_pending:
            with self.path.open("r", encoding="utf-8", newline="") as stream:
                header = next(csv.reader(stream), [])
            if tuple(header) != self.COLUMNS:
                raise ValueError("CSV header does not match DeltaMon columns")

    def write(self, snapshot: Record) -> None:
        cpu = snapshot.get("cpu", {}).get("cpu", {})
        memory = snapshot["memory"]
        aggregate = snapshot["aggregates"]
        load = snapshot.get("load", [])
        row = (
            snapshot["timestamp_iso"], snapshot["host"], snapshot["elapsed_s"],
            cpu.get("usage_pct"), cpu.get("iowait_pct"),
            memory["used_pct"], memory["swap_used_pct"], load[0] if load else None,
            aggregate["disk_read_iops"], aggregate["disk_write_iops"],
            aggregate["network_rx_Bps"], aggregate["network_tx_Bps"],
            len(snapshot.get("findings", [])), len(snapshot.get("anomalies", [])),
        )
        with private_append(self.path) as stream:
            writer = csv.writer(stream)
            if self.header_pending:
                writer.writerow(self.COLUMNS)
                self.header_pending = False
            writer.writerow(row)


running = True


def signal_handler(_signal, _frame) -> None:
    global running
    running = False


def sleep_interruptible(seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while running:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(0.2, remaining))


def nonnegative_float_argument(value: str) -> float:
    number = finite_float(value)
    if number is None:
        raise argparse.ArgumentTypeError("expected a finite nonnegative number")
    return number


def percentage_argument(value: str) -> float:
    number = nonnegative_float_argument(value)
    if number > 100:
        raise argparse.ArgumentTypeError("expected a percentage from 0 to 100")
    return number


def nonnegative_argument(value: str) -> int:
    number = nonnegative_int(value)
    if number is None:
        raise argparse.ArgumentTypeError("expected a nonnegative integer")
    return number


def positive_argument(value: str) -> int:
    number = nonnegative_argument(value)
    if number == 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deltamon",
        description="Read-only Linux differential performance and forensic analyzer",
    )
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("-i", "--interval", type=nonnegative_float_argument, default=0.0)
    parser.add_argument("-c", "--count", type=nonnegative_argument, default=0)
    parser.add_argument("--warmup", type=nonnegative_float_argument, default=0.5)
    parser.add_argument("--top", type=positive_argument, default=8)
    parser.add_argument("--width", type=positive_argument, default=110)
    parser.add_argument("--include-disk")
    parser.add_argument("--exclude-disk", default=DEFAULT_DISK_EXCLUSIONS)
    parser.add_argument("--include-iface")
    parser.add_argument("--exclude-iface")
    parser.add_argument("--include-loopback", action="store_true")
    parser.add_argument("--no-processes", action="store_true")
    parser.add_argument("--max-processes", type=positive_argument, default=20000)
    parser.add_argument("--proc-root", default="/proc")
    parser.add_argument("--sys-root", default="/sys")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true")
    output.add_argument("--json-pretty", action="store_true")
    parser.add_argument("--csv")
    parser.add_argument("--jsonl")
    parser.add_argument("--snapshot")
    parser.add_argument("--compare-snapshot")
    parser.add_argument("--theme", choices=("cosmos", "plain"), default="cosmos")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    parser.add_argument("--baseline-window", type=positive_argument, default=30)
    parser.add_argument("--min-samples", type=positive_argument, default=6)
    parser.add_argument("--zscore", type=nonnegative_float_argument, default=3.0)
    parser.add_argument("--cpu-warn", type=percentage_argument, default=85.0)
    parser.add_argument("--memory-warn", type=percentage_argument, default=90.0)
    parser.add_argument("--disk-warn", type=percentage_argument, default=85.0)
    parser.add_argument("--psi-warn", type=percentage_argument, default=15.0)
    parser.add_argument("--legacy", action="store_true", help=argparse.SUPPRESS)
    return parser


def validate_arguments(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.legacy:
        parser.error("legacy v1 mode was retired; use DeltaMon 2.0 for the former flat schema")
    if args.interval == 0 and args.count > 1:
        parser.error("--count greater than 1 requires a positive --interval")
    if not 2 <= args.min_samples <= args.baseline_window <= 600:
        parser.error("require 2 <= min-samples <= baseline-window <= 600")
    if args.zscore <= 0:
        parser.error("--zscore must be positive")
    outputs = [pathlib.Path(path).resolve() for path in (args.csv, args.jsonl, args.snapshot) if path]
    if len(set(outputs)) != len(outputs):
        parser.error("--csv, --jsonl and --snapshot must use distinct paths")


def main(argv: Optional[list[str]] = None) -> int:
    global running
    running = True
    parser = build_parser()
    args = parser.parse_args(argv)
    validate_arguments(parser, args)
    if not pathlib.Path(args.proc_root).is_dir():
        parser.error("--proc-root must be a readable directory")

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    collector = LinuxReader(
        args.proc_root, args.sys_root,
        DeviceMatcher(args.include_disk, args.exclude_disk),
        DeviceMatcher(args.include_iface, args.exclude_iface),
        args.include_loopback, args.max_processes,
    )
    engine = DeltaEngine(args.top)
    baseline = BaselineTracker(args.baseline_window, args.min_samples, args.zscore)
    rules = RuleEvaluator(args.cpu_warn, args.memory_warn, args.disk_warn, args.psi_warn)
    renderer = CosmosRenderer(args.theme, args.color, args.width, args.top)
    csv_writer = CsvWriter(args.csv) if args.csv else None
    jsonl_writer = JsonlWriter(args.jsonl) if args.jsonl else None
    comparison_source = SnapshotStore.load(args.compare_snapshot) if args.compare_snapshot else None

    previous = collector.collect(not args.no_processes)
    completed = 0
    while running:
        sleep_interruptible(args.interval if args.interval > 0 else args.warmup)
        if not running:
            break

        current = collector.collect(not args.no_processes)
        try:
            snapshot = engine.derive(previous, current)
        except ValueError as exc:
            print(f"deltamon: {exc}", file=sys.stderr)
            if args.interval == 0:
                return 1
            previous = current
            baseline.clear()
            continue

        snapshot["findings"] = rules.evaluate(snapshot)
        snapshot["anomalies"] = baseline.update(snapshot)
        if comparison_source is not None:
            snapshot["comparison"] = SnapshotStore.compare(comparison_source, snapshot)
        snapshot = retain_finite(snapshot)

        if args.snapshot:
            SnapshotStore.save(args.snapshot, snapshot)
        if csv_writer:
            csv_writer.write(snapshot)
        if jsonl_writer:
            jsonl_writer.write(snapshot)
        if args.json or args.json_pretty:
            print(json.dumps(snapshot, indent=2 if args.json_pretty else None, ensure_ascii=False, allow_nan=False), flush=True)
        else:
            print(renderer.render(snapshot), flush=True)
        completed += 1
        previous = current
        if args.interval == 0 or (args.count and completed >= args.count):
            break

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        # Downstream consumers such as head may close their pipe early.
        try:
            sys.stdout.close()
        except OSError:
            pass
        raise SystemExit(0)
    except (OSError, ValueError, UnicodeError) as exc:
        print(f"deltamon: {exc}", file=sys.stderr)
        raise SystemExit(1)
