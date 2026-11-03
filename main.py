#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import signal
import socket
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from fnmatch import fnmatch
from typing import Iterable, Optional


running = True


def signal_handler(_sig, _frame) -> None:
    global running
    running = False


@dataclass(slots=True)
class RawSnapshot:
    timestamp: float
    host: str
    load1: float
    load5: float
    load15: float
    mem_total_bytes: int
    mem_available_bytes: int
    swap_total_bytes: int
    swap_free_bytes: int
    pswpin_total: int
    pswpout_total: int
    cpu_idle_total: int
    cpu_total: int
    read_ios_total: int
    write_ios_total: int
    rx_bytes_total: int
    tx_bytes_total: int


@dataclass(slots=True)
class DerivedSnapshot:
    timestamp: float
    timestamp_iso: str
    host: str
    elapsed_s: float
    load1: float
    load5: float
    load15: float
    mem_total_bytes: int
    mem_available_bytes: int
    mem_used_bytes: int
    mem_used_pct: float
    swap_total_bytes: int
    swap_free_bytes: int
    swap_used_bytes: int
    swap_used_pct: float
    pswpin_total: int
    pswpout_total: int
    swapin_rate_per_s: float
    swapout_rate_per_s: float
    cpu_usage_pct: Optional[float]
    read_ios_total: int
    write_ios_total: int
    read_iops: float
    write_iops: float
    rx_bytes_total: int
    tx_bytes_total: int
    rx_rate_Bps: float
    tx_rate_Bps: float


class DeviceMatcher:
    def __init__(self, include: Optional[str], exclude: Optional[str]):
        self.include_patterns = self._parse_patterns(include)
        self.exclude_patterns = self._parse_patterns(exclude)

    @staticmethod
    def _parse_patterns(value: Optional[str]) -> list[str]:
        if not value:
            return []
        return [item.strip() for item in value.split(",") if item.strip()]

    def matches(self, name: str) -> bool:
        if self.include_patterns and not any(fnmatch(name, pat) for pat in self.include_patterns):
            return False
        if self.exclude_patterns and any(fnmatch(name, pat) for pat in self.exclude_patterns):
            return False
        return True


class ProcCollector:
    def __init__(
        self,
        disk_matcher: DeviceMatcher,
        net_matcher: DeviceMatcher,
        include_loopback: bool = False,
    ):
        self.disk_matcher = disk_matcher
        self.net_matcher = net_matcher
        self.include_loopback = include_loopback

    def read_load(self) -> tuple[float, float, float]:
        try:
            with open("/proc/loadavg", "r", encoding="utf-8") as f:
                parts = f.read().split()
            if len(parts) < 3:
                return 0.0, 0.0, 0.0
            return float(parts[0]), float(parts[1]), float(parts[2])
        except (FileNotFoundError, IndexError, ValueError, OSError):
            return 0.0, 0.0, 0.0

    def read_mem(self) -> tuple[int, int, int, int]:
        result: dict[str, int] = {}
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if ":" not in line:
                        continue
                    key, value = line.split(":", 1)
                    fields = value.strip().split()
                    if not fields:
                        continue
                    try:
                        result[key] = int(fields[0]) * 1024
                    except ValueError:
                        continue
        except (FileNotFoundError, OSError):
            pass

        return (
            result.get("MemTotal", 0),
            result.get("MemAvailable", 0),
            result.get("SwapTotal", 0),
            result.get("SwapFree", 0),
        )

    def read_vmstat(self) -> tuple[int, int]:
        pswpin = 0
        pswpout = 0
        try:
            with open("/proc/vmstat", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    key, value = parts[0], parts[1]
                    try:
                        parsed = int(value)
                    except ValueError:
                        continue
                    if key == "pswpin":
                        pswpin = parsed
                    elif key == "pswpout":
                        pswpout = parsed
        except (FileNotFoundError, OSError):
            pass
        return pswpin, pswpout

    def read_cpu(self) -> tuple[int, int]:
        try:
            with open("/proc/stat", "r", encoding="utf-8") as f:
                line = f.readline()
            parts = line.split()
            if not parts or parts[0] != "cpu":
                return 0, 0
            values = [int(x) for x in parts[1:]]
            if len(values) < 4:
                return 0, 0
            idle = values[3] + (values[4] if len(values) > 4 else 0)
            total = sum(values)
            return idle, total
        except (FileNotFoundError, ValueError, OSError, IndexError):
            return 0, 0

    def _default_disk_skip(self, dev: str) -> bool:
        return dev.startswith("loop") or dev.startswith("ram")

    def read_diskstats(self) -> tuple[int, int]:
        read_ios = 0
        write_ios = 0
        try:
            with open("/proc/diskstats", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 14:
                        continue
                    dev = parts[2]
                    if self._default_disk_skip(dev):
                        continue
                    if not self.disk_matcher.matches(dev):
                        continue
                    try:
                        read_ios += int(parts[3])
                        write_ios += int(parts[7])
                    except ValueError:
                        continue
        except (FileNotFoundError, OSError):
            pass
        return read_ios, write_ios

    def read_netdev(self) -> tuple[int, int]:
        rx = 0
        tx = 0
        try:
            with open("/proc/net/dev", "r", encoding="utf-8") as f:
                lines = f.readlines()[2:]
            for line in lines:
                if ":" not in line:
                    continue
                iface, data = line.split(":", 1)
                iface = iface.strip()
                if not self.include_loopback and iface == "lo":
                    continue
                if not self.net_matcher.matches(iface):
                    continue
                parts = data.split()
                if len(parts) < 16:
                    continue
                try:
                    rx += int(parts[0])
                    tx += int(parts[8])
                except ValueError:
                    continue
        except (FileNotFoundError, OSError, IndexError):
            pass
        return rx, tx

    def collect(self) -> RawSnapshot:
        load1, load5, load15 = self.read_load()
        mem_total, mem_available, swap_total, swap_free = self.read_mem()
        pswpin, pswpout = self.read_vmstat()
        cpu_idle, cpu_total = self.read_cpu()
        read_ios, write_ios = self.read_diskstats()
        rx_bytes, tx_bytes = self.read_netdev()

        return RawSnapshot(
            timestamp=time.time(),
            host=socket.gethostname(),
            load1=load1,
            load5=load5,
            load15=load15,
            mem_total_bytes=mem_total,
            mem_available_bytes=mem_available,
            swap_total_bytes=swap_total,
            swap_free_bytes=swap_free,
            pswpin_total=pswpin,
            pswpout_total=pswpout,
            cpu_idle_total=cpu_idle,
            cpu_total=cpu_total,
            read_ios_total=read_ios,
            write_ios_total=write_ios,
            rx_bytes_total=rx_bytes,
            tx_bytes_total=tx_bytes,
        )


class DeltaCalculator:
    def __init__(self, clamp_cpu: bool = True):
        self.clamp_cpu = clamp_cpu

    def _delta_rate(self, prev: int, curr: int, elapsed_s: float) -> float:
        if elapsed_s <= 0:
            return 0.0
        delta = curr - prev
        if delta < 0:
            return 0.0
        return delta / elapsed_s

    def _cpu_usage(self, prev: RawSnapshot, curr: RawSnapshot) -> Optional[float]:
        idle_delta = curr.cpu_idle_total - prev.cpu_idle_total
        total_delta = curr.cpu_total - prev.cpu_total
        if total_delta <= 0:
            return None
        usage = 100.0 * (1.0 - (idle_delta / total_delta))
        if self.clamp_cpu:
            if usage < 0.0:
                return 0.0
            if usage > 100.0:
                return 100.0
        return usage

    @staticmethod
    def _iso_timestamp(ts: float) -> str:
        return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone().isoformat(timespec="seconds")

    def derive(self, prev: Optional[RawSnapshot], curr: RawSnapshot) -> DerivedSnapshot:
        mem_used = max(curr.mem_total_bytes - curr.mem_available_bytes, 0)
        swap_used = max(curr.swap_total_bytes - curr.swap_free_bytes, 0)

        mem_used_pct = (mem_used / curr.mem_total_bytes * 100.0) if curr.mem_total_bytes > 0 else 0.0
        swap_used_pct = (swap_used / curr.swap_total_bytes * 100.0) if curr.swap_total_bytes > 0 else 0.0

        if prev is None:
            elapsed_s = 0.0
            swapin_rate = 0.0
            swapout_rate = 0.0
            read_iops = 0.0
            write_iops = 0.0
            rx_rate = 0.0
            tx_rate = 0.0
            cpu_usage = None
        else:
            elapsed_s = max(curr.timestamp - prev.timestamp, 0.0)
            swapin_rate = self._delta_rate(prev.pswpin_total, curr.pswpin_total, elapsed_s)
            swapout_rate = self._delta_rate(prev.pswpout_total, curr.pswpout_total, elapsed_s)
            read_iops = self._delta_rate(prev.read_ios_total, curr.read_ios_total, elapsed_s)
            write_iops = self._delta_rate(prev.write_ios_total, curr.write_ios_total, elapsed_s)
            rx_rate = self._delta_rate(prev.rx_bytes_total, curr.rx_bytes_total, elapsed_s)
            tx_rate = self._delta_rate(prev.tx_bytes_total, curr.tx_bytes_total, elapsed_s)
            cpu_usage = self._cpu_usage(prev, curr)

        return DerivedSnapshot(
            timestamp=curr.timestamp,
            timestamp_iso=self._iso_timestamp(curr.timestamp),
            host=curr.host,
            elapsed_s=elapsed_s,
            load1=curr.load1,
            load5=curr.load5,
            load15=curr.load15,
            mem_total_bytes=curr.mem_total_bytes,
            mem_available_bytes=curr.mem_available_bytes,
            mem_used_bytes=mem_used,
            mem_used_pct=mem_used_pct,
            swap_total_bytes=curr.swap_total_bytes,
            swap_free_bytes=curr.swap_free_bytes,
            swap_used_bytes=swap_used,
            swap_used_pct=swap_used_pct,
            pswpin_total=curr.pswpin_total,
            pswpout_total=curr.pswpout_total,
            swapin_rate_per_s=swapin_rate,
            swapout_rate_per_s=swapout_rate,
            cpu_usage_pct=cpu_usage,
            read_ios_total=curr.read_ios_total,
            write_ios_total=curr.write_ios_total,
            read_iops=read_iops,
            write_iops=write_iops,
            rx_bytes_total=curr.rx_bytes_total,
            tx_bytes_total=curr.tx_bytes_total,
            rx_rate_Bps=rx_rate,
            tx_rate_Bps=tx_rate,
        )


class Renderer:
    def __init__(self, width: Optional[int] = None, use_iso_time: bool = False):
        if width is None:
            width = shutil.get_terminal_size((120, 20)).columns
        self.width = max(width, 60)
        self.use_iso_time = use_iso_time

    def _top(self) -> str:
        return "┌" + "─" * (self.width - 2) + "┐"

    def _mid(self) -> str:
        return "├" + "─" * (self.width - 2) + "┤"

    def _bottom(self) -> str:
        return "└" + "─" * (self.width - 2) + "┘"

    def _line(self, text: str) -> str:
        inner = self.width - 4
        if len(text) > inner:
            text = text[:inner]
        return f"│ {text.ljust(inner)} │"

    def _fmt_bytes(self, value: int) -> str:
        units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
        v = float(value)
        idx = 0
        while v >= 1024.0 and idx < len(units) - 1:
            v /= 1024.0
            idx += 1
        return f"{v:.1f} {units[idx]}"

    def _fmt_rate(self, value: float) -> str:
        units = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s", "PiB/s"]
        v = float(value)
        idx = 0
        while v >= 1024.0 and idx < len(units) - 1:
            v /= 1024.0
            idx += 1
        return f"{v:.2f} {units[idx]}"

    def _fmt_ops(self, value: float) -> str:
        if value >= 1_000_000_000:
            return f"{value / 1_000_000_000:.2f} G/s"
        if value >= 1_000_000:
            return f"{value / 1_000_000:.2f} M/s"
        if value >= 1_000:
            return f"{value / 1_000:.2f} K/s"
        return f"{value:.2f} /s"

    def _timestamp_text(self, d: DerivedSnapshot) -> str:
        return d.timestamp_iso if self.use_iso_time else str(int(d.timestamp))

    def print_framed(self, d: DerivedSnapshot) -> None:
        cpu_text = f"{d.cpu_usage_pct:.2f}%" if d.cpu_usage_pct is not None else "N/A"

        print(self._top())
        print(self._line(f"PERF-CHECK DELTA  host={d.host}  ts={self._timestamp_text(d)}  elapsed={d.elapsed_s:.3f}s"))
        print(self._mid())
        print(self._line(f"CPU  usage={cpu_text}    LOAD  {d.load1:.2f}/{d.load5:.2f}/{d.load15:.2f}"))
        print(self._line(f"MEM  used={self._fmt_bytes(d.mem_used_bytes)} ({d.mem_used_pct:.1f}%)    available={self._fmt_bytes(d.mem_available_bytes)}    total={self._fmt_bytes(d.mem_total_bytes)}"))
        print(self._line(f"SWAP used={self._fmt_bytes(d.swap_used_bytes)} ({d.swap_used_pct:.1f}%)    free={self._fmt_bytes(d.swap_free_bytes)}    total={self._fmt_bytes(d.swap_total_bytes)}"))
        print(self._line(f"SWAP Δ in={self._fmt_ops(d.swapin_rate_per_s)}    out={self._fmt_ops(d.swapout_rate_per_s)}    totals={d.pswpin_total}/{d.pswpout_total}"))
        print(self._line(f"DISK Δ read={self._fmt_ops(d.read_iops)}    write={self._fmt_ops(d.write_iops)}    totals={d.read_ios_total}/{d.write_ios_total}"))
        print(self._line(f"NET  Δ rx={self._fmt_rate(d.rx_rate_Bps)}    tx={self._fmt_rate(d.tx_rate_Bps)}    totals={d.rx_bytes_total}/{d.tx_bytes_total}"))
        print(self._bottom())

    def print_line(self, d: DerivedSnapshot) -> None:
        cpu_text = f"{d.cpu_usage_pct:.2f}%" if d.cpu_usage_pct is not None else "N/A"
        print(
            f"{self._timestamp_text(d)} {d.host} "
            f"elapsed={d.elapsed_s:.3f}s "
            f"cpu={cpu_text} "
            f"load={d.load1:.2f}/{d.load5:.2f}/{d.load15:.2f} "
            f"mem_used={d.mem_used_pct:.1f}% "
            f"swap_used={d.swap_used_pct:.1f}% "
            f"swap_delta={d.swapin_rate_per_s:.2f}/{d.swapout_rate_per_s:.2f} "
            f"disk_delta={d.read_iops:.2f}/{d.write_iops:.2f} "
            f"net_delta={d.rx_rate_Bps:.2f}/{d.tx_rate_Bps:.2f}"
        )


class CsvExporter:
    HEADER = [
        "timestamp",
        "timestamp_iso",
        "host",
        "elapsed_s",
        "load1",
        "load5",
        "load15",
        "mem_total_bytes",
        "mem_available_bytes",
        "mem_used_bytes",
        "mem_used_pct",
        "swap_total_bytes",
        "swap_free_bytes",
        "swap_used_bytes",
        "swap_used_pct",
        "pswpin_total",
        "pswpout_total",
        "swapin_rate_per_s",
        "swapout_rate_per_s",
        "cpu_usage_pct",
        "read_ios_total",
        "write_ios_total",
        "read_iops",
        "write_iops",
        "rx_bytes_total",
        "tx_bytes_total",
        "rx_rate_Bps",
        "tx_rate_Bps",
    ]

    def __init__(self, path: str):
        self.path = path

    def ensure_header(self) -> None:
        needs_header = not os.path.exists(self.path) or os.path.getsize(self.path) == 0
        if not needs_header:
            return
        with open(self.path, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(self.HEADER)

    def append(self, d: DerivedSnapshot) -> None:
        with open(self.path, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                f"{d.timestamp:.6f}",
                d.timestamp_iso,
                d.host,
                f"{d.elapsed_s:.6f}",
                f"{d.load1:.6f}",
                f"{d.load5:.6f}",
                f"{d.load15:.6f}",
                d.mem_total_bytes,
                d.mem_available_bytes,
                d.mem_used_bytes,
                f"{d.mem_used_pct:.6f}",
                d.swap_total_bytes,
                d.swap_free_bytes,
                d.swap_used_bytes,
                f"{d.swap_used_pct:.6f}",
                d.pswpin_total,
                d.pswpout_total,
                f"{d.swapin_rate_per_s:.6f}",
                f"{d.swapout_rate_per_s:.6f}",
                "" if d.cpu_usage_pct is None else f"{d.cpu_usage_pct:.6f}",
                d.read_ios_total,
                d.write_ios_total,
                f"{d.read_iops:.6f}",
                f"{d.write_iops:.6f}",
                d.rx_bytes_total,
                d.tx_bytes_total,
                f"{d.rx_rate_Bps:.6f}",
                f"{d.tx_rate_Bps:.6f}",
            ])


def sleep_interruptible(seconds: float) -> None:
    end = time.monotonic() + max(seconds, 0.0)
    while running:
        remaining = end - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(remaining, 0.2))


def positive_float(value: str) -> float:
    parsed = float(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("value must be non-negative")
    return parsed


def non_negative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("value must be non-negative")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Linux perf delta checker")
    parser.add_argument("-i", "--interval", type=positive_float, default=0.0)
    parser.add_argument("-c", "--count", type=non_negative_int, default=0)
    parser.add_argument("--csv", type=str, default=None)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--json-pretty", action="store_true")
    parser.add_argument("--framed", action="store_true")
    parser.add_argument("--warmup", type=positive_float, default=0.25)
    parser.add_argument("--width", type=int, default=None)
    parser.add_argument("--iso-time", action="store_true")
    parser.add_argument("--include-disk", type=str, default=None)
    parser.add_argument("--exclude-disk", type=str, default="loop*,ram*")
    parser.add_argument("--include-iface", type=str, default=None)
    parser.add_argument("--exclude-iface", type=str, default=None)
    parser.add_argument("--include-loopback", action="store_true")
    parser.add_argument("--no-cpu-clamp", action="store_true")
    return parser


def emit_snapshot(
    derived: DerivedSnapshot,
    *,
    use_json: bool,
    json_pretty: bool,
    renderer: Renderer,
    exporter: Optional[CsvExporter],
) -> None:
    if use_json:
        if json_pretty:
            print(json.dumps(asdict(derived), ensure_ascii=False, indent=2))
        else:
            print(json.dumps(asdict(derived), ensure_ascii=False))
    elif renderer is not None:
        if renderer.use_iso_time and False:
            pass
        if args_framed(renderer):
            renderer.print_framed(derived)
        else:
            renderer.print_line(derived)

    if exporter:
        exporter.append(derived)


def args_framed(renderer: Renderer) -> bool:
    return getattr(renderer, "_framed", False)


def attach_framed(renderer: Renderer, framed: bool) -> Renderer:
    setattr(renderer, "_framed", framed)
    return renderer


def main() -> None:
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    parser = build_parser()
    args = parser.parse_args()

    disk_matcher = DeviceMatcher(args.include_disk, args.exclude_disk)
    net_matcher = DeviceMatcher(args.include_iface, args.exclude_iface)

    collector = ProcCollector(
        disk_matcher=disk_matcher,
        net_matcher=net_matcher,
        include_loopback=args.include_loopback,
    )
    calculator = DeltaCalculator(clamp_cpu=not args.no_cpu_clamp)
    renderer = attach_framed(Renderer(width=args.width, use_iso_time=args.iso_time), args.framed)

    exporter = None
    if args.csv:
        exporter = CsvExporter(args.csv)
        exporter.ensure_header()

    prev = collector.collect()

    if args.interval <= 0:
        if args.warmup > 0:
            sleep_interruptible(args.warmup)
        if not running:
            return
        curr = collector.collect()
        derived = calculator.derive(prev, curr)
        emit_snapshot(
            derived,
            use_json=args.json or args.json_pretty,
            json_pretty=args.json_pretty,
            renderer=renderer,
            exporter=exporter,
        )
        return

    iteration = 0

    while running:
        sleep_interruptible(args.interval)
        if not running:
            break

        curr = collector.collect()
        derived = calculator.derive(prev, curr)

        emit_snapshot(
            derived,
            use_json=args.json or args.json_pretty,
            json_pretty=args.json_pretty,
            renderer=renderer,
            exporter=exporter,
        )

        prev = curr
        iteration += 1

        if args.count > 0 and iteration >= args.count:
            break



import collections
import math
import pathlib
import platform
import statistics
import threading
import gzip
import tempfile
import hashlib
import re

VERSION = "2.0.0"


@dataclass(slots=True)
class CounterSample:
    wall: float
    mono: float
    boot_id: str
    host: str
    cpu: dict
    disks: dict
    network: dict
    memory: dict
    vmstat: dict
    pressure: dict
    processes: dict
    system: dict
    errors: list


class LinuxReader:
    def __init__(self, root="/proc", sysroot="/sys", disk_matcher=None, net_matcher=None, include_loopback=False, max_processes=20000):
        self.root = pathlib.Path(root)
        self.sysroot = pathlib.Path(sysroot)
        self.disk_matcher = disk_matcher or DeviceMatcher(None, "loop*,ram*")
        self.net_matcher = net_matcher or DeviceMatcher(None, None)
        self.include_loopback = include_loopback
        self.max_processes = max_processes
        self.errors = []

    def read(self, path, limit=4194304):
        try:
            with open(path, "rb") as f:
                data = f.read(limit + 1)
            if len(data) > limit:
                raise ValueError("file exceeds read limit")
            return data.decode("utf-8", "replace")
        except (OSError, ValueError) as exc:
            self.errors.append(f"{path}: {exc}")
            return ""

    def proc(self, name, limit=4194304):
        return self.read(self.root / name, limit)

    def pairs(self, content, separator=None, multiplier=1):
        out = {}
        for line in content.splitlines():
            if separator is not None:
                if separator not in line:
                    continue
                key, value = line.split(separator, 1)
                parts = value.strip().split()
            else:
                parts = line.split()
                if len(parts) < 2:
                    continue
                key, parts = parts[0], parts[1:]
            try:
                out[key.strip()] = int(parts[0]) * multiplier
            except (IndexError, ValueError):
                continue
        return out

    def cpu_stats(self):
        result = {}
        for line in self.proc("stat").splitlines():
            fields = line.split()
            if not fields or not re.fullmatch(r"cpu\d*", fields[0]):
                continue
            try:
                values = [int(x) for x in fields[1:]]
            except ValueError:
                continue
            if len(values) < 4:
                continue
            values += [0] * max(0, 10 - len(values))
            user, nice, system, idle, iowait, irq, softirq, steal, guest, guest_nice = values[:10]
            result[fields[0]] = {"user": user, "nice": nice, "system": system, "idle": idle, "iowait": iowait, "irq": irq, "softirq": softirq, "steal": steal, "guest": guest, "guest_nice": guest_nice, "total": sum(values[:8]), "idle_all": idle + iowait}
        return result

    def disk_stats(self):
        result = {}
        for line in self.proc("diskstats").splitlines():
            f = line.split()
            if len(f) < 14:
                continue
            name = f[2]
            if not self.disk_matcher.matches(name):
                continue
            if name.startswith(("loop", "ram")) and not self.disk_matcher.include_patterns:
                continue
            try:
                v = [int(x) for x in f[3:]]
            except ValueError:
                continue
            partition = (self.sysroot / "class" / "block" / name / "partition").exists()
            if partition and not self.disk_matcher.include_patterns:
                continue
            result[name] = {"reads": v[0], "reads_merged": v[1], "sectors_read": v[2], "read_ms": v[3], "writes": v[4], "writes_merged": v[5], "sectors_written": v[6], "write_ms": v[7], "inflight": v[8], "io_ms": v[9], "weighted_ms": v[10], "discards": v[11] if len(v) > 11 else 0, "discard_sectors": v[13] if len(v) > 13 else 0, "partition": partition}
        return result

    def network_stats(self):
        result = {}
        for line in self.proc("net/dev").splitlines()[2:]:
            if ":" not in line:
                continue
            name, data = line.rsplit(":", 1)
            name = name.strip()
            if name == "lo" and not self.include_loopback:
                continue
            if not self.net_matcher.matches(name):
                continue
            try:
                v = [int(x) for x in data.split()]
            except ValueError:
                continue
            if len(v) < 16:
                continue
            result[name] = dict(zip(("rx_bytes", "rx_packets", "rx_errors", "rx_drops", "rx_fifo", "rx_frame", "rx_compressed", "rx_multicast", "tx_bytes", "tx_packets", "tx_errors", "tx_drops", "tx_fifo", "tx_collisions", "tx_carrier", "tx_compressed"), v[:16]))
        return result

    def psi(self):
        result = {}
        for resource in ("cpu", "memory", "io"):
            groups = {}
            for line in self.proc("pressure/" + resource, 4096).splitlines():
                parts = line.split()
                if not parts:
                    continue
                values = {}
                for item in parts[1:]:
                    if "=" not in item:
                        continue
                    key, value = item.split("=", 1)
                    try:
                        values[key] = float(value) if key != "total" else int(value)
                    except ValueError:
                        pass
                groups[parts[0]] = values
            result[resource] = groups
        return result

    def process_stats(self):
        result = {}
        proc_entries = []
        try:
            proc_entries = [p for p in self.root.iterdir() if p.name.isdigit()]
        except OSError as exc:
            self.errors.append(str(exc))
        for entry in proc_entries[:self.max_processes]:
            content = self.read(entry / "stat", 32768)
            end = content.rfind(")")
            if end < 0:
                continue
            try:
                pid = int(entry.name)
                name = content[content.index("(") + 1:end]
                fields = content[end + 2:].split()
                state = fields[0]
                ppid = int(fields[1])
                utime = int(fields[11])
                stime = int(fields[12])
                threads = int(fields[17])
                starttime = int(fields[19])
                rss = int(fields[21]) * os.sysconf("SC_PAGE_SIZE")
            except (ValueError, IndexError, OSError):
                continue
            read_bytes = write_bytes = 0
            io_text = self.read(entry / "io", 4096)
            io = self.pairs(io_text, ":")
            read_bytes = io.get("read_bytes", 0)
            write_bytes = io.get("write_bytes", 0)
            result[str(pid)] = {"pid": pid, "name": name, "state": state, "ppid": ppid, "utime": utime, "stime": stime, "starttime": starttime, "threads": threads, "rss": rss, "read_bytes": read_bytes, "write_bytes": write_bytes}
        return result

    def system_stats(self):
        load = self.proc("loadavg", 256).split()
        uptime = self.proc("uptime", 256).split()
        stat = self.pairs(self.proc("stat"))
        try:
            load_values = [float(x) for x in load[:3]]
        except ValueError:
            load_values = [0.0, 0.0, 0.0]
        while len(load_values) < 3:
            load_values.append(0.0)
        return {"load": load_values, "uptime": float(uptime[0]) if uptime else 0.0, "context_switches": stat.get("ctxt", 0), "forks": stat.get("processes", 0), "running": stat.get("procs_running", 0), "blocked": stat.get("procs_blocked", 0), "cpu_count": os.cpu_count() or 1, "kernel": platform.release()}

    def collect(self, with_processes=True):
        self.errors = []
        mono = time.monotonic()
        wall = time.time()
        boot = self.proc("sys/kernel/random/boot_id", 256).strip()
        cpu = self.cpu_stats()
        disks = self.disk_stats()
        network = self.network_stats()
        memory = self.pairs(self.proc("meminfo"), ":", 1024)
        vmstat = self.pairs(self.proc("vmstat"))
        pressure = self.psi()
        processes = self.process_stats() if with_processes else {}
        system = self.system_stats()
        return CounterSample(wall, mono, boot, socket.gethostname(), cpu, disks, network, memory, vmstat, pressure, processes, system, list(self.errors))


class DeltaEngine:
    def __init__(self, top=10, clamp=True):
        self.top = top
        self.clamp = clamp

    @staticmethod
    def difference(a, b):
        if a is None or b is None:
            return None
        if b < a:
            return None
        return b - a

    def rate(self, a, b, elapsed):
        delta = self.difference(a, b)
        return None if delta is None or elapsed <= 0 else delta / elapsed

    def cpu(self, before, after):
        result = {}
        for name, b in after.items():
            a = before.get(name)
            if a is None:
                continue
            total = self.difference(a["total"], b["total"])
            idle = self.difference(a["idle_all"], b["idle_all"])
            if total is None or idle is None or total <= 0:
                continue
            usage = (total - idle) * 100.0 / total
            result[name] = {"usage_pct": min(100.0, max(0.0, usage)) if self.clamp else usage, "iowait_pct": self.difference(a["iowait"], b["iowait"]) * 100.0 / total if b["iowait"] >= a["iowait"] else None, "steal_pct": self.difference(a["steal"], b["steal"]) * 100.0 / total if b["steal"] >= a["steal"] else None, "user_pct": self.difference(a["user"], b["user"]) * 100.0 / total if b["user"] >= a["user"] else None, "system_pct": self.difference(a["system"], b["system"]) * 100.0 / total if b["system"] >= a["system"] else None}
        return result

    def disks(self, before, after, elapsed):
        result = {}
        for name, b in after.items():
            a = before.get(name)
            if a is None:
                continue
            rates = {k: self.rate(a.get(k), b.get(k), elapsed) for k in ("reads", "writes", "sectors_read", "sectors_written", "read_ms", "write_ms", "io_ms", "weighted_ms", "discards")}
            rr = rates["reads"]
            wr = rates["writes"]
            r_ms = rates["read_ms"]
            w_ms = rates["write_ms"]
            result[name] = {"read_iops": rr, "write_iops": wr, "read_Bps": rates["sectors_read"] * 512 if rates["sectors_read"] is not None else None, "write_Bps": rates["sectors_written"] * 512 if rates["sectors_written"] is not None else None, "read_latency_ms": r_ms / rr if rr else None, "write_latency_ms": w_ms / wr if wr else None, "util_pct": min(100.0, rates["io_ms"] / 10.0) if rates["io_ms"] is not None else None, "queue_depth": rates["weighted_ms"] / 1000.0 if rates["weighted_ms"] is not None else None, "inflight": b["inflight"], "discards_per_s": rates["discards"]}
        return result

    def network(self, before, after, elapsed):
        result = {}
        for name, b in after.items():
            a = before.get(name)
            if a is None:
                continue
            result[name] = {k + "_per_s": self.rate(a.get(k), b.get(k), elapsed) for k in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_drops", "tx_drops")}
        return result

    def psi(self, before, after, elapsed):
        result = {}
        for resource, groups in after.items():
            out = {}
            for kind, data in groups.items():
                prior = before.get(resource, {}).get(kind, {})
                total = self.difference(prior.get("total"), data.get("total"))
                out[kind] = {"avg10": data.get("avg10"), "avg60": data.get("avg60"), "avg300": data.get("avg300"), "stall_pct_interval": min(100.0, total / (elapsed * 10000)) if total is not None and elapsed > 0 else None}
            result[resource] = out
        return result

    def processes(self, before, after, elapsed, cpu_count):
        ticks = os.sysconf("SC_CLK_TCK")
        results = []
        started = []
        exited = []
        for pid, b in after.items():
            a = before.get(pid)
            if a is None or a["starttime"] != b["starttime"]:
                started.append({"pid": b["pid"], "name": b["name"]})
                continue
            ticks_delta = self.difference(a["utime"] + a["stime"], b["utime"] + b["stime"])
            cpu = 100.0 * ticks_delta / (ticks * elapsed) if ticks_delta is not None and elapsed > 0 else None
            results.append({"pid": b["pid"], "name": b["name"], "state": b["state"], "threads": b["threads"], "rss_bytes": b["rss"], "rss_delta_bytes": b["rss"] - a["rss"], "cpu_pct_one_core": cpu, "cpu_pct_host": cpu / max(cpu_count, 1) if cpu is not None else None, "read_Bps": self.rate(a["read_bytes"], b["read_bytes"], elapsed), "write_Bps": self.rate(a["write_bytes"], b["write_bytes"], elapsed)})
        for pid, a in before.items():
            if pid not in after:
                exited.append({"pid": a["pid"], "name": a["name"]})
        results.sort(key=lambda x: (-(x["cpu_pct_one_core"] or 0), -x["rss_bytes"], x["pid"]))
        return {"top_cpu": results[:self.top], "top_memory": sorted(results, key=lambda x: -x["rss_bytes"])[:self.top], "top_io": sorted(results, key=lambda x: -((x["read_Bps"] or 0) + (x["write_Bps"] or 0)))[:self.top], "started": started[:self.top], "exited": exited[:self.top], "tracked": len(results), "new_count": len(started), "exited_count": len(exited)}

    def derive(self, before, after):
        elapsed = after.mono - before.mono
        if before.boot_id and after.boot_id and before.boot_id != after.boot_id:
            raise ValueError("system reboot detected; counter continuity invalid")
        if elapsed <= 0:
            raise ValueError("non-positive monotonic interval")
        mem = after.memory
        total = mem.get("MemTotal", 0)
        available = mem.get("MemAvailable", 0)
        swap_total = mem.get("SwapTotal", 0)
        swap_free = mem.get("SwapFree", 0)
        vmkeys = ("pswpin", "pswpout", "pgfault", "pgmajfault", "pgscan_kswapd", "pgscan_direct", "pgsteal_kswapd", "pgsteal_direct", "oom_kill", "allocstall", "nr_dirty", "nr_writeback")
        vm = {k: {"value": after.vmstat.get(k), "rate": self.rate(before.vmstat.get(k), after.vmstat.get(k), elapsed)} for k in vmkeys if k in after.vmstat}
        cpu = self.cpu(before.cpu, after.cpu)
        disks = self.disks(before.disks, after.disks, elapsed)
        network = self.network(before.network, after.network, elapsed)
        process = self.processes(before.processes, after.processes, elapsed, after.system["cpu_count"]) if before.processes and after.processes else {}
        sysrates = {k + "_per_s": self.rate(before.system.get(k), after.system.get(k), elapsed) for k in ("context_switches", "forks")}
        return {"schema": "deltamon.snapshot.v2", "version": VERSION, "timestamp": after.wall, "timestamp_iso": datetime.fromtimestamp(after.wall, timezone.utc).isoformat(), "host": after.host, "kernel": after.system["kernel"], "boot_id": after.boot_id, "elapsed_s": elapsed, "load": after.system["load"], "running_tasks": after.system["running"], "blocked_tasks": after.system["blocked"], "cpu_count": after.system["cpu_count"], "cpu": cpu, "memory": {"total_bytes": total, "available_bytes": available, "used_bytes": max(0, total - available), "used_pct": (total - available) * 100 / total if total else None, "swap_total_bytes": swap_total, "swap_used_bytes": max(0, swap_total - swap_free), "swap_used_pct": (swap_total - swap_free) * 100 / swap_total if swap_total else None, "dirty_bytes": mem.get("Dirty"), "writeback_bytes": mem.get("Writeback"), "slab_bytes": mem.get("Slab"), "reclaimable_bytes": mem.get("SReclaimable"), "commit_bytes": mem.get("Committed_AS")}, "vmstat": vm, "pressure": self.psi(before.pressure, after.pressure, elapsed), "disks": disks, "network": network, "processes": process, "system_rates": sysrates, "collector_errors": after.errors, "device_changes": {"disks_added": sorted(set(after.disks) - set(before.disks)), "disks_removed": sorted(set(before.disks) - set(after.disks)), "interfaces_added": sorted(set(after.network) - set(before.network)), "interfaces_removed": sorted(set(before.network) - set(after.network))}}


class BaselineTracker:
    def __init__(self, window=30, min_samples=6, zscore=3.0):
        self.window = window
        self.min_samples = min_samples
        self.zscore = zscore
        self.series = collections.defaultdict(lambda: collections.deque(maxlen=window))

    def flatten(self, snapshot):
        values = {}
        cpu = snapshot.get("cpu", {}).get("cpu", {})
        for key in ("usage_pct", "iowait_pct", "steal_pct"):
            if cpu.get(key) is not None:
                values["cpu." + key] = cpu[key]
        for key in ("used_pct", "swap_used_pct"):
            v = snapshot.get("memory", {}).get(key)
            if v is not None:
                values["memory." + key] = v
        for kind in ("cpu", "memory", "io"):
            for group in ("some", "full"):
                v = snapshot.get("pressure", {}).get(kind, {}).get(group, {}).get("stall_pct_interval")
                if v is not None:
                    values[f"pressure.{kind}.{group}"] = v
        for name, disk in snapshot.get("disks", {}).items():
            for key in ("read_iops", "write_iops", "read_latency_ms", "write_latency_ms", "util_pct"):
                if disk.get(key) is not None:
                    values[f"disk.{name}.{key}"] = disk[key]
        for name, iface in snapshot.get("network", {}).items():
            for key in ("rx_bytes_per_s", "tx_bytes_per_s", "rx_errors_per_s", "tx_errors_per_s", "rx_drops_per_s", "tx_drops_per_s"):
                if iface.get(key) is not None:
                    values[f"network.{name}.{key}"] = iface[key]
        for key in ("pgmajfault", "oom_kill", "pswpin", "pswpout"):
            v = snapshot.get("vmstat", {}).get(key, {}).get("rate")
            if v is not None:
                values["vmstat." + key] = v
        return values

    def update(self, snapshot):
        metrics = self.flatten(snapshot)
        anomalies = []
        for key, value in metrics.items():
            if not math.isfinite(value):
                continue
            history = self.series[key]
            if len(history) >= self.min_samples:
                mean = statistics.fmean(history)
                stdev = statistics.stdev(history) if len(history) > 1 else 0
                delta = value - mean
                z = delta / stdev if stdev > 1e-12 else (float("inf") if delta > 0 else 0)
                if delta > 0 and z >= self.zscore and value > mean * 1.5 and delta > 0.01:
                    anomalies.append({"metric": key, "value": value, "baseline": mean, "zscore": z if math.isfinite(z) else None, "samples": len(history), "severity": "critical" if z >= self.zscore * 2 else "warning"})
            history.append(value)
        return sorted(anomalies, key=lambda x: (x["severity"] != "critical", x["metric"]))


class RuleEvaluator:
    def __init__(self, cpu_warn=85, memory_warn=90, io_warn=85, psi_warn=15):
        self.cpu_warn = cpu_warn
        self.memory_warn = memory_warn
        self.io_warn = io_warn
        self.psi_warn = psi_warn

    def evaluate(self, snap):
        findings = []
        def add(severity, code, subject, value, message):
            findings.append({"severity": severity, "code": code, "subject": subject, "value": value, "message": message})
        cpu = snap.get("cpu", {}).get("cpu", {})
        if (cpu.get("usage_pct") or 0) >= self.cpu_warn:
            add("warning", "CPU_SATURATION", "cpu", cpu["usage_pct"], "aggregate CPU utilization elevated")
        if (cpu.get("iowait_pct") or 0) >= 20:
            add("warning", "CPU_IOWAIT", "cpu", cpu["iowait_pct"], "CPU I/O wait elevated")
        if (cpu.get("steal_pct") or 0) >= 10:
            add("warning", "CPU_STEAL", "cpu", cpu["steal_pct"], "virtual CPU steal time elevated")
        mem = snap.get("memory", {})
        if (mem.get("used_pct") or 0) >= self.memory_warn:
            add("warning", "MEMORY_PRESSURE", "memory", mem["used_pct"], "memory usage above configured threshold")
        if (mem.get("swap_used_pct") or 0) >= 90:
            add("warning", "SWAP_CAPACITY", "swap", mem["swap_used_pct"], "swap space almost exhausted")
        for name, disk in snap.get("disks", {}).items():
            if (disk.get("util_pct") or 0) >= self.io_warn:
                add("warning", "DISK_BUSY", name, disk["util_pct"], "disk busy time elevated")
            if (disk.get("read_latency_ms") or 0) >= 100:
                add("warning", "DISK_READ_LATENCY", name, disk["read_latency_ms"], "disk read latency elevated")
            if (disk.get("write_latency_ms") or 0) >= 100:
                add("warning", "DISK_WRITE_LATENCY", name, disk["write_latency_ms"], "disk write latency elevated")
        for name, iface in snap.get("network", {}).items():
            for key in ("rx_errors_per_s", "tx_errors_per_s", "rx_drops_per_s", "tx_drops_per_s"):
                if (iface.get(key) or 0) >= 1:
                    add("warning", "NET_" + key.upper(), name, iface[key], "network error or drop counter increasing")
        for kind in ("cpu", "memory", "io"):
            v = snap.get("pressure", {}).get(kind, {}).get("some", {}).get("stall_pct_interval")
            if v is not None and v >= self.psi_warn:
                add("warning", "PSI_STALL", kind, v, "resource stall pressure elevated")
        oom = snap.get("vmstat", {}).get("oom_kill", {}).get("rate")
        if oom is not None and oom > 0:
            add("critical", "OOM_KILL", "memory", oom, "out-of-memory kills observed")
        if snap.get("collector_errors"):
            add("info", "COLLECTION_ERRORS", "collector", len(snap["collector_errors"]), "some kernel data could not be read")
        for key, items in snap.get("device_changes", {}).items():
            if items:
                add("info", "DEVICE_CHANGE", key, len(items), ", ".join(items[:5]))
        return findings


class CosmosRenderer:
    COLORS = {"reset": "\033[0m", "purple": "\033[38;5;141m", "violet": "\033[38;5;99m", "cyan": "\033[38;5;81m", "blue": "\033[38;5;75m", "green": "\033[38;5;120m", "amber": "\033[38;5;221m", "red": "\033[38;5;203m", "dim": "\033[38;5;245m", "white": "\033[38;5;255m"}

    def __init__(self, theme="cosmos", color="auto", width=110, top=8):
        self.enabled = theme == "cosmos" and (color == "always" or (color == "auto" and sys.stdout.isatty() and not os.environ.get("NO_COLOR")))
        self.width = max(70, min(width, 180))
        self.top = top

    def c(self, value, shade):
        if not self.enabled:
            return str(value)
        return self.COLORS.get(shade, "") + str(value) + self.COLORS["reset"]

    def line(self, title, content, shade="cyan"):
        return self.c(f"{title:<15}", shade) + " " + str(content)

    @staticmethod
    def number(value, digits=2):
        return "n/a" if value is None else f"{value:,.{digits}f}"

    @staticmethod
    def human(value):
        if value is None:
            return "n/a"
        suffix = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
        n = float(value)
        i = 0
        while abs(n) >= 1024 and i < len(suffix) - 1:
            n /= 1024
            i += 1
        return f"{n:.2f} {suffix[i]}"

    def render(self, snap):
        width = self.width
        border = "─" * min(width, 120)
        out = [self.c(border, "violet"), self.c(f"DELTAMON {VERSION}  COSMOS PERFORMANCE FORENSICS", "purple"), self.c(f"{snap['host']}  {snap['timestamp_iso']}  interval {snap['elapsed_s']:.3f}s", "dim"), self.c(border, "violet")]
        cpu = snap.get("cpu", {}).get("cpu", {})
        out.append(self.line("CPU", f"usage {self.number(cpu.get('usage_pct'))}%  iowait {self.number(cpu.get('iowait_pct'))}%  steal {self.number(cpu.get('steal_pct'))}%  load {' / '.join(self.number(x) for x in snap['load'])}", "purple"))
        mem = snap["memory"]
        out.append(self.line("MEMORY", f"{self.human(mem['used_bytes'])} / {self.human(mem['total_bytes'])}  {self.number(mem['used_pct'])}%  swap {self.number(mem['swap_used_pct'])}%", "cyan"))
        for name, data in sorted(snap.get("pressure", {}).items()):
            p = data.get("some", {})
            out.append(self.line("PSI " + name.upper(), f"avg10 {self.number(p.get('avg10'))}%  interval stall {self.number(p.get('stall_pct_interval'))}%", "blue"))
        if snap.get("disks"):
            out.append(self.c("DISK I/O", "purple"))
            for name, data in list(sorted(snap["disks"].items()))[:self.top]:
                out.append(self.line(name, f"R {self.number(data.get('read_iops'))} IOPS {self.human(data.get('read_Bps'))}/s  W {self.number(data.get('write_iops'))} IOPS {self.human(data.get('write_Bps'))}/s  busy {self.number(data.get('util_pct'))}%", "cyan"))
        if snap.get("network"):
            out.append(self.c("NETWORK", "purple"))
            for name, data in list(sorted(snap["network"].items()))[:self.top]:
                out.append(self.line(name, f"RX {self.human(data.get('rx_bytes_per_s'))}/s  TX {self.human(data.get('tx_bytes_per_s'))}/s  drops {self.number(data.get('rx_drops_per_s'))}/{self.number(data.get('tx_drops_per_s'))}", "green"))
        proc = snap.get("processes", {})
        if proc.get("top_cpu"):
            out.append(self.c("TOP PROCESSES", "purple"))
            for p in proc["top_cpu"][:self.top]:
                out.append(self.line(str(p["pid"]), f"{p['name'][:24]:<24} CPU {self.number(p['cpu_pct_one_core'])}%  RSS {self.human(p['rss_bytes'])}", "blue"))
        if snap.get("findings"):
            out.append(self.c("FINDINGS", "amber"))
            for finding in snap["findings"][:20]:
                shade = "red" if finding["severity"] == "critical" else "amber" if finding["severity"] == "warning" else "dim"
                out.append(self.c(f"  {finding['severity'].upper():<8} {finding['code']:<22} {finding['subject']}: {finding['message']}", shade))
        if snap.get("anomalies"):
            out.append(self.c("BASELINE ANOMALIES", "amber"))
            for a in snap["anomalies"][:20]:
                out.append(self.c(f"  {a['severity']:<8} {a['metric']}: {self.number(a['value'])} (baseline {self.number(a['baseline'])})", "amber"))
        out.append(self.c(border, "violet"))
        return "\n".join(out)


class SnapshotStore:
    @staticmethod
    def save(path, data):
        dest = pathlib.Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".deltamon-", dir=str(dest.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, allow_nan=False)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, dest)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    @staticmethod
    def load(path, max_bytes=64 * 1024 * 1024):
        p = pathlib.Path(path)
        if p.stat().st_size > max_bytes:
            raise ValueError("snapshot exceeds size limit")
        with p.open("r", encoding="utf-8") as f:
            result = json.load(f)
        if not isinstance(result, dict) or result.get("schema") != "deltamon.snapshot.v2":
            raise ValueError("incompatible DeltaMon snapshot")
        return result

    @staticmethod
    def compare(old, new):
        metrics = BaselineTracker().flatten
        before = metrics(old)
        after = metrics(new)
        changes = []
        for key in sorted(set(before) | set(after)):
            a = before.get(key)
            b = after.get(key)
            if a is None or b is None:
                continue
            delta = b - a
            if abs(delta) > 1e-9:
                changes.append({"metric": key, "before": a, "after": b, "delta": delta, "percent": 100 * delta / abs(a) if a else None})
        changes.sort(key=lambda x: -abs(x["delta"]))
        return {"old_timestamp": old.get("timestamp_iso"), "new_timestamp": new.get("timestamp_iso"), "changed": bool(changes), "metric_changes": changes[:200], "new_disks": sorted(set(new.get("disks", {})) - set(old.get("disks", {}))), "removed_disks": sorted(set(old.get("disks", {})) - set(new.get("disks", {}))), "new_interfaces": sorted(set(new.get("network", {})) - set(old.get("network", {}))), "removed_interfaces": sorted(set(old.get("network", {})) - set(new.get("network", {})))}


class JsonlWriter:
    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, item):
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(item, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n")


class V2CsvWriter:
    COLUMNS = ("timestamp_iso", "host", "elapsed_s", "cpu_pct", "cpu_iowait_pct", "memory_used_pct", "swap_used_pct", "load1", "read_iops", "write_iops", "rx_Bps", "tx_Bps", "findings", "anomalies")

    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.header = not self.path.exists() or self.path.stat().st_size == 0

    def write(self, snap):
        cpu = snap.get("cpu", {}).get("cpu", {})
        disks = snap.get("disks", {}).values()
        network = snap.get("network", {}).values()
        def total(items, key):
            return sum(x.get(key) or 0 for x in items)
        row = (snap["timestamp_iso"], snap["host"], snap["elapsed_s"], cpu.get("usage_pct"), cpu.get("iowait_pct"), snap["memory"]["used_pct"], snap["memory"]["swap_used_pct"], snap["load"][0], total(disks, "read_iops"), total(disks, "write_iops"), total(network, "rx_bytes_per_s"), total(network, "tx_bytes_per_s"), len(snap.get("findings", [])), len(snap.get("anomalies", [])))
        with self.path.open("a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if self.header:
                writer.writerow(self.COLUMNS)
                self.header = False
            writer.writerow(row)


def v2_parser():
    parser = argparse.ArgumentParser(prog="deltamon", description="Linux differential performance and forensic analyzer")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("-i", "--interval", type=float, default=0.0)
    parser.add_argument("-c", "--count", type=int, default=0)
    parser.add_argument("--warmup", type=float, default=0.5)
    parser.add_argument("--top", type=int, default=8)
    parser.add_argument("--width", type=int, default=110)
    parser.add_argument("--include-disk")
    parser.add_argument("--exclude-disk", default="loop*,ram*")
    parser.add_argument("--include-iface")
    parser.add_argument("--exclude-iface")
    parser.add_argument("--include-loopback", action="store_true")
    parser.add_argument("--no-processes", action="store_true")
    parser.add_argument("--max-processes", type=int, default=20000)
    parser.add_argument("--proc-root", default="/proc")
    parser.add_argument("--sys-root", default="/sys")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--json-pretty", action="store_true")
    parser.add_argument("--csv")
    parser.add_argument("--jsonl")
    parser.add_argument("--snapshot")
    parser.add_argument("--compare-snapshot")
    parser.add_argument("--theme", choices=("cosmos", "plain"), default="cosmos")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    parser.add_argument("--baseline-window", type=int, default=30)
    parser.add_argument("--min-samples", type=int, default=6)
    parser.add_argument("--zscore", type=float, default=3.0)
    parser.add_argument("--cpu-warn", type=float, default=85.0)
    parser.add_argument("--memory-warn", type=float, default=90.0)
    parser.add_argument("--disk-warn", type=float, default=85.0)
    parser.add_argument("--psi-warn", type=float, default=15.0)
    parser.add_argument("--legacy", action="store_true")
    return parser


def v2_main(argv=None):
    global running
    running = True
    args = v2_parser().parse_args(argv)
    if args.legacy:
        if argv is None:
            argv = sys.argv[1:]
        sys.argv = [sys.argv[0]] + [x for x in argv if x != "--legacy"]
        return main()
    if not all((math.isfinite(x) and x >= 0) for x in (args.interval, args.warmup, args.cpu_warn, args.memory_warn, args.disk_warn, args.psi_warn)):
        raise ValueError("invalid negative or nonfinite numeric argument")
    if args.count < 0 or args.top < 1 or args.max_processes < 1 or args.baseline_window < 2 or args.min_samples < 2 or args.min_samples > args.baseline_window or not math.isfinite(args.zscore) or args.zscore <= 0:
        raise ValueError("invalid count, process limit, or baseline configuration")
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    collector = LinuxReader(args.proc_root, args.sys_root, DeviceMatcher(args.include_disk, args.exclude_disk), DeviceMatcher(args.include_iface, args.exclude_iface), args.include_loopback, args.max_processes)
    engine = DeltaEngine(args.top)
    baseline = BaselineTracker(args.baseline_window, args.min_samples, args.zscore)
    rules = RuleEvaluator(args.cpu_warn, args.memory_warn, args.disk_warn, args.psi_warn)
    renderer = CosmosRenderer(args.theme, args.color, args.width, args.top)
    csv_writer = V2CsvWriter(args.csv) if args.csv else None
    jsonl_writer = JsonlWriter(args.jsonl) if args.jsonl else None
    prev = collector.collect(not args.no_processes)
    iteration = 0
    while running:
        sleep_interruptible(args.interval if args.interval > 0 else args.warmup)
        if not running:
            break
        curr = collector.collect(not args.no_processes)
        try:
            snapshot = engine.derive(prev, curr)
        except ValueError as exc:
            print(f"deltamon: {exc}", file=sys.stderr)
            prev = curr
            continue
        snapshot["findings"] = rules.evaluate(snapshot)
        snapshot["anomalies"] = baseline.update(snapshot)
        if args.compare_snapshot:
            snapshot["comparison"] = SnapshotStore.compare(SnapshotStore.load(args.compare_snapshot), snapshot)
        if args.snapshot:
            SnapshotStore.save(args.snapshot, snapshot)
        if csv_writer:
            csv_writer.write(snapshot)
        if jsonl_writer:
            jsonl_writer.write(snapshot)
        if args.json or args.json_pretty:
            print(json.dumps(snapshot, indent=2 if args.json_pretty else None, allow_nan=False))
        else:
            print(renderer.render(snapshot), flush=True)
        iteration += 1
        prev = curr
        if args.interval <= 0 or (args.count and iteration >= args.count):
            break
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(v2_main())
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"deltamon: {exc}", file=sys.stderr)
        raise SystemExit(1)
