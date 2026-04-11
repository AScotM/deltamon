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


if __name__ == "__main__":
    main()
