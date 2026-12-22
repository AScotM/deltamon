# DeltaMon 3.0.0

A native, read-only Linux differential performance and forensic observatory. DeltaMon samples procfs and sysfs twice, calculates rates from measured monotonic intervals, and presents an editable terminal dashboard or structured telemetry. No third-party Python packages, services, or network access are required.

## Requirements

- Linux with procfs and sysfs available (Fedora, Rawhide, RHEL-family and Debian systems are suitable targets).
- Python 3.10 or later.
- An ordinary user is sufficient for the accessible host counters. Process I/O, process inventory, and namespace visibility can be restricted by kernel and SELinux policy. Missing data is reported rather than requiring elevated privileges.

## Quick start

```bash
python3 main.py
python3 main.py --interval 2 --count 10
python3 main.py --theme plain --no-processes
python3 main.py --json-pretty
python3 main.py --interval 2 --count 20 --jsonl telemetry.jsonl
```

By default, the first snapshot is a baseline and the second is collected following a half-second warm-up. For continuous monitoring set a positive interval; the actual elapsed time includes collection overhead. Use Ctrl+C to stop.

## Features

- Aggregate and individual CPU utilization, I/O wait and steal (guest counters are not added a second time).
- Memory and swap capacity, load, uptime, context switches, forks, dirty/writeback gauges, paging and OOM counters.
- PSI interval stall percentages and kernel averages when PSI is available.
- Per-block-device IOPS, throughput, observed average latency, busy time, queue depth and discard activity.
- Per-interface network bandwidth, packets, errors and drops.
- PID plus start-time process matching, CPU, RSS, RSS delta, and process I/O.
- Top CPU, memory and I/O processes, device transitions, findings and rolling statistical baselines.
- Atomic snapshots, comparisons, CSV and JSONL export.
- Cosmos and plain terminal themes.

## Practical examples

```bash
# Limit process collection on crowded hosts.
python3 main.py --interval 1 --count 10 --max-processes 500 --top 5

# Select disks and interfaces by shell-style patterns.
python3 main.py --include-disk 'vda,nvme*' --include-iface 'en*,eth*'

# Include loopback and omit process collection.
python3 main.py --include-loopback --no-processes --json-pretty

# Record an interval snapshot and compare a second snapshot from the same boot.
python3 main.py --snapshot baseline.json
python3 main.py --compare-snapshot baseline.json --snapshot current.json

# Collect aggregate CSV and complete JSONL telemetry.
python3 main.py --interval 2 --count 20 --csv delta.csv --jsonl delta.jsonl

# Custom warning and anomaly thresholds.
python3 main.py --interval 2 --cpu-warn 80 --memory-warn 85 \
    --disk-warn 90 --psi-warn 10 --baseline-window 30 --min-samples 6 --zscore 3

# Inspect the interface and all flags.
python3 main.py --help
```

Quote wildcard patterns to prevent shell expansion. By default loop, RAM and zram block devices are excluded, as are partitions recognized by sysfs unless an explicit disk selection is provided. Include patterns do not override the exclusion list; use `--exclude-disk ''` if you intentionally want an excluded device. Network loopback requires its own option.

## Reliability and interpretation

DeltaMon 3.0 preserves unknown measurements as JSON `null`, terminal `n/a`, and empty CSV cells. An actual zero is not converted into missing data. Non-increasing time intervals and confirmed boot changes invalidate the whole counter pairing. A counter reset invalidates that counter's rate, not every unrelated measurement. Disk average latency is available only when both operations and corresponding milliseconds have valid deltas. Devices are matched by name plus major/minor/disk sequence or interface index when exposed by sysfs; replacement with no detectable identity change remains a limitation. CPU hotplug invalidates the aggregate interval.

Memory utilization requires both a valid total and available value. Swap utilization is not applicable when no swap is configured. A missing PSI file is not treated as zero pressure. Busy CPU excludes idle and I/O-wait time; disk busy time is not a guarantee of saturation. Dirty/writeback page counts are gauges, not monotonic counters. Swap page counters are pages per second, not bytes per second.

Process CPU percentages use clock ticks and measured time; one fully occupied logical CPU is 100%, so a multithreaded process can exceed 100%. Host percentages divide by the logical CPU count when it is stable. RSS is resident memory and is not unique physical memory. PID reuse is handled by start time; unreadable, exited or raced processes are omitted. I/O permission failures leave I/O rates unknown. Lifecycle counts are reported only when both visible process scans are complete; they are not a system-wide audit log. A configured process limit selects the lowest visible PIDs deterministically, which can bias the ranking.

CSV disk totals use selected whole devices with verified non-stacked topology by default. An explicit include filter aggregates the selected matching devices, which can double count overlapping block layers or partitions. Network totals sum selected interface counters; bridges, bonds and virtual interfaces can overlap. An incomplete aggregate is unknown rather than a partial sum. Per-device/ per-interface values remain available independently.

Rules and statistical spikes are investigative hints, not diagnoses. Baselines are bounded, resident in memory, and cleared for measurements that disappear. At least the minimum number of prior observations is required. The baseline intentionally detects large upward spikes rather than every departure from normal.

## Snapshots and compatibility

Version 3 emits `deltamon.snapshot.v3`. Existing v2 JSON snapshots can be loaded for comparison; older snapshots may lack identity and completeness information. Comparisons reject confirmed different hosts or boots to avoid treating unrelated systems as identical. They report numerical changes, metric availability, added/removed/replaced devices, and incomplete inventory comparisons. The terminal prints a summary; JSON contains the detail. New snapshot files are written atomically, and new telemetry files are created with owner-only permissions.

The v2 CSV column names are preserved, but use a fresh CSV for v3 runs because aggregation and missing-value semantics changed. The v1 flat JSON/CSV schema and `--legacy` execution engine are retired; keep DeltaMon 2.0 separately if those interfaces are required. No legacy code is loaded into the process.

The collector is read-only. Export files are the only intentional writes. Use one process per CSV or JSONL output file. Snapshot data may contain host names, device names, process names and resource usage; review before sharing it publicly. Lack of visible kernel data, namespace restrictions and rapid churn can limit conclusions.

## Tests

```bash
python3 -m py_compile main.py test_main.py
python3 -m unittest -v
python3 main.py --no-processes --json --warmup 0.1
```

The standard-library unit suite covers numeric invariants, parser fixtures, unavailable data, counter resets, CPU semantics, process identity, incomplete inventories, anomaly baselines, snapshot comparisons and exports. It requires no root privileges and makes no live network requests.

## Source layout

- `main.py`: constants and numeric helpers, collector, delta engine, baseline tracker, rules, renderer, exports, CLI.
- `test_main.py`: deterministic regression and fixture tests.
- `LICENSE`: GPLv3.

Kernel counter references: [I/O statistics](https://docs.kernel.org/admin-guide/iostats.html), [PSI](https://docs.kernel.org/accounting/psi.html).

Licensed under GPL-3.0-or-later.
