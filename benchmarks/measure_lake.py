"""Compares the Parquet lake with a JSONL file of the same events: size on disk, and time to run a hunt.

    python benchmarks/measure_lake.py path/to/logs [more files or folders]

Doesn't need Redis. Converting .evtx files is slow, so the converted lines are kept in data/benchmark/ for the next run.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import platform
import shutil
import statistics
import subprocess
import tempfile
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import duckdb

from security_lake.compact import compact
from security_lake.config import BATCH_SIZE
from security_lake.consumer import detect
from security_lake.other_events import ACTION
from security_lake.producer import read_lines
from security_lake.sink import EVENT_SCHEMA, ParquetLakeSink, to_row

ROOT = Path(__file__).parents[1]
CACHE_DIR = ROOT / "data" / "benchmark"
STACKING_HUNT = ROOT / "hunts" / "01_rare_processes.sql"

def convert(path: Path) -> Path:
    """Writes a log's lines, one event each, to the cache, and returns that file."""
    stat = path.stat()
    key = hashlib.sha256(f"{path.resolve()}|{stat.st_size}|{stat.st_mtime_ns}".encode()).hexdigest()[:20]
    cached = CACHE_DIR / f"{key}.log"
    if not cached.exists():
        tmp = cached.with_suffix(f".{os.getpid()}.tmp")
        with tmp.open("w", encoding="utf-8", errors="replace") as f:
            f.writelines(line.strip() + "\n" for line in read_lines(path) if line.strip())
        tmp.replace(cached)  # Only a finished file gets the final name
    return cached

def find_logs(paths: list[Path]) -> list[Path]:
    logs = {log for path in paths for log in ([path] if path.is_file() else [*path.rglob("*.evtx"), *path.rglob("*.log")])}
    return sorted(logs)

def median_ms(con: duckdb.DuckDBPyConnection, sql: str, runs: int) -> float:
    con.execute(sql).fetchall()  # Warm up, so that both formats are read from the disk cache
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        con.execute(sql).fetchall()
        times.append((time.perf_counter() - start) * 1000)
    return statistics.median(times)

def machine() -> str:
    """The processor, memory and software that the times below depend on."""
    processor = platform.processor() or platform.machine()
    if platform.system() == "Darwin":
        processor = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout.strip() or processor
    memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30
    return f"{processor}, {memory:.0f} GB memory, {platform.system()} {platform.release()}, Python {platform.python_version()}, DuckDB {duckdb.__version__}"

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--runs", type=int, default=30, help="timed runs of the hunt per format (default: 30)")
    parser.add_argument("--one-day", action="store_true",
                        help="give every event the same date, like the logs of one busy day (their real dates are lost)")
    args = parser.parse_args()

    logs = find_logs(args.paths)
    if not logs:
        parser.error("no .evtx or .log files there")
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    largest_first = sorted(logs, key=lambda path: -path.stat().st_size)  # So that no worker ends with a long one
    with ProcessPoolExecutor(max(1, (os.cpu_count() or 2) - 2)) as pool:
        cached = dict(zip(largest_first, pool.map(convert, largest_first)))

    read = unreadable = 0
    events = []
    for log in logs:
        with cached[log].open(encoding="utf-8", newline="\n") as f:
            for line in f:
                read += 1
                try:
                    event, _ = detect(line.rstrip("\n"), [])
                except Exception:
                    unreadable += 1
                    continue
                if args.one_day:
                    event.time = event.time.replace(year=2026, month=1, day=1)
                events.append(event)
    if not events:
        parser.error("none of these events could be read")

    with tempfile.TemporaryDirectory() as tmp:
        jsonl = Path(tmp) / "events.jsonl"
        with jsonl.open("w", encoding="utf-8") as f:
            f.writelines(json.dumps(to_row(event)) + "\n" for event in events)

        # The same batches the worker writes under load
        lake = Path(tmp) / "lake"
        sink = ParquetLakeSink(lake)
        with contextlib.redirect_stdout(io.StringIO()):
            for start in range(0, len(events), BATCH_SIZE):
                for event in events[start:start + BATCH_SIZE]:
                    sink.add(event)
                sink.flush(batch_id=str(start))
        files = list(lake.rglob("*.parquet"))

        compacted = Path(tmp) / "compacted"
        shutil.copytree(lake, compacted)
        compact(compacted)

        # The same rows with one file per source, to show what files per day cost
        merged = Path(tmp) / "merged"
        con = duckdb.connect()
        con.execute(f"COPY (SELECT * FROM read_parquet('{lake}/**/*.parquet', hive_partitioning=true)) "
                    f"TO '{merged}' (FORMAT parquet, COMPRESSION snappy, PARTITION_BY (source))")

        columns = ", ".join(f"'{name}': 'VARCHAR'" for name in EVENT_SCHEMA.names)
        formats = {
            "JSONL": (f"read_json('{jsonl}', format='newline_delimited', columns={{{columns}}})", [jsonl]),
            "Parquet lake": (f"read_parquet('{lake}/**/*.parquet', union_by_name=true, hive_partitioning=true)", files),
            "Parquet lake, compacted": (f"read_parquet('{compacted}/**/*.parquet', union_by_name=true, hive_partitioning=true)",
                                        list(compacted.rglob("*.parquet"))),
            "Parquet, one file per source": (f"read_parquet('{merged}/**/*.parquet', hive_partitioning=true)", list(merged.rglob("*.parquet"))),
        }
        print(f"Measured on: {machine()}\n")
        print(f"{read:,} events read from {len(logs)} files; {len(events):,} stored "
              f"({', '.join(f'{n:,} {source}' for source, n in Counter(e.source for e in events).most_common())}); "
              f"{unreadable:,} unreadable; {sum(e.action != ACTION for e in events):,} used by the detection engine\n")
        print(f"| Format | Files | Size (KB) | Process-stacking hunt, median of {args.runs} (ms) |\n| --- | ---: | ---: | ---: |")
        hunt = STACKING_HUNT.read_text(encoding="utf-8")
        for name, (table, paths) in formats.items():
            con.execute(f"CREATE OR REPLACE VIEW security_events AS SELECT * FROM {table}")
            count = con.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
            if count != len(events):
                raise SystemExit(f"{name} holds {count} events instead of {len(events)}")
            size = sum(path.stat().st_size for path in paths) / 1024
            print(f"| {name} | {len(paths)} | {size:,.0f} | {median_ms(con, hunt, args.runs):.1f} |")

if __name__ == "__main__":
    main()
