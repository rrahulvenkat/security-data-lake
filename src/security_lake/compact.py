"""Merges the many small Parquet files the worker writes into one file per source and day, which hunts read much faster.

    python -m security_lake.compact

The worker can keep running. Don't hunt at the same time: a hunt could count events twice, or miss a file it was about to read.
After a crash, run it again: no events are lost, but until then hunts can count some twice.
"""
from __future__ import annotations

import fcntl
import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from security_lake.config import LAKE_EVENTS_DIR
from security_lake.sink import BATCHES_KEY, EVENT_SCHEMA, MERGED_NAME, merged_batches

ROW_GROUP_SIZE = 100_000  # Events held in memory at a time

def with_all_columns(batch: pa.RecordBatch) -> pa.RecordBatch:
    """Adds the columns that the lake didn't have yet when this file was written, as NULL."""
    empty = pa.nulls(len(batch), pa.string())
    return pa.RecordBatch.from_arrays([batch[name] if name in batch.schema.names else empty for name in EVENT_SCHEMA.names], schema=EVENT_SCHEMA)

def row_groups(files: list[Path]) -> Iterator[pa.Table]:
    """Yields all rows of these files in large groups, because small ones compress badly and are slow to read."""
    waiting: list[pa.RecordBatch] = []
    rows = 0
    for file in files:
        with pq.ParquetFile(file) as parquet:
            for batch in parquet.iter_batches(batch_size=10_000):
                waiting.append(with_all_columns(batch))
                rows += len(batch)
                if rows >= ROW_GROUP_SIZE:
                    yield pa.Table.from_batches(waiting)
                    waiting, rows = [], 0
    if waiting:
        yield pa.Table.from_batches(waiting)

def compact_partition(folder: Path) -> int:
    """Merges the files in one source=/date= folder. Returns how many of the worker's files it removed."""
    merged = folder / MERGED_NAME
    done = merged_batches(folder)
    parts = sorted(folder.glob("part-*.parquet"))
    leftover = [part for part in parts if part.name in done]  # Already merged, by a run that then crashed
    new = [part for part in parts if part.name not in done]

    if new and (merged.exists() or len(new) > 1):
        files = [merged, *new] if merged.exists() else new
        batches = sorted(done | {part.name for part in new})
        tmp = merged.with_suffix(".tmp")
        with tmp.open("wb") as f:
            with pq.ParquetWriter(f, EVENT_SCHEMA.with_metadata({BATCHES_KEY: json.dumps(batches)}), compression="snappy") as writer:
                for table in row_groups(files):
                    writer.write_table(table, row_group_size=len(table))
            f.flush()
            os.fsync(f.fileno())

        expected, written = sum(pq.read_metadata(file).num_rows for file in files), pq.read_metadata(tmp).num_rows
        if written != expected:
            raise RuntimeError(f"{tmp} holds {written} events instead of {expected}, so nothing in {folder} was changed")
        tmp.replace(merged)  # Also replaces the previous merged file, in one step
        directory = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(directory)  # The new file must be safely on disk before the old ones go
        finally:
            os.close(directory)
        leftover += new

    for part in leftover:
        part.unlink()
    return len(leftover)

def compact(base_dir: Path) -> int:
    """Merges the files of every source and day. Returns how many of the worker's files it removed."""
    with (base_dir / ".compact.lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # Released by the system, even after a crash
        except BlockingIOError:
            raise RuntimeError(f"Another merge is already running in {base_dir}") from None
        return sum(compact_partition(folder) for folder in sorted({part.parent for part in base_dir.rglob("part-*.parquet")}))

if __name__ == "__main__":
    if not any(LAKE_EVENTS_DIR.rglob("*.parquet")):
        sys.exit(f"No events in {LAKE_EVENTS_DIR.resolve()} yet.")
    try:
        removed = compact(LAKE_EVENTS_DIR)
    except RuntimeError as error:
        sys.exit(str(error))
    print(f"[COMPACT] Merged {removed} files; {len(list(LAKE_EVENTS_DIR.rglob('*.parquet')))} remain in {LAKE_EVENTS_DIR}")
