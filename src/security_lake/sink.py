from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import pyarrow as pa
import pyarrow.parquet as pq
from detection_engine.events import LogEvent

# Fields the hunts query. Every file has these columns, with NULL where a log source has no such field.
DETAIL_COLUMNS = ("process", "parent", "command_line", "dest_ip", "event", "session_id", "resource_id", "decision")
EVENT_SCHEMA = pa.schema([(name, pa.string()) for name in (
    "timestamp", "source", "action", "outcome", "host", "user", "src_ip", *DETAIL_COLUMNS, "detail", "raw",
)])

# compact.py merges a folder's files into this one, which lists the names of the files it replaced
MERGED_NAME = "merged.parquet"
BATCHES_KEY = b"security_lake.batches"

def merged_batches(folder: Path) -> set[str]:
    """The names of the files that were merged in this folder."""
    merged = folder / MERGED_NAME
    return set(json.loads((pq.read_schema(merged).metadata or {})[BATCHES_KEY])) if merged.exists() else set()

def to_row(event: LogEvent) -> Dict[str, Any]:
    """Flattens an engine event: the fields the hunts need become columns, the rest stays in detail as JSON."""
    row = event.to_dict()
    row["timestamp"] = row.pop("time")
    detail = row["detail"]
    detail.pop("record", None)  # The whole CloudTrail record, which raw already holds
    for name in DETAIL_COLUMNS:
        row[name] = detail.pop(name, None)
    row["detail"] = json.dumps(detail)
    # Force valid text, because one value Arrow can't store would block the whole batch
    return {k: None if v is None else str(v).encode("utf-8", "replace").decode("utf-8") for k, v in row.items()}

class ParquetLakeSink:
    """Buffers normalized events in memory and writes Hive-partitioned Parquet files."""

    def __init__(self, base_dir: Path, batch_size: int = 500, flush_interval_sec: float = 5.0) -> None:
        self.base_dir = base_dir
        self.batch_size = batch_size
        self.flush_interval_sec = flush_interval_sec
        self._buffer: List[Dict[str, Any]] = []
        self._last_flush = time.monotonic()

    def add(self, event: LogEvent) -> None:
        self._buffer.append(to_row(event))

    def is_due(self) -> bool:
        """True when the buffer is full or the flush interval has passed."""
        return len(self._buffer) >= self.batch_size or (time.monotonic() - self._last_flush) >= self.flush_interval_sec

    def flush(self, batch_id: str) -> int:
        """Writes the buffered events to disk. A batch that is written again after a crash replaces its own files."""
        self._last_flush = time.monotonic()
        if not self._buffer:
            return 0

        # Group buffered rows by (source, YYYY-MM-DD) for Hive partitioning
        partitions: Dict[tuple[str, str], List[Dict[str, Any]]] = {}
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        for row in self._buffer:
            src = str(row.get("source") or row.get("log_type") or "unknown").lower()
            ts = str(row.get("timestamp") or "")
            date_part = ts[:10] if len(ts) >= 10 and ts[4] == "-" else today
            partitions.setdefault((src, date_part), []).append(row)

        # Write under temporary names and rename at the end, so a crash can't leave a broken .parquet file
        flushed_count = len(self._buffer)
        written = []
        for (src, date_part), rows in partitions.items():
            part_dir = self.base_dir / f"source={src}" / f"date={date_part}"
            part_dir.mkdir(parents=True, exist_ok=True)
            out_file = part_dir / f"part-{batch_id}.parquet"
            if out_file.name in merged_batches(part_dir):  # Written before a crash, and merged since
                continue

            table = pa.Table.from_pylist(rows, schema=EVENT_SCHEMA)
            tmp_file = out_file.with_suffix(".tmp")
            with tmp_file.open("wb") as f:
                pq.write_table(table, f, compression="snappy")
                f.flush()
                os.fsync(f.fileno())
            written.append((tmp_file, out_file))

        for tmp_file, out_file in written:
            tmp_file.replace(out_file)

        self._buffer.clear()
        print(f"[SINK] Flushed {flushed_count} events to Parquet under {self.base_dir}")
        return flushed_count
