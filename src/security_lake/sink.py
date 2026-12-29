from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import pyarrow as pa
import pyarrow.parquet as pq

class ParquetLakeSink:
    """Buffers normalized events in memory and writes Hive-partitioned Parquet files."""

    def __init__(self, base_dir: Path, batch_size: int = 500, flush_interval_sec: float = 5.0) -> None:
        self.base_dir = base_dir
        self.batch_size = batch_size
        self.flush_interval_sec = flush_interval_sec
        self._buffer: List[Dict[str, Any]] = []
        self._last_flush = time.monotonic()

    def add(self, event: Any) -> bool:
        row = asdict(event) if hasattr(event, "__dataclass_fields__") else dict(event)
        for k, v in list(row.items()):
            if isinstance(v, (dict, list)):
                row[k] = json.dumps(v)
            elif hasattr(v, "isoformat"):
                row[k] = v.isoformat()

        self._buffer.append(row)
        if len(self._buffer) >= self.batch_size or (time.monotonic() - self._last_flush) >= self.flush_interval_sec:
            self.flush()
            return True
        return False

    def flush(self) -> int:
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

        flushed_count = len(self._buffer)
        for (src, date_part), rows in partitions.items():
            part_dir = self.base_dir / f"source={src}" / f"date={date_part}"
            part_dir.mkdir(parents=True, exist_ok=True)
            out_file = part_dir / f"part-{uuid.uuid4().hex[:10]}.parquet"

            table = pa.Table.from_pylist(rows)
            pq.write_table(table, out_file, compression="snappy")

        self._buffer.clear()
        self._last_flush = time.monotonic()
        print(f"[SINK] Flushed {flushed_count} events to Parquet under {self.base_dir}")
        return flushed_count
