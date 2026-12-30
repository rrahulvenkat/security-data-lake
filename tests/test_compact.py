"""Merges the lake's files, and checks that no event is lost or stored twice, whatever crashes."""
from __future__ import annotations

import fcntl
from datetime import datetime, timezone
from pathlib import Path

import pyarrow.parquet as pq
import pytest
from detection_engine.events import LogEvent

from security_lake import compact as compact_module
from security_lake.compact import compact
from security_lake.hunt import ThreatHunter
from security_lake.sink import ParquetLakeSink

def write(lake: Path, batch: int, days: tuple[int, ...] = (1, 2)) -> None:
    """Writes one batch the way the worker does: 3 events per day."""
    sink = ParquetLakeSink(lake)
    for day in days:
        for n in range(3):
            sink.add(LogEvent(datetime(2026, 11, day, tzinfo=timezone.utc), "sshd", "login", raw=f"{batch}/{day}/{n}"))
    sink.flush(batch_id=f"{batch}-0")

def stored(lake: Path) -> list[str]:
    return sorted(ThreatHunter(f"{lake}/**/*.parquet").run_sql("SELECT raw FROM security_events")["raw"])

def names(lake: Path) -> list[str]:
    return sorted(file.name for file in lake.rglob("*.parquet"))

@pytest.fixture
def lake(tmp_path) -> Path:
    for batch in range(4):
        write(tmp_path, batch)
    return tmp_path

def test_merges_each_day(lake):
    before = stored(lake)
    assert compact(lake) == 8
    assert names(lake) == ["merged.parquet"] * 2
    assert stored(lake) == before and len(before) == 24
    assert ThreatHunter(f"{lake}/**/*.parquet").run_sql(
        "SELECT CAST(date AS VARCHAR), COUNT(*) FROM security_events GROUP BY 1 ORDER BY 1").values.tolist() == [
        ["2026-11-01", 12], ["2026-11-02", 12]]
    assert compact(lake) == 0

def test_files_from_before_a_column_was_added(lake):
    """The lake got columns for AI agents later. Files without them must still merge, and the new values must survive."""
    for file in lake.rglob("*.parquet"):
        pq.write_table(pq.read_table(file, partitioning=None).drop(["session_id", "resource_id", "decision"]), file)
    sink = ParquetLakeSink(lake)
    sink.add(LogEvent(datetime(2026, 11, 1, tzinfo=timezone.utc), "sshd", "login", raw="new", detail={"session_id": "s1"}))
    sink.flush(batch_id="9-0")
    before = stored(lake)
    compact(lake)
    assert names(lake) == ["merged.parquet"] * 2 and stored(lake) == before
    assert ThreatHunter(f"{lake}/**/*.parquet").run_sql(
        "SELECT raw, session_id FROM security_events WHERE session_id IS NOT NULL").values.tolist() == [["new", "s1"]]

def test_adds_later_files(lake):
    compact(lake)
    write(lake, 9, days=(1, 3))
    before = stored(lake)
    assert compact(lake) == 1
    assert names(lake) == ["merged.parquet", "merged.parquet", "part-9-0.parquet"]  # A single file has nothing to merge with
    assert stored(lake) == before

def test_large_files_are_merged_in_groups(lake, monkeypatch):
    monkeypatch.setattr(compact_module, "ROW_GROUP_SIZE", 5)
    before = stored(lake)
    compact(lake)
    assert stored(lake) == before
    assert pq.read_metadata(next(lake.rglob("merged.parquet"))).num_row_groups == 2

def test_worker_repeats_a_merged_batch(lake):
    """After a crash the worker writes its last batch again. If that was merged meanwhile, it must not be stored twice."""
    before = stored(lake)
    compact(lake)
    write(lake, 3)
    assert stored(lake) == before
    write(lake, 3, days=(1, 2, 5))  # Its files for other days still have to be written
    assert len(stored(lake)) == len(before) + 3

@pytest.mark.parametrize("method", ["replace", "unlink"])
def test_crash(lake, monkeypatch, method):
    before = stored(lake)
    with monkeypatch.context() as patch, pytest.raises(OSError, match="crash"):
        def crash(*args, **kwargs):
            raise OSError("crash")
        patch.setattr(Path, method, crash)
        compact(lake)
    assert set(stored(lake)) == set(before)  # Nothing is lost, even before the next run
    compact(lake)
    assert stored(lake) == before
    assert names(lake) == ["merged.parquet"] * 2

def test_unreadable_file_changes_nothing(lake):
    damaged = next(lake.rglob("part-2-0.parquet"))
    damaged.write_bytes(b"not parquet")
    files = names(lake)
    with pytest.raises(Exception, match="(?i)parquet"):
        compact(lake)
    assert set(files) - {"merged.parquet"} == {name for name in names(lake) if name != "merged.parquet"}
    assert len(list(damaged.parent.glob("part-*.parquet"))) == 4

def test_one_merge_at_a_time(lake):
    with (lake / ".compact.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with pytest.raises(RuntimeError, match="already running"):
            compact(lake)
    assert len(names(lake)) == 8
