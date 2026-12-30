# 03. Columnar Storage (Parquet) & Vectorized Queries (DuckDB)

## Parquet Is a File Format, Not a Database

- Parquet defines how bytes are laid out on disk.
- DuckDB is the query engine that reads those bytes and executes SQL.

## Row-Oriented vs. Columnar Layout

- **JSONL / CSV (Row-Oriented):** Stores `[timestamp, host, process]` together per event. Counting unique `process` values forces disk reads across every timestamp, raw payload, and IP field.
- **Apache Parquet (Column-Oriented):** Flips the table sideways inside Row Groups so all `timestamp` values sit together, all `host` values sit together, and all `process` values sit together.

## Why This Matters for Security Telemetry

1. **Column Pruning:** A query selecting `parent`, `process`, and `command_line` reads only those three columns from disk.
2. **Dictionary & Run-Length Compression:** Strings like `"svchost.exe"` or `"windows"` repeat thousands of times back-to-back, so they compress well. In the README benchmark, the lake is 86% smaller than JSONL.
3. **Hive Partitioning (`source=windows/date=2026-12-29/`):** Organizing Parquet files into folder partitions allows DuckDB (`hive_partitioning=True`) to skip entire directories when filtering by `WHERE source = 'windows' AND date = '2026-12-29'`.

## Adding a Column Later

AI agent events needed three new columns: `session_id`, `resource_id` and `decision`. Parquet files never change, so files from before then don't have them.

- **Some files have the column:** `union_by_name=True` fills it with NULL for the others.
- **No file has it yet:** a hunt that names the column fails. So `hunt.py` adds an empty table with every column to the view.
- **Merging:** `compact.py` fills in the missing columns too, because Arrow refuses to join tables with different ones.

## Merging Small Files

The worker writes a file every few seconds, so a busy day ends up as thousands of small ones, and each has to be opened by every hunt. `python -m security_lake.compact` merges them into one `merged.parquet` per source and day.

- **No lost events:** the merged file is complete and on disk before the small ones are deleted. After a crash in between, hunts can count some events twice until the command is run again.
- **No duplicates from a restarted worker:** the merged file lists the files it replaced. A worker that repeats its last batch after a crash skips the ones on that list.
- **Not during a hunt:** a hunt could count events twice, or fail on a file that was just deleted.
