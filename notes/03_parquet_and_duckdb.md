# 03. Columnar Storage (Parquet) & Vectorized Queries (DuckDB)

## Parquet Is a File Format, Not a Database

- Parquet defines how bytes are laid out on disk.
- DuckDB is the query engine that reads those bytes and executes SQL.

## Row-Oriented vs. Columnar Layout

- **JSONL / CSV (Row-Oriented):** Stores `[timestamp, host, process]` together per event. Counting unique `process` values forces disk reads across every timestamp, raw payload, and IP field.
- **Apache Parquet (Column-Oriented):** Flips the table sideways inside Row Groups so all `timestamp` values sit together, all `host` values sit together, and all `process` values sit together.

## Why This Matters for Security Telemetry

1. **Column Pruning:** A query selecting `parent`, `process`, and `command_line` reads only those three columns from disk.
2. **Dictionary & Run-Length Compression:** Strings like `"svchost.exe"` or `"windows"` repeat thousands of times back-to-back, so they compress well. In the README benchmark, the lake is 54% smaller than JSONL, and 87% smaller once its small files are merged.
3. **Hive Partitioning (`source=windows/date=2026-12-29/`):** Organizing Parquet files into folder partitions allows DuckDB (`hive_partitioning=True`) to skip entire directories when filtering by `WHERE source = 'windows' AND date = '2026-12-29'`.
