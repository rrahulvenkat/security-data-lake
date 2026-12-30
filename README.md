# Security Data Lake

A streaming security telemetry pipeline and threat-hunting data lakehouse built in Python.

It ingests heterogeneous logs through Redis Streams, runs real-time detections via `log-detection-engine` (Python + pySigma), flushes normalized events into Hive-partitioned Apache Parquet files, and enables sub-second SQL and KQL threat hunting via DuckDB.

## Architecture

```text
[Raw Logs: Windows EVTX / Sysmon / CloudTrail / SSH / Web]
                             │
                             ▼
               ┌───────────────────────────┐
               │    Redis Streams Queue    │  (Consumer Groups, XACK, Dead-Letter Queue)
               └─────────────┬─────────────┘
                             │
               ┌─────────────┴─────────────┐
               ▼                           ▼
 [Real-Time Detection Worker]  [Parquet Micro-Batch Sink]
 (log-detection-engine +       (Hive-partitioned columnar files:
  pySigma + deduplication)      source=<src>/date=<YYYY-MM-DD>/)
               │                           │
               ▼                           ▼
       [security:alerts]       [DuckDB Threat-Hunting Engine]
                               (SQL & KQL-to-SQL retrospective hunts)
```

## Build Progress

- [x] **Milestone 1 — Streaming Ingestion & Worker:** Dockerized Redis Stack + `producer.py` & `consumer.py` with consumer groups, `XACK`, DLQ routing, and real-time `log-detection-engine` evaluation.
- [x] **Milestone 2 — Partitioned Parquet Lakehouse:** Micro-batch `ParquetLakeSink` writing Snappy-compressed, Hive-partitioned `.parquet` files.
- [x] **Milestone 3 — SQL & KQL Threat Hunting:** DuckDB query runner (`hunt.py`) + lightweight KQL-to-SQL transpiler (`kql.py`) + Markdown hunt reporting.
- [x] **Milestone 4 — Benchmarks & CI/CD:** Storage/latency benchmarks (`benchmarks/measure_lake.py`) on EVTX/SSH logs + GitHub Actions integration pipeline with a Redis service container.

## Quickstart

```bash
# 1. Start Redis Streams + RedisInsight UI (http://localhost:8001)
docker compose up -d

# 2. Install package and upstream log-detection-engine
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 3. Start the real-time detection & Parquet sink worker
python -m security_lake.consumer

# 4. Stream logs into Redis: text, JSONL or Windows .evtx (in a second terminal)
python -m security_lake.producer path/to/logs.jsonl

# 5. Run SQL & KQL threat hunts and generate Markdown report
python -m security_lake.hunt
```

## Engineering Notes

Detailed design rationale, trade-offs, and query references live in [`notes/`](notes/):

- [`01_architecture_and_choices.md`](notes/01_architecture_and_choices.md) — Why Redis Streams + Parquet + DuckDB
- [`02_redis_streams_ingestion.md`](notes/02_redis_streams_ingestion.md) — Consumer groups, backpressure, `XACK`, and Dead-Letter Queues
- [`03_parquet_and_duckdb.md`](notes/03_parquet_and_duckdb.md) — Columnar storage layout, compression, and partition pruning
- [`04_sql_vs_kql_hunting.md`](notes/04_sql_vs_kql_hunting.md) — Proactive threat hunting vs. detection engineering + KQL/SQL guide

## Benchmarks

Measured on the [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (278 files) and [Loghub OpenSSH](https://github.com/logpai/loghub/tree/master/OpenSSH) logs. Of their 39,364 events, `log-detection-engine` uses 2,202, and only those reach the lake. Every row below holds the same 2,202 events.

| Format                              | Files | Size     | Process-Stacking Hunt (median of 30) |
| ----------------------------------- | ----: | -------: | -----------------------------------: |
| JSONL                               |     1 | 5,169 KB |                               7.8 ms |
| Parquet lake, as the worker writes it |   128 | 2,355 KB |                              29.5 ms |
| Same rows, one Parquet file per source |     2 |   682 KB |                               3.7 ms |

The lake is 54% smaller than JSONL, but the hunt is slower on it: these samples span many dates, so the lake is 128 small files, and opening them costs more than reading them. Merged into one file per source, the same rows are 87% smaller than JSONL and the hunt runs about twice as fast. The worker doesn't merge files yet.

```bash
python benchmarks/measure_lake.py path/to/evtx-samples path/to/OpenSSH_2k.log
```

The first run converts the `.evtx` files, which takes about two minutes. Later runs take seconds.

## Tests

```bash
pytest                                                  # Redis in memory
TEST_REDIS_URL=redis://localhost:6379/15 pytest         # Also runs the real programs against the Redis from step 1
```

GitHub Actions runs both on every push, on Python 3.10 and 3.13.
