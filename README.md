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
#    Events sent before are skipped, so a growing log can be sent again. --resend sends them anyway
python -m security_lake.producer path/to/logs.jsonl

# 5. Optional: merge the worker's small files, for faster hunts (the worker can keep running)
python -m security_lake.compact

# 6. Run SQL & KQL threat hunts and generate Markdown report
python -m security_lake.hunt
```

## Engineering Notes

Detailed design rationale, trade-offs, and query references live in [`notes/`](notes/):

- [`01_architecture_and_choices.md`](notes/01_architecture_and_choices.md) — Why Redis Streams + Parquet + DuckDB
- [`02_redis_streams_ingestion.md`](notes/02_redis_streams_ingestion.md) — Consumer groups, backpressure, `XACK`, and Dead-Letter Queues
- [`03_parquet_and_duckdb.md`](notes/03_parquet_and_duckdb.md) — Columnar storage layout, compression, and partition pruning
- [`04_sql_vs_kql_hunting.md`](notes/04_sql_vs_kql_hunting.md) — Proactive threat hunting vs. detection engineering + KQL/SQL guide

## Benchmarks

Measured on the [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (278 files) and [Loghub OpenSSH](https://github.com/logpai/loghub/tree/master/OpenSSH) logs: 39,364 events, all of them stored. The detection engine's rules use 2,202 of them. The rest are kept for hunting, with `action = 'other'`. Every row below holds the same events.

| Format                                 | Files | Size      | Process-Stacking Hunt (median of 30) |
| -------------------------------------- | ----: | --------: | -----------------------------------: |
| JSONL                                  |     1 | 68,062 KB |                              23.0 ms |
| Parquet lake, as the worker writes it  |   355 |  9,670 KB |                              98.8 ms |
| Parquet lake, after `compact`          |   212 |  8,137 KB |                              68.6 ms |
| Same rows, one Parquet file per source |     2 |  5,720 KB |                               6.1 ms |

The lake is 86% smaller than JSONL, but the hunt is slower on it, because opening many small files costs more than reading them. Merging helps only a little here: these samples come from 212 different days and sources, and `compact` keeps one file for each.

A real lake has many files per day instead. With all events given the same date (`--one-day`), merging makes the hunt almost four times as fast:

| Format, all events on one day         | Files | Size      | Process-Stacking Hunt (median of 30) |
| ------------------------------------- | ----: | --------: | -----------------------------------: |
| JSONL                                 |     1 | 68,062 KB |                              25.4 ms |
| Parquet lake, as the worker writes it |    79 |  6,584 KB |                              22.9 ms |
| Parquet lake, after `compact`         |     2 |  5,924 KB |                               6.1 ms |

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
