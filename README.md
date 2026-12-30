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
  pySigma + deduplication)      source=<src>/date=<YYYY-MM-DD>/,
                                merged by compact.py)
               │                           │
               ▼                           ▼
       [security:alerts]       [DuckDB Threat-Hunting Engine]
                               (SQL & KQL-to-SQL retrospective hunts)
```

## Build Progress

- [x] **Milestone 1 — Streaming Ingestion & Worker:** Dockerized Redis Stack + `producer.py` & `consumer.py` with consumer groups, `XACK`, DLQ routing, protection against sending a file twice, and real-time `log-detection-engine` evaluation.
- [x] **Milestone 2 — Partitioned Parquet Lakehouse:** Micro-batch `ParquetLakeSink` writing every readable event to Snappy-compressed, Hive-partitioned `.parquet` files + `compact.py` to merge small ones.
- [x] **Milestone 3 — SQL & KQL Threat Hunting:** DuckDB query runner (`hunt.py`) + lightweight KQL-to-SQL transpiler (`kql.py`) + four hunts + Markdown hunt reporting.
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

# 6. Run SQL & KQL threat hunts and write results/HUNT_REPORT.md
python -m security_lake.hunt
```

The producer takes one file at a time. For a folder of `.evtx` files:

```bash
find path/to/folder -name "*.evtx" -exec python -m security_lake.producer {} \;
```

Alerts are printed by the worker and kept in the `security:alerts` stream, which RedisInsight can show. To stop, press Ctrl+C in the worker's terminal and run `docker compose down`, which keeps the data in Redis. `docker compose down -v` deletes it.

## Hunts

| Hunt | Looks for | MITRE ATT&CK |
| --- | --- | --- |
| [`01_rare_processes.sql`](hunts/01_rare_processes.sql) | Parent-child process pairs seen three times or less | T1059, T1218 |
| [`02_c2_beaconing.sql`](hunts/02_c2_beaconing.sql) | Connections between two addresses at regular intervals | T1071, T1573 |
| [`03_cloudtrail_priv_esc.kql`](hunts/03_cloudtrail_priv_esc.kql) | AWS calls that touch policies, access keys or logging | |
| [`04_ssh_brute_force.sql`](hunts/04_ssh_brute_force.sql) | Addresses with five or more failed SSH logins, and whether they then got in | T1110, T1078 |

On the `Execution` folder of EVTX-ATTACK-SAMPLES and the OpenSSH log from the benchmarks below (2,541 events):

- **Rare processes** found 69 pairs. Among them were `regsvr32` running scripts from Pastebin and GitHub, and `mshta` creating a scheduled task that runs a remote script every hour. No rule had raised an alert for these, so two SigmaHQ rules that do were added to [`rules/sigma/`](rules/sigma/).
- **SSH brute force** found 12 addresses. None of them got in.
- **Beaconing** and **CloudTrail** found nothing. The samples hold no AWS events, so the CloudTrail hunt has only been tested on made-up ones.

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
python benchmarks/measure_lake.py path/to/evtx-samples path/to/OpenSSH_2k.log             # First table
python benchmarks/measure_lake.py path/to/evtx-samples path/to/OpenSSH_2k.log --one-day   # Second table
```

The first run converts the `.evtx` files, which takes about two minutes. Later runs take seconds. Timings vary between runs: in repeats of the one-day test, merging usually made the hunt 3.7 to 3.9 times as fast (2.4 times in one), and JSONL took 23 to 48 ms. Sizes stay the same.

## Tests

```bash
pytest                                                  # Redis in memory
TEST_REDIS_URL=redis://localhost:6379/15 pytest         # Also runs the real programs against the Redis from step 1
```

GitHub Actions runs all of them on every push, on Python 3.10 and 3.13.

## Known Limits

- **Merging is manual.** Nothing runs `compact` on a schedule. Don't run it during a hunt. It needs macOS or Linux.
- **The queue holds about 100,000 events.** If the worker is stopped or falls further behind than that, Redis drops the oldest ones.
- **AWS log files need converting first.** The producer expects one CloudTrail event per line, but AWS delivers `.json.gz` files with many events in one `Records` list.
- **An `.evtx` file that has changed is sent again as a whole**, so its earlier events are stored twice. Exported files don't change.
- **Alerts can repeat.** A worker that restarts after a crash sends its last batch's alerts again.
