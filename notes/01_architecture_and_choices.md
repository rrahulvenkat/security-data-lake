# 01. Architecture & Tooling Choices

## The Problem

My earlier `log-detection-engine` reads files from disk into memory, runs Python + Sigma rules, and exits. That works well for batch evaluation, but real security operations face three bottlenecks:

1. **Coupled Ingestion & Detection:** If a parser slows down or crashes on malformed input, log collection stalls.
2. **Expensive Historical Scans:** Re-parsing gigabytes of raw JSON or XML logs every time a new Indicator of Compromise (IOC) appears is too slow for interactive threat hunting.
3. **Storage Bloat:** Uncompressed JSON logs repeat field names (`"timestamp"`, `"command_line"`, `"sourceIPAddress"`) on every single line.

## Choosing the Stack (Evidence Over Hype)

Instead of deploying a heavy Java/JVM stack (Kafka + Elasticsearch) that demands 16+ GB of RAM locally, this project uses a lightweight Security Data Lakehouse pattern used by modern cloud-native XDRs:

| Layer                   | Choice                 | Production Equivalent          | Why Chosen Here                                                                                                  |
| ----------------------- | ---------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| Streaming Queue         | Redis Streams          | Apache Kafka / AWS Kinesis     | Gives real consumer groups, `XACK` reliability, and Dead-Letter Queues in a single lightweight Docker container. |
| Lakehouse Storage       | Apache Parquet         | Snowflake / S3 Security Lake   | Columnar compression (86% smaller than JSONL in the README benchmark) + Hive partitioning (`source=.../date=...`). |
| Analytical Query Engine | DuckDB                 | Snowflake / Athena / Sentinel  | Embedded vectorized SQL engine that queries Parquet files directly with zero server setup (7 to 110 ms per hunt in the README benchmark).       |
| Real-Time Rules         | `log-detection-engine` | Flink / Sigma Streaming Engine | Reuses existing parsers, 14 stateful Python rules, 13 Sigma rules (pySigma), and alert deduplication.            |

## Two Loops Working Together

- **Hot Path (Real-Time Detection):** Producer -> Redis Streams -> Consumer -> `log-detection-engine` -> Immediate Alerts
- **Cold/Warm Path (Proactive Threat Hunting):** Consumer -> Micro-Batch Sink -> Partitioned Parquet -> DuckDB (SQL & KQL)

The hot path only looks at events the engine's rules can use. The cold path stores every readable event, because a hunt often needs what no rule looked at: in the README benchmark, that is 39,364 events instead of 2,202.
