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
| Analytical Query Engine | DuckDB                 | Snowflake / Athena / Sentinel  | Embedded vectorized SQL engine that queries Parquet files directly with zero server setup (5 to 70 ms per hunt in the README benchmark).       |
| Real-Time Rules         | `log-detection-engine` | Flink / Sigma Streaming Engine | Reuses existing parsers, 18 stateful Python rules, 13 Sigma rules (pySigma), and alert deduplication.            |

## Two Loops Working Together

- **Hot Path (Real-Time Detection):** Producer -> Redis Streams -> Consumer -> `log-detection-engine` -> Immediate Alerts
- **Cold/Warm Path (Proactive Threat Hunting):** Consumer -> Micro-Batch Sink -> Partitioned Parquet -> DuckDB (SQL & KQL)

The hot path only looks at events the engine's rules can use. The cold path stores every readable event, because a hunt often needs what no rule looked at: in the README benchmark, that is 39,364 events instead of 2,202.

## Letting an AI Agent Read the Lake

An agent that investigates alerts reads text that attackers wrote, so it may be talked into misusing its tools. `analyst_api.py` therefore limits what the tools can do:

- **No SQL from the agent.** The query is fixed, and filters only arrive as parameters. SQL typed into a filter is just text that matches nothing.
- **Read-only takes two locks.** DuckDB can be limited to the lake's folder, with everything outside it blocked, but it would still accept a `COPY` into that folder. So one function runs every query, and refuses anything but a single `SELECT`.
- **Redis is read without a consumer group.** `XRANGE` and `XREVRANGE` leave messages where they are, so the worker still gets all of its own.
- **Limits are reported, never silent.** Results say when rows are missing (`more`) or text was cut (`truncated`). Otherwise an agent could report "nothing found" when the evidence was only pushed out.
- **Alerts say where to look.** They carry the time, host, user, address and process of the event that set them off, so `search_logs` can find it.

What the functions can't do is make log text safe. Marking it as data, and checking what the model does after reading it, is up to the agent's project.
