# 02. Streaming Ingestion with Redis Streams

## Why a Queue Between Logs and Rules?

In a file-based script, reading and rule evaluation happen in the same loop. Putting Redis Streams in the middle solves three production failure modes:

- **Backpressure & Burst Handling:** During an attack (e.g., an SSH brute-force spike or noisy Sysmon process storm), the producer can push logs at peak speed while workers consume at a steady pace.
- **At-Least-Once Delivery (`XREADGROUP` + `XACK`):** When a consumer reads a message via `XREADGROUP`, Redis moves it into a Pending Entries List (PEL). Only after the event is normalized, evaluated, and written to Parquet does the worker send `XACK`. If the worker crashes mid-batch, it reads its unacknowledged messages again on restart, without data loss. Each Parquet file is named after the first message in its batch, so a repeated batch replaces its own files instead of storing events twice. Its alerts are sent again.
- **Dead-Letter Queue (`security:dlq`):** Malformed or corrupted log lines should never crash the detection pipeline. Failed messages are routed to `security:dlq` with the error traceback for offline inspection and acknowledged on the main stream so healthy logs keep flowing.

- **No Duplicates From the Producer (`security:sent_files`):** The producer records each file's size and SHA-256 hash, and how many of its events it has sent, in the same `MULTI` transaction as the events. Sending a file again, even renamed, therefore sends nothing. A text log that has grown sends only its new lines, and a producer that crashed continues where it stopped. An `.evtx` file that has changed is sent as a whole, because Windows also changes the start of the file. After deleting the lake, use `--resend`.

## Key Redis Streams Commands Used

- `XADD security:raw_logs MAXLEN ~ 100000 * ...`: Appends a new log event while capping stream memory.
- `XGROUP CREATE security:raw_logs detection_lake_workers 0 MKSTREAM`: Initializes a consumer group so multiple workers can scale horizontally without processing the same log twice.
- `XREADGROUP GROUP detection_lake_workers worker-1 COUNT 100 BLOCK 2000 STREAMS security:raw_logs >`: Fetches up to 100 new messages, blocking for 2 seconds when idle so the sink can flush partial batches.
