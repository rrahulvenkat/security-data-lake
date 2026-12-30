# 02. Streaming Ingestion with Redis Streams

## Why a Queue Between Logs and Rules?

In a file-based script, reading and rule evaluation happen in the same loop. Putting Redis Streams in the middle solves three production failure modes:

- **Backpressure & Burst Handling:** During an attack (e.g., an SSH brute-force spike or noisy Sysmon process storm), the producer can push logs at peak speed while workers consume at a steady pace.
- **At-Least-Once Delivery (`XREADGROUP` + `XACK`):** When a consumer reads a message via `XREADGROUP`, Redis moves it into a Pending Entries List (PEL). Only after the event is normalized, evaluated, and written to Parquet does the worker send `XACK`. If the worker crashes mid-batch, it reads its unacknowledged messages again on restart, without data loss. Each Parquet file is named after the first message in its batch, so a repeated batch replaces its own files instead of storing events twice. Its alerts are sent again.
- **Dead-Letter Queue (`security:dlq`):** Malformed or corrupted log lines should never crash the detection pipeline. Failed messages are routed to `security:dlq` with the error message for offline inspection and acknowledged on the main stream so healthy logs keep flowing.

## Sending Every Event Once

The producer keeps a list in `security:sent_files`: each file's size and SHA-256 hash, and how many of its events were sent. It updates the list in the same `MULTI` transaction as the events, so a crash can't leave one without the other.

- **The same file again, even renamed:** nothing is sent.
- **A text log that has grown:** only the new lines are sent. A last line that was still being written is sent again as a whole.
- **A producer that crashed:** the next run continues where it stopped.
- **An `.evtx` file that has changed:** all of it is sent, because Windows also changes the start of the file.
- **After deleting the lake:** use `--resend`, or everything is skipped.

Two producers sending the same file at the same moment would both send it.

## Does a Stream Raise the Same Alerts as a File?

`tests/test_replay.py` sends the replay logs of every Sigma rule and every AI agent rule through the pipeline and compares the alerts with those `log-detection-engine` finds in the same file. They match, apart from one intended difference:

- **Duplicates are dropped.** A Sigma rule and a Python rule can catch the same event. The worker sends only the more severe alert, or the Python rule's if both are equally severe. For example, a CloudTrail `StopLogging` call matches `aws_cloudtrail_disable_logging`, but the alert sent is `cloud-sensitive-action`. The engine marks such duplicates too, but keeps them in its results.

Three more differences can show up on other logs:

- **The log type is chosen per line**, not once per file, because a stream mixes sources.
- **Rules that count per day** report the last day only when the worker is stopped with Ctrl+C. It can't know earlier that the day's events are complete.
- **After a crash**, the last batch's alerts are sent again, and the rules have forgotten the counts they had built up.

## Key Redis Streams Commands Used

- `XADD security:raw_logs MAXLEN ~ 100000 * ...`: Appends a new log event while capping stream memory. If the worker falls about 100,000 events behind, the oldest are dropped.
- `XGROUP CREATE security:raw_logs detection_lake_workers 0 MKSTREAM`: Initializes a consumer group so multiple workers can scale horizontally without processing the same log twice. Each needs its own `CONSUMER_NAME` in `config.py`, because a worker resumes unfinished messages by that name.
- `MULTI` / `HSET security:sent_files ...` / `EXEC`: Records the producer's progress together with the events it sent.
- `XREADGROUP GROUP detection_lake_workers worker-1 COUNT 100 BLOCK 2000 STREAMS security:raw_logs >`: Fetches up to 100 new messages, blocking for 2 seconds when idle so the sink can flush partial batches.
