from __future__ import annotations

import json
import redis
from detection_engine.parsers import detect_parser
from detection_engine.rules import DetectionEngine
from security_lake.config import (
    ALERT_STREAM,
    BATCH_SIZE,
    CONSUMER_GROUP,
    CONSUMER_NAME,
    DLQ_STREAM,
    FLUSH_INTERVAL_SEC,
    LAKE_EVENTS_DIR,
    RAW_LOG_STREAM,
    REDIS_URL,
)
from security_lake.sink import ParquetLakeSink

def ensure_consumer_group(client: redis.Redis) -> None:
    try:
        client.xgroup_create(RAW_LOG_STREAM, CONSUMER_GROUP, id="0", mkstream=True)
    except redis.exceptions.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise

def run_worker() -> None:
    client = redis.Redis.from_url(REDIS_URL, decode_responses=True)
    ensure_consumer_group(client)

    engine = DetectionEngine()
    sink = ParquetLakeSink(LAKE_EVENTS_DIR, batch_size=BATCH_SIZE, flush_interval_sec=FLUSH_INTERVAL_SEC)
    print(f"[WORKER] Listening on '{RAW_LOG_STREAM}' as '{CONSUMER_NAME}'...")

    try:
        while True:
            messages = client.xreadgroup(
                groupname=CONSUMER_GROUP,
                consumername=CONSUMER_NAME,
                streams={RAW_LOG_STREAM: ">"},
                count=100,
                block=2000,
            )

            if not messages:
                sink.flush()  # Flush partial batches on idle timeout
                continue

            for _, entries in messages:
                for msg_id, fields in entries:
                    try:
                        raw_line = fields["raw_line"]
                        file_name = fields.get("file_name", "stream.log")
                        parser = detect_parser(file_name, sample_lines=[raw_line])
                        events = list(parser.parse_lines([raw_line]))

                        for event in events:
                            sink.add(event)
                            alerts = engine.evaluate(event)
                            for alert in alerts:
                                client.xadd(
                                    ALERT_STREAM,
                                    {
                                        "rule": alert.rule_name,
                                        "severity": alert.severity.name,
                                        "summary": alert.summary,
                                        "techniques": json.dumps(alert.techniques),
                                    },
                                )
                                print(f"[ALERT] {alert.severity.name} | {alert.rule_name}: {alert.summary}")

                        client.xack(RAW_LOG_STREAM, CONSUMER_GROUP, msg_id)

                    except Exception as exc:
                        # Route unparseable messages to Dead-Letter Queue instead of crashing
                        client.xadd(DLQ_STREAM, {"msg_id": msg_id, "error": str(exc), **fields})
                        client.xack(RAW_LOG_STREAM, CONSUMER_GROUP, msg_id)

    except KeyboardInterrupt:
        print("\n[WORKER] Shutting down gracefully...")
        sink.flush()

if __name__ == "__main__":
    run_worker()
