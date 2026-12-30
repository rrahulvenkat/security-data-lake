from __future__ import annotations

import json
import redis
from detection_engine.agent import agent_rules
from detection_engine.correlation import MORE_TECHNIQUES, find_duplicates, technique_of
from detection_engine.events import LogEvent
from detection_engine.parsers import detect_parser
from detection_engine.rules import Alert, Rule
from detection_engine.sigma_rules import load_rules
from detection_engine.web import rules_with_web
from detection_engine.windows import windows_rules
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
    SIGMA_RULES_DIR,
)
from security_lake.other_events import other_event
from security_lake.sink import ParquetLakeSink

def ensure_consumer_group(client: redis.Redis) -> None:
    try:
        client.xgroup_create(RAW_LOG_STREAM, CONSUMER_GROUP, id="0", mkstream=True)
    except redis.exceptions.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise

def build_rules() -> list[Rule]:
    """The engine's Python rules, plus the Sigma rules in SIGMA_RULES_DIR."""
    return rules_with_web() + windows_rules() + agent_rules() + load_rules([SIGMA_RULES_DIR])

def detect(raw_line: str, rules: list[Rule]) -> tuple[LogEvent, list[Alert]]:
    """Parses one log line and runs every rule on it. Raises an error if the line can't be read."""
    parser = detect_parser([raw_line])
    event = parser.parse_line(raw_line)
    if event is None:  # A valid line, but not one the engine uses: only for the lake
        event = other_event(raw_line, parser)
        rules = []
    event.raw = raw_line

    # Not DetectionEngine.run(): it ends with finish(), which would close the day after every event
    alerts = [alert for rule in rules for alert in rule.process(event)]
    duplicates = {id(alert) for alert in find_duplicates(alerts)}
    return event, [alert for alert in alerts if id(alert) not in duplicates]

def context(alert: Alert) -> dict[str, str]:
    """Where to look for this alert in the lake: the fields of the event that set it off, without the ones it doesn't have."""
    if not alert.evidence:
        return {"time": alert.time.isoformat()}
    event = alert.evidence[-1]
    fields = {"time": event.time.isoformat(), "source": event.source, "host": event.host, "user": event.user, "src_ip": event.src_ip,
              "process": event.detail.get("process"), "first_seen": min(e.time for e in alert.evidence).isoformat(), "events": len(alert.evidence)}
    return {name: str(value) for name, value in fields.items() if value not in (None, "")}

def publish(client: redis.Redis, alerts: list[Alert]) -> None:
    for alert in alerts:
        techniques = {technique_of(alert.rule, alert)[0], *MORE_TECHNIQUES.get(alert.rule, ())} - {"-"}
        client.xadd(
            ALERT_STREAM,
            {
                "rule": alert.rule,
                "severity": alert.severity.name,
                "summary": alert.summary,
                "techniques": json.dumps(sorted(techniques)),
                **context(alert),
            },
        )
        print(f"[ALERT] {alert.severity.name} | {alert.rule}: {alert.summary}")

def read_messages(client: redis.Redis, after: str) -> list[tuple[str, dict[str, str]]]:
    """Reads up to 100 messages: new ones after ">", or after an ID, ones this worker read but never acknowledged."""
    response = client.xreadgroup(
        groupname=CONSUMER_GROUP,
        consumername=CONSUMER_NAME,
        streams={RAW_LOG_STREAM: after},
        count=100,
        block=2000,
    )
    return response[0][1] if response else []

def run_worker() -> None:
    # encoding_errors: an odd character in a log line must not stop its alert from being sent
    client = redis.Redis.from_url(REDIS_URL, decode_responses=True, encoding_errors="replace")
    ensure_consumer_group(client)

    rules = build_rules()
    sink = ParquetLakeSink(LAKE_EVENTS_DIR, batch_size=BATCH_SIZE, flush_interval_sec=FLUSH_INTERVAL_SEC)
    print(f"[WORKER] Listening on '{RAW_LOG_STREAM}' as '{CONSUMER_NAME}' with {len(rules)} rules...")

    unacked: list[str] = []

    def flush() -> None:
        """Writes the buffered events to disk, and only then acknowledges their messages."""
        if unacked and after == ">":  # While catching up, wait: only the complete batch replaces the same files
            sink.flush(batch_id=unacked[0])
            client.xack(RAW_LOG_STREAM, CONSUMER_GROUP, *unacked)
            unacked.clear()

    after = "0"  # First the messages an earlier run left unacknowledged, then (">") new ones
    try:
        while True:
            messages = read_messages(client, after)
            if after == "0" and messages:
                print("[WORKER] Finishing what the last run left behind...")
            if after != ">":
                after = messages[-1][0] if messages else ">"

            for msg_id, fields in messages:
                if not fields:  # An unfinished message that Redis has since dropped to make room for newer ones
                    client.xadd(DLQ_STREAM, {"msg_id": msg_id, "error": "Redis dropped this message before it was finished"})
                    client.xack(RAW_LOG_STREAM, CONSUMER_GROUP, msg_id)
                    continue
                try:
                    event, alerts = detect(fields["raw_line"], rules)
                    sink.add(event)
                    publish(client, alerts)
                except Exception as exc:
                    # Route unparseable messages to Dead-Letter Queue instead of crashing
                    client.xadd(DLQ_STREAM, {"msg_id": msg_id, "error": str(exc), **fields})
                unacked.append(msg_id)

            if not messages or sink.is_due():
                flush()

    except KeyboardInterrupt:
        print("\n[WORKER] Shutting down gracefully...")
        flush()
        for rule in rules:
            publish(client, rule.finish())  # Rules that count per day still hold the last day

if __name__ == "__main__":
    run_worker()
