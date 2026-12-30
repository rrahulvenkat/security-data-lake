"""Read-only access to the alerts and the logs, made to be used as the tools of an AI analyst agent.

    from security_lake.analyst_api import get_alert, list_alerts, search_logs

SECURITY_LAKE_DIR names the lake's folder (default: data_lake in the current one) and REDIS_URL the Redis server.

What comes back is UNTRUSTED. Whoever is being logged chooses user names, command lines, URLs and more, and can write
instructions for the agent into them. Nothing here removes those: whoever calls these functions has to mark log text as
data before a model sees it, and check what the model then does.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, time, timezone
from typing import Any

import duckdb
import redis
from detection_engine.parsers import parse_iso_time
from detection_engine.rules import Severity

from security_lake.config import ALERT_STREAM, LAKE_EVENTS_DIR, REDIS_URL
from security_lake.hunt import ThreatHunter

__all__ = ["get_alert", "list_alerts", "search_logs"]

MAX_ROWS = 200
MAX_TEXT = 4_000  # Characters per field, so that one long log line can't fill a model's context
ALERT_FIELDS = ("time", "rule", "severity", "summary", "techniques", "source", "host", "user", "src_ip", "process", "first_seen", "events")
LOG_FIELDS = ("timestamp", "source", "action", "outcome", "host", "user", "src_ip", "process", "parent", "command_line", "dest_ip",
              "event", "session_id", "resource_id", "decision", "raw")

# Fixed text: what the caller asks for only ever arrives as a parameter. "" leaves a filter out
SEARCH = f"""
SELECT {', '.join(LOG_FIELDS)}
FROM security_events
WHERE ($host = '' OR LOWER(host) = LOWER($host))
AND ($user = '' OR LOWER(user) = LOWER($user))
AND ($src_ip = '' OR LOWER(src_ip) = LOWER($src_ip))
AND ($process = '' OR LOWER(process) = LOWER($process)
     OR ENDS_WITH(LOWER(process), '\\' || LOWER($process)) OR ENDS_WITH(LOWER(process), '/' || LOWER($process)))
AND ($start = '' OR CAST(timestamp AS TIMESTAMPTZ) >= CAST(NULLIF($start, '') AS TIMESTAMPTZ))
AND ($end = '' OR CAST(timestamp AS TIMESTAMPTZ) <= CAST(NULLIF($end, '') AS TIMESTAMPTZ))
ORDER BY CAST(timestamp AS TIMESTAMPTZ) DESC, raw
LIMIT $rows
"""

def list_alerts(limit: int = 20, rule: str = "", severity: str = "") -> dict[str, Any]:
    """Lists the newest alerts first, optionally only those of one rule or one severity (LOW, MEDIUM, HIGH or CRITICAL).

    Returns {"rows": [...], "more": True if there are others that the limit left out}. An alert's id is for get_alert().
    Its time, source, host, user, src_ip and process are those of the event that set it off, and can be given to
    search_logs(). They are None if the log has no such field. A user in a failed login is only what someone typed.
    """
    _check_limit(limit)
    _check_text(rule=rule, severity=severity)
    if severity and severity.upper() not in Severity.__members__:
        raise ValueError(f"severity must be one of {', '.join(Severity.__members__)}")
    found: list[dict[str, Any]] = []
    newest = "+"
    with _redis() as client:
        while len(found) <= limit and (page := client.xrevrange(ALERT_STREAM, max=newest, count=500)):
            found += [_alert(*entry) for entry in page if rule in ("", entry[1].get("rule")) and severity.upper() in ("", entry[1].get("severity"))]
            newest = f"({page[-1][0]}"  # Everything before the last one read
    return {"rows": found[:limit], "more": len(found) > limit}

def get_alert(alert_id: str) -> dict[str, Any]:
    """Returns one alert by the id that list_alerts() gives. Raises LookupError if there is none."""
    if not isinstance(alert_id, str) or not re.fullmatch(r"[0-9]{1,20}-[0-9]{1,20}", alert_id):
        raise ValueError("alert_id must look like 1798622093151-0")
    with _redis() as client:
        entries = client.xrange(ALERT_STREAM, min=alert_id, max=alert_id)
    if not entries:
        raise LookupError(f"No alert {alert_id}")
    return _alert(*entries[0])

def search_logs(host: str = "", user: str = "", src_ip: str = "", process: str = "", start: str = "", end: str = "", limit: int = 50) -> dict[str, Any]:
    """Finds the log events that match every filter given, newest first. At least one filter is needed.

    host, user and src_ip have to match as a whole, in upper or lower case. process is a full path, or only the file name.
    start and end are ISO 8601 times, both included, in UTC unless they say otherwise. An end without a time means that whole day.
    Returns {"rows": [...], "more": True if there are others that the limit left out}. Then narrow the search: an attacker can
    write many events to push one out of the result. A row lists the fields that were too long and got cut in "truncated".
    """
    _check_limit(limit)
    filters = {"host": host, "user": user, "src_ip": src_ip, "process": process, "start": start, "end": end}
    _check_text(**filters)
    if not any(filters.values()):
        raise ValueError(f"Give at least one of {', '.join(filters)}")
    first, last = _utc("start", start), _utc("end", end)
    if first and last and first > last:
        raise ValueError("start is after end")
    filters |= {"start": first.isoformat() if first else "", "end": last.isoformat() if last else ""}

    with _open_lake() as lake:
        rows = _select(lake, SEARCH, {**filters, "rows": limit + 1})
    return {"rows": [_shortened(row) for row in rows[:limit]], "more": len(rows) > limit}

def _check_limit(limit: int) -> None:
    if type(limit) is not int or not 1 <= limit <= MAX_ROWS:
        raise ValueError(f"limit must be a whole number from 1 to {MAX_ROWS}")

def _check_text(**values: str) -> None:
    for name, value in values.items():
        if not isinstance(value, str):
            raise ValueError(f'{name} must be text ("" leaves it out)')

def _utc(name: str, text: str) -> datetime | None:
    if not text:
        return None
    try:
        when = parse_iso_time(text)
        when = when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError(f"{name} must be an ISO 8601 time, like 2026-12-30T09:00:00Z") from None
    if name == "end" and re.fullmatch(r"\d{4}-\d{2}-\d{2}", text.strip()):
        return datetime.combine(when.date(), time.max, timezone.utc)
    return when

def _shortened(row: dict[str, Any]) -> dict[str, Any]:
    cut = [name for name, value in row.items() if isinstance(value, str) and len(value) > MAX_TEXT]
    return {**row, **{name: row[name][:MAX_TEXT] for name in cut}, "truncated": cut}

def _alert(alert_id: str, fields: dict[str, str]) -> dict[str, Any]:
    """An entry of the stream. Alerts from before the lake kept their time, host and so on have None there."""
    alert: dict[str, Any] = {"id": alert_id, **{name: fields.get(name) for name in ALERT_FIELDS}}
    alert["techniques"] = json.loads(alert["techniques"] or "[]")
    alert["events"] = int(alert["events"]) if alert["events"] else None
    return _shortened(alert)

def _redis() -> redis.Redis:
    """Only ever used for XRANGE and XREVRANGE, which change nothing and don't take messages from the worker."""
    return redis.Redis.from_url(REDIS_URL, decode_responses=True, encoding_errors="replace", socket_connect_timeout=5)

def _open_lake() -> duckdb.DuckDBPyConnection:
    """A connection that can read the lake's folder and nothing else on this computer or the network."""
    folder = LAKE_EVENTS_DIR.resolve()
    if not any(folder.rglob("*.parquet")):  # An empty answer would look like "nothing happened"
        raise FileNotFoundError(f"No events in {folder}. Set SECURITY_LAKE_DIR to the lake's folder")
    quoted = str(folder).replace("'", "''")
    connection = ThreatHunter(f"{quoted}/**/*.parquet").con
    connection.execute(f"SET allowed_directories = ['{quoted}']")
    connection.execute("SET enable_external_access = false")
    connection.execute("SET lock_configuration = true")
    return connection

def _select(connection: duckdb.DuckDBPyConnection, sql: str, parameters: dict[str, Any]) -> list[dict[str, Any]]:
    """Runs one SELECT. DuckDB can't open a folder read-only, so a COPY into the lake has to be refused here."""
    if [statement.type for statement in duckdb.extract_statements(sql)] != [duckdb.StatementType.SELECT]:
        raise PermissionError("Only a single SELECT is allowed")
    result = connection.execute(sql, parameters)
    names = [column[0] for column in result.description]
    return [dict(zip(names, row)) for row in result.fetchall()]
