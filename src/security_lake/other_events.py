"""Reads the basic fields of valid events the detection engine doesn't use, so that they can still be hunted.

No rule runs on these events. Their action is "other", and what the log says about them is in detail.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from detection_engine.events import LogEvent
from detection_engine.parsers import LogParser, ParseError, SyslogSSHParser, parse_iso_time
from detection_engine.windows import NS, WindowsEventParser, blank_to_none, event_fields

ACTION = "other"

def first(fields: dict[str, str], *names: str) -> str | None:
    """The first of these fields that has a value."""
    return next((value for name in names if (value := blank_to_none(fields.get(name)))), None)

def windows_event(line: str) -> LogEvent:
    root = ET.fromstring(line)
    system = root.find("e:System", NS)
    provider = system.find("e:Provider", NS)
    fields = {name or "unnamed": value for name, value in event_fields(root).items()}

    user = first(fields, "SubjectUserName", "User", "TargetUserName")
    src_ip = first(fields, "IpAddress", "SourceIp", "SourceAddress")
    return LogEvent(
        time=parse_iso_time(system.find("e:TimeCreated", NS).get("SystemTime")).astimezone(timezone.utc),
        source="windows",
        action=ACTION,
        user=user.rsplit("\\", 1)[-1] if user else None,  # Without the domain, like the engine's own events
        src_ip=None if src_ip in ("::1", "127.0.0.1") else src_ip,  # The engine leaves local addresses out too
        host=system.findtext("e:Computer", None, NS),
        detail={
            "event_id": int(system.findtext("e:EventID", None, NS)),
            "provider": provider.get("Name", "") if provider is not None else "",
            "channel": system.findtext("e:Channel", None, NS),
            "process": first(fields, "Image", "ProcessName", "Application"),
            "dest_ip": first(fields, "DestinationIp", "DestAddress"),
            "fields": fields,
        },
    )

def syslog_event(line: str, parser: SyslogSSHParser) -> LogEvent:
    match = parser.LINE.match(line)
    try:
        when = datetime.strptime(f"{parser.year} {match['time']}", "%Y %b %d %H:%M:%S")
    except ValueError:
        raise ParseError(f"bad timestamp {match['time']!r}") from None
    # The source names a folder in the lake, so never take it from the line itself: a program can be called "../x"
    return LogEvent(
        time=when.replace(tzinfo=timezone.utc),
        source="sshd" if match["program"] in parser.PROGRAMS else "syslog",
        action=ACTION,
        host=match["host"],
        detail={"program": match["program"], "message": match["message"]},
    )

def other_event(line: str, parser: LogParser) -> LogEvent:
    """Reads a line for which this parser returned None."""
    if isinstance(parser, WindowsEventParser):
        return windows_event(line)
    if isinstance(parser, SyslogSSHParser):
        return syslog_event(line, parser)
    raise ParseError(f"{parser.name} skipped this line")  # Goes to the dead-letter queue, rather than being lost
