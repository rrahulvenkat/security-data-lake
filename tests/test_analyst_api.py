"""The functions an AI analyst agent gets as its tools: they find what they should, and can't change anything."""
from __future__ import annotations

import inspect
import json
from datetime import datetime, timedelta, timezone

import pytest
from detection_engine.windows import event_xml
from test_pipeline import LINES

from security_lake import analyst_api
from security_lake.analyst_api import MAX_TEXT, _open_lake, _select, get_alert, list_alerts, search_logs
from security_lake.config import ALERT_STREAM

NOON = datetime(2026, 11, 27, 12, tzinfo=timezone.utc)
AGENT = json.dumps({"timestamp": "2026-11-27T13:00:00+00:00", "agent_id": "helpdesk", "session_id": "s1", "tool_name": "read_ticket",
                    "resource_id": "TKT-2001", "decision": "DENY", "reason": "Resource 'TKT-2001' outside task scope"})

def launch(minute: int, user: str = "ann", process: str = r"C:\Windows\System32\notepad.exe", command: str = "notepad") -> str:
    return event_xml(4688, NOON + timedelta(minutes=minute), {"SubjectUserName": user, "NewProcessName": process, "CommandLine": command})

@pytest.fixture
def lake(client, run, tmp_path, monkeypatch):
    """Fills the lake and the alerts with some log lines."""
    monkeypatch.setattr(analyst_api, "LAKE_EVENTS_DIR", tmp_path / "events")
    return run

def commands(**filters) -> list[str]:
    return [row["command_line"] for row in search_logs(**filters)["rows"]]

# ---------------------------------------------------------------- Alerts

def test_from_every_alert_to_its_log_line(lake):
    lake([*LINES, AGENT])
    alerts = list_alerts()["rows"]
    assert {alert["source"] for alert in alerts} == {"sshd", "web", "cloudtrail", "windows", "agent"}
    for alert in alerts:
        assert get_alert(alert["id"]) == alert
        fields = {name: alert[name] for name in ("host", "user", "src_ip", "process") if alert[name]}
        assert fields
        rows = search_logs(**fields, start=alert["time"], end=alert["time"])["rows"]
        assert len(rows) == 1 and rows[0]["source"] == alert["source"] and rows[0]["timestamp"] == alert["time"]

def test_alert_fields(lake):
    lake(LINES)
    alert = list_alerts(rule="brute-force")["rows"][0]
    assert (alert["severity"], alert["techniques"], alert["host"], alert["user"], alert["src_ip"], alert["process"], alert["events"]) == \
        ("HIGH", ["T1110"], "web01", "root", "198.51.100.7", None, 5)
    assert datetime.fromisoformat(alert["time"]) - datetime.fromisoformat(alert["first_seen"]) == timedelta(seconds=4)

def test_alerts_from_before_these_fields_existed(client, lake):
    old = client.xadd(ALERT_STREAM, {"rule": "brute-force", "severity": "HIGH", "summary": "5 failed logins", "techniques": '["T1110"]'})
    alert = get_alert(old)
    assert alert["techniques"] == ["T1110"] and alert["time"] is alert["host"] is alert["events"] is None

def test_newest_alerts_first(client, lake):
    rare = client.xadd(ALERT_STREAM, {"rule": "rare", "severity": "LOW", "summary": "", "techniques": "[]"})
    ids = [client.xadd(ALERT_STREAM, {"rule": f"rule-{n % 3}", "severity": "LOW" if n % 2 else "HIGH", "summary": str(n), "techniques": "[]"})
           for n in range(1200)]  # More than are read from Redis at a time
    first = list_alerts(limit=2)
    assert [row["id"] for row in first["rows"]] == [ids[-1], ids[-2]] and first["more"]
    assert [row["summary"] for row in list_alerts(limit=2, rule="rule-0", severity="low")["rows"]] == ["1197", "1191"]
    assert [row["id"] for row in list_alerts(rule="rare")["rows"]] == [rare]    # On the last page
    assert list_alerts(rule="none") == {"rows": [], "more": False}
    assert list_alerts(limit=200, rule="rule-0")["more"]

def test_unknown_alert(lake):
    with pytest.raises(LookupError):
        get_alert("1798622093151-0")
    for wrong in ("", "-", "+", "1-0 COUNT 5", "*", None, 5):
        with pytest.raises(ValueError):
            get_alert(wrong)

# ---------------------------------------------------------------- Logs

def test_filters(lake):
    lake([launch(0, command="a"), launch(1, "bob", command="b"), launch(2, process=r"C:\tools\xnotepad.exe", command="c"), *LINES])
    assert commands(user="ANN", process="notepad.exe") == ["a"]                 # Only the whole file name
    assert commands(process=r"c:\windows\system32\NOTEPAD.EXE") == ["b", "a"]   # Newest first
    assert commands(process="%") == commands(user="a_n") == []                  # Not wildcards
    assert len(search_logs(host="WEB01")["rows"]) == 5 and len(search_logs(src_ip="203.0.113.9")["rows"]) == 1
    row = search_logs(src_ip="203.0.113.5")["rows"][0]
    assert row["event"] == "StopLogging" and row["host"] is None and row["truncated"] == []

@pytest.mark.parametrize("start, end, found", [
    ("2026-11-27T12:01:00Z", "", "cb"), ("2026-11-27T12:01:00", "2026-11-27T12:01:00", "b"), ("2026-11-27T17:31:00+05:30", "", "cb"),
    ("", "2026-11-27T12:00:59Z", "a"), ("2026-11-27", "2026-11-27", "cba"), ("2026-11-28", "", ""), ("", "2026-11-26", ""),
])
def test_times(lake, start, end, found):
    lake([launch(0, command="a"), launch(1, command="b"), launch(2, command="c")])
    assert "".join(commands(user="ann", start=start, end=end)) == found

def test_limits_are_reported(lake):
    lake([launch(n, command=str(n)) for n in range(5)] + [launch(9, "eve", command="x" * 10_000)])
    result = search_logs(user="ann", limit=3)
    assert [row["command_line"] for row in result["rows"]] == ["4", "3", "2"] and result["more"]
    assert len(search_logs(user="ann", limit=5)["rows"]) == 5 and not search_logs(user="ann", limit=5)["more"]
    row = search_logs(user="eve")["rows"][0]
    assert len(row["command_line"]) == MAX_TEXT and row["truncated"] == ["command_line", "raw"]

@pytest.mark.parametrize("wrong", [
    {}, {"user": None}, {"user": 5}, {"user": "a", "limit": 0}, {"user": "a", "limit": 201}, {"user": "a", "limit": "5"}, {"user": "a", "limit": True},
    {"start": "yesterday"}, {"end": "2026-13-01"}, {"start": "2026-11-28", "end": "2026-11-27T00:00:00Z"},
])
def test_wrong_arguments(lake, wrong):
    lake(LINES)
    with pytest.raises(ValueError):
        search_logs(**wrong)

def test_a_missing_lake_is_not_an_empty_answer(tmp_path, monkeypatch):
    monkeypatch.setattr(analyst_api, "LAKE_EVENTS_DIR", tmp_path / "nowhere")
    with pytest.raises(FileNotFoundError, match="nowhere"):
        search_logs(user="ann")

# ---------------------------------------------------------------- Read-only

SQL = ["' OR 1=1 --", "'; DROP VIEW security_events; --", "$user", "x' UNION SELECT * FROM read_text('/etc/hosts') --", "\\", "\x00", "%"]

def snapshot(client, tmp_path) -> tuple:
    files = {path: (path.stat().st_mtime_ns, path.read_bytes()) for path in (tmp_path / "events").rglob("*") if path.is_file()}
    streams = {key: (client.xrange(key), client.xinfo_groups(key)) for key in client.scan_iter() if client.type(key) == "stream"}
    return files, streams, sorted(client.scan_iter())

def test_nothing_changes_whatever_is_asked(client, lake, tmp_path):
    lake(LINES)
    before = snapshot(client, tmp_path)
    assert before[0] and before[1]
    for text in SQL:
        for name in ("host", "user", "src_ip", "process"):
            assert search_logs(**{name: text}) == {"rows": [], "more": False}
        for name in ("start", "end"):
            with pytest.raises(ValueError):
                search_logs(**{name: text})
        assert list_alerts(rule=text) == {"rows": [], "more": False}
        with pytest.raises(ValueError):
            list_alerts(severity=text)
    get_alert(list_alerts()["rows"][0]["id"])
    assert snapshot(client, tmp_path) == before

def test_sql_text_in_a_log_is_found_as_text(lake):
    lake([launch(0, "' OR 1=1 --", command="found"), launch(1)])
    assert commands(user="' OR 1=1 --") == ["found"]

def test_writing_fails(lake, tmp_path):
    lake(LINES)
    target = tmp_path / "events" / "new.parquet"
    with _open_lake() as connection:
        for sql in (f"COPY (SELECT 1) TO '{target}'", "CREATE TABLE t (a INT)", "INSERT INTO t VALUES (1)", "DROP VIEW security_events",
                    "ATTACH 'x.db'", "SET enable_external_access = true", "SELECT 1; DROP VIEW security_events", ""):
            with pytest.raises(PermissionError):
                _select(connection, sql, {})
        assert not target.exists()
        # Even a SELECT can't leave the lake's folder, and that can't be switched back on
        for sql in ("SELECT * FROM read_text('/etc/hosts')", f"SELECT * FROM read_text('{tmp_path}/events.log')", "SELECT * FROM read_csv('https://example.com/x.csv')"):
            with pytest.raises(analyst_api.duckdb.Error):
                _select(connection, sql, {})
        with pytest.raises(analyst_api.duckdb.Error):
            connection.execute("SET enable_external_access = true")

def test_agentguard_can_wrap_every_function():
    """AgentGuard refuses *args, and arguments named like its own fields."""
    reserved = {"mandate", "mandate_token", "token", "agent_id", "task_id", "session_id"}
    for function in (list_alerts, get_alert, search_logs):
        parameters = inspect.signature(function).parameters
        assert not reserved & set(parameters)
        assert all(parameter.kind is parameter.POSITIONAL_OR_KEYWORD for parameter in parameters.values())
