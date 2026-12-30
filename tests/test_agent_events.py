"""AgentGuard's audit log, from the producer to the hunt."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pyarrow.parquet as pq
import pytest
from conftest import ROOT, entries, unfinished

from security_lake.config import ALERT_STREAM, DLQ_STREAM
from security_lake.hunt import ThreatHunter

HUNT = (ROOT / "hunts" / "05_agent_rare_allowed_calls.sql").read_text(encoding="utf-8")
START = datetime(2026, 11, 2, tzinfo=timezone.utc)

def call(run: int, tool: str, resource: str | None, decision: str = "ALLOW", second: int = 0, **fields) -> str:
    return json.dumps({"timestamp": (START + timedelta(hours=run, seconds=second)).isoformat(), "agent_id": "helpdesk", "session_id": "worker",
                       "mandate_id": f"m{run}", "tool_name": tool, "resource_id": resource, "decision": decision, "reason": "Tier: READ", **fields})

def test_columns_alerts_and_no_dead_letters(client, run):
    hunter = run([call(1, "read_ticket", "TKT-1001; DROP TABLE users;--", "DENY", reason="Argument 'x'='y' failed scope regex 'z'"),
                  call(1, "read_ticket", "TKT-2001", "DENY", 1, reason="Resource 'TKT-2001' outside task scope"),
                  json.dumps({"timestamp": START.isoformat(), "agent_id": "helpdesk", "session_id": "old", "tool_name": "read_ticket",
                              "args_hash": "0", "decision": "ALLOW", "reason": "Tier: READ"})])  # The format before AgentGuard 1.1
    assert entries(client, DLQ_STREAM) == [] and unfinished(client) == 0
    rows = hunter.run_sql("SELECT source, user, action, outcome, session_id, resource_id, decision FROM security_events ORDER BY timestamp")
    assert rows.astype(object).where(rows.notna(), None).values.tolist() == [
        ["agent", "helpdesk", "read_ticket", "success", "old", None, "ALLOW"],
        ["agent", "helpdesk", "read_ticket", "failure", "worker", "TKT-1001; DROP TABLE users;--", "DENY"],
        ["agent", "helpdesk", "read_ticket", "failure", "worker", "TKT-2001", "DENY"]]
    alerts = {alert["rule"]: json.loads(alert["techniques"]) for alert in entries(client, ALERT_STREAM)}
    assert alerts == {"agent-out-of-scope": ["T1698"], "agent-repeated-denials": ["T1698"]}

def test_hunt_for_rare_calls(run):
    lines = [line for n in range(1, 11) for line in (call(n, "read_ticket", f"TKT-{n}"), call(n, "update_ticket", f"TKT-{n}", second=5))]
    lines += [call(5, "read_ticket", "PAYROLL", second=9),                          # Read after its own ticket
              call(6, "delete_user", "sha256:1", "HITL_APPROVED", 9),               # A rare tool, which a person let through
              call(7, "read_ticket", "BLOCKED", "DENY", 9), call(8, "format_disk", None, "HITL_REJECTED", 9)]
    lines += [call(n, "read_ticket", "HANDBOOK", second=7) for n in (1, 2, 3)]      # Often used, so not rare
    rows = run(lines).run_sql(HUNT)
    assert rows[["kind", "value", "runs", "runs_of_agent", "example_run"]].values.tolist() == [
        ["tool", "delete_user", 1, 10, "m6"], ["resource", "PAYROLL", 1, 10, "m5"], ["resource", "sha256:1", 1, 10, "m6"]]

@pytest.mark.parametrize("hunt", sorted(path.name for path in (ROOT / "hunts").iterdir()))
def test_hunts_run_on_a_lake_from_before_the_agent_columns(run, tmp_path, hunt):
    run(["Nov 27 10:15:02 web01 sshd[811]: Failed password for root from 198.51.100.7 port 51122 ssh2"])
    for file in (tmp_path / "events").rglob("*.parquet"):
        pq.write_table(pq.read_table(file, partitioning=None).drop(["session_id", "resource_id", "decision"]), file)
    hunter, text = ThreatHunter(f"{tmp_path}/events/**/*.parquet"), (ROOT / "hunts" / hunt).read_text(encoding="utf-8")
    assert (hunter.run_kql if hunt.endswith(".kql") else hunter.run_sql)(text).empty
