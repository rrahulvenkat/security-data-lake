"""Runs translated queries on DuckDB, because SQL that looks right can still fail or match the wrong rows."""
from __future__ import annotations

from pathlib import Path

import duckdb
import pytest

from security_lake.kql import kql_to_sql

HUNTS_DIR = Path(__file__).parents[1] / "hunts"

@pytest.fixture(scope="module")
def con():
    con = duckdb.connect(":memory:")
    con.execute(r"""
        CREATE TABLE security_events AS SELECT * FROM (VALUES
            (1, 'windows',    'h1', 'powershell.exe', 'powershell -ENC aQBlAHgA==', 'ann',      '10.0.0.1', NULL),
            (2, 'windows',    'h1', 'cmd.exe',        'set X=%TEMP% | iex',         'SYSTEM',   '10.0.0.1', NULL),
            (3, 'windows',    'h2', 'rundll32.exe',   'C:\temp\rundll32.exe',       NULL,       '10.0.0.2', NULL),
            (4, 'windows',    'h2', 'net.exe',        'net user o''brien',          'o''brien', '10.0.0.2', NULL),
            (5, 'cloudtrail', NULL, NULL,             NULL,                         'eve',      '10.0.0.3', 'AttachUserPolicy'),
            (6, 'cloudtrail', NULL, NULL,             NULL,                         'mallory',  '10.0.0.4', 'StopLogging')
        ) t(id, source, host, process, command_line, "user", src_ip, event)
    """)
    return con

def ids(con, kql: str) -> list[int]:
    return [row[0] for row in con.execute(kql_to_sql(f"{kql}\n| project id")).fetchall()]

@pytest.mark.parametrize("condition, expected", [
    ('source == "cloudtrail"', [5, 6]),
    ("source == 'cloudtrail'", [5, 6]),
    ('source in ("cloudtrail", "ssh")', [5, 6]),
    ('source == "windows" and command_line contains "-enc"', [1]),
    ('process =~ "CMD.EXE"', [2]),
    ('process == "CMD.EXE"', []),
    # KQL syntax and SQL wildcards inside quotes are plain text
    ('command_line contains "| iex"', [2]),
    ('command_line contains "=="', [1]),
    ('command_line contains "%temp%"', [2]),
    ('command_line contains "o\'brien"', [4]),
    # Windows paths: escaped, verbatim and unescaped
    (r'command_line contains "C:\\temp"', [3]),
    (r'command_line contains @"C:\temp"', [3]),
    (r'command_line contains "C:\temp"', [3]),
    (r'user == "\u0061nn"', [1]),
    ("command_line == @'net user o''brien'", [4]),
    # A missing value counts as "", so negative filters keep it
    ('user == ""', [3]),
    ('user != ""', [1, 2, 4, 5, 6]),
    ('user != "SYSTEM"', [1, 3, 4, 5, 6]),
    ('process !~ "CMD.EXE"', [1, 3, 4, 5, 6]),
    ('process !~ ("CMD.EXE")', [1, 3, 4, 5, 6]),
    ("user != process", [1, 2, 3, 4, 5, 6]),
    ("process == host", [5, 6]),
    ('user in ("", "SYSTEM")', [2, 3]),
    ('not(user in ("", "SYSTEM"))', [1, 4, 5, 6]),
    ('not(user in ("SYSTEM"))', [1, 3, 4, 5, 6]),
    ('not(user == "SYSTEM")', [1, 3, 4, 5, 6]),
    ('not(command_line contains "temp") and source == "cloudtrail"', [5, 6]),
    ('not(id in (2, 3) and user == "SYSTEM")', [1, 3, 4, 5, 6]),
    # "or" stays inside its own where step
    ('process == "net.exe" or process == "cmd.exe" | where user == "SYSTEM"', [2]),
    # Comments are ignored
    ('source == "cloudtrail" // | where user == "eve"', [5, 6]),
])
def test_text_filters(con, condition, expected):
    assert sorted(ids(con, f"SecurityEvents | where {condition}")) == expected

@pytest.mark.parametrize("where", ['where\n    source == "cloudtrail"', 'where(source == "cloudtrail")'])
def test_where_layout(con, where):
    assert sorted(ids(con, f"SecurityEvents\n| {where}")) == [5, 6]

@pytest.mark.parametrize("operator", ["sort by", "order by"])
def test_sorting(con, operator):
    assert ids(con, f"SecurityEvents | {operator} id desc | take 2") == [6, 5]

@pytest.mark.parametrize("steps, expected", [
    ('order by id desc | take 2 | where user == "eve" | project id', [(5,)]),
    ("order by id desc | take 2 | sort by id asc | project id", [(5,), (6,)]),
    ("limit 3 | summarize count()", [(3,)]),
    ("summarize count() by source | where count_ > 2", [("windows", 4)]),
    ("summarize count() by source | summarize count()", [(2,)]),
    ('summarize countif(user != "SYSTEM")', [(5,)]),
    ('where user == "nobody" | summarize countif(user != "SYSTEM")', [(0,)]),
    # KQL sorts downwards by default, and a missing value is the lowest
    ("sort by id | take 1 | project id", [(6,)]),
    ("sort by user asc | take 1 | project id", [(3,)]),
    ('where source == "cloudtrail" | summarize count();', [(2,)]),
])
def test_steps_run_in_order(con, steps, expected):
    assert con.execute(kql_to_sql(f"SecurityEvents | {steps}")).fetchall() == expected

@pytest.mark.parametrize("query", [
    'where source == "windows" | take 5',  # No table name
    "SecurityEvents | top 5 by id",
    "SecurityEvents | distinct source",
    'SecurityEvents | project source = "AWS"',
    'SecurityEvents | where process has "cmd"',
    'SecurityEvents | where process !contains "cmd"',
    "SecurityEvents | where id !in (1, 2)",
    "SecurityEvents | where process !~ host",
    'SecurityEvents | where substring(user, 0, 3) == "eve"',
    'SecurityEvents | project ["user"]',
    'SecurityEvents | where user == "e""ve"',
])
def test_unsupported_kql_is_an_error(con, query):
    with pytest.raises((ValueError, duckdb.Error)):
        con.execute(kql_to_sql(query))

@pytest.mark.parametrize("hunt", sorted(HUNTS_DIR.glob("*.kql")), ids=lambda path: path.name)
def test_hunts_run(con, hunt):
    con.execute(kql_to_sql(hunt.read_text(encoding="utf-8")))
