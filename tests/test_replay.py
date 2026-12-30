"""Sends the engine's replay logs through the whole pipeline: a stream must raise the same alerts as the file does."""
from __future__ import annotations

import re
from collections import Counter

import pytest
from conftest import ROOT, entries, unfinished
from detection_engine.agent import agent_rules
from detection_engine.correlation import find_duplicates
from detection_engine.parsers import detect_parser
from detection_engine.rules import DetectionEngine, Timeline
from detection_engine.sigma_rules import load_rules

from security_lake.config import ALERT_STREAM, DLQ_STREAM
from security_lake.consumer import build_rules

RULES_DIR, REPLAY_DIR = ROOT / "rules" / "sigma", ROOT / "tests" / "replay"
SOURCES = {"aws": "cloudtrail", "web": "web", "proc": "windows", "win": "windows", "agent": "agent"}
AGENT_RULES = {rule.name for rule in agent_rules()}

def test_every_rule_has_replay_logs():
    rules = {rule.stem for rule in RULES_DIR.rglob("*.yml")} | AGENT_RULES
    assert {folder.name for folder in REPLAY_DIR.iterdir() if folder.is_dir()} == rules
    for rule in rules:
        assert sorted(file.stem for file in (REPLAY_DIR / rule).iterdir()) == ["attack", "benign"]

@pytest.mark.parametrize("log", sorted(REPLAY_DIR.glob("*/*.*")), ids=lambda log: f"{log.parent.name}-{log.stem}")
def test_stream_matches_file(client, run, monkeypatch, log):
    monkeypatch.chdir(ROOT)  # build_rules() finds the Sigma rules from here
    lines = [line for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    parser = detect_parser(lines)
    events = list(parser.parse(lines))
    found = DetectionEngine(build_rules()).run(Timeline(events))
    duplicates = {id(alert) for alert in find_duplicates(found)}

    hunter = run(log)
    sent = Counter((alert["rule"], alert["summary"]) for alert in entries(client, ALERT_STREAM))
    assert sent == Counter((alert.rule, alert.summary) for alert in found if id(alert) not in duplicates)

    if log.stem == "benign":
        assert not sent
    elif log.parent.name in AGENT_RULES:  # Python rules, which can need several events for one alert
        assert any(name == log.parent.name for name, _ in sent)
    else:
        rule = next(rule for rule in load_rules([RULES_DIR]) if rule.name == f"sigma:{log.parent.name}")
        assert all(rule.matches(event) for event in events)
        # When a Python rule catches the same event, only one of the two alerts is sent
        hidden = sum(alert.rule == rule.name for alert in found if id(alert) in duplicates)
        assert sum(n for (name, _), n in sent.items() if name == rule.name) + hidden == len(events)
        assert sum(sent.values()) >= len(events)

    assert len(entries(client, DLQ_STREAM)) == parser.error_count == 0
    assert unfinished(client) == 0
    stored = hunter.run_sql("SELECT source, raw FROM security_events")
    assert set(stored["source"]) == {SOURCES[re.split("[_-]", log.parent.name)[0]]}
    assert sorted(stored["raw"]) == sorted(lines)
