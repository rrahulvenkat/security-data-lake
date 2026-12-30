"""The ATT&CK layer: a technique's score follows from what detects it."""
from __future__ import annotations

import json
import re

import pytest
import yaml
from conftest import ROOT
from detection_engine.agent import agent_rules
from detection_engine.web import rules_with_web
from detection_engine.windows import windows_rules

from security_lake.consumer import build_rules
from security_lake.coverage import HUNTS_DIR, LAYER, VALIDATED, build_layer, hunt_techniques

RULE = """
title: Test rule
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: test
    condition: selection
level: high
tags:
    - attack.{technique}
"""

@pytest.fixture
def folders(tmp_path):
    """One Sigma rule for T1105 and one hunt for T1071."""
    rules, hunts = tmp_path / "rules", tmp_path / "hunts"
    rules.mkdir()
    hunts.mkdir()
    (rules / "download.yml").write_text(RULE.format(technique="t1105"))
    (hunts / "01_beacons.sql").write_text("-- MITRE ATT&CK: T1071 (Application Layer Protocol)\nSELECT 1")
    return rules, hunts

def scores(layer: dict) -> dict[str, int]:
    return {technique["techniqueID"]: technique["score"] for technique in layer["techniques"]}

def test_rule_and_hunt_scores(folders):
    layer, problems = build_layer(*folders)
    assert scores(layer) == {"T1105": 2, "T1071": 1}
    assert not problems
    assert {technique["comment"] for technique in layer["techniques"]} == {"rule download.yml", "hunt 01_beacons.sql"}

def test_rule_with_hunt_scores_3(folders):
    rules, hunts = folders
    (hunts / "02_downloads.kql").write_text("// MITRE ATT&CK: T1105\nSecurityEvents")
    assert scores(build_layer(rules, hunts)[0]) == {"T1105": 3, "T1071": 1}

@pytest.mark.parametrize("header, problem", [
    ("-- Hypothesis: something", 'has no "MITRE ATT&CK:" line'),
    ("-- MITRE ATT&CK:", "names no technique"),
    ("-- MITRE ATT&CK: T1059, T10", "malformed technique ID: T10"),
    ("-- MITRE ATT&CK: T1098.1", "malformed technique ID: T1098.1"),
])
def test_bad_hunt_header_is_reported_and_skipped(folders, header, problem):
    rules, hunts = folders
    (hunts / "02_bad.sql").write_text(f"{header}\nSELECT 1")
    layer, problems = build_layer(rules, hunts)
    assert scores(layer) == {"T1105": 2, "T1071": 1}
    assert len(problems) == 1 and "02_bad.sql" in problems[0] and problem in problems[0]

def test_validated_scores_4(folders, tmp_path):
    evidence = tmp_path / "results.md"
    evidence.touch()
    entry = {"technique": "T1105", "caught_by": "sigma:download", "evidence": str(evidence)}
    layer, problems = build_layer(*folders, validated=[entry])
    assert scores(layer) == {"T1105": 4, "T1071": 1} and not problems

@pytest.mark.parametrize("change", [{"technique": "T1003"}, {"caught_by": "01_beacons.sql"}, {"evidence": "missing.md"}])
def test_wrong_validated_entry_is_reported(folders, tmp_path, change):
    entry = {"technique": "T1105", "caught_by": "sigma:download", "evidence": "https://example.com/results", **change}
    layer, problems = build_layer(*folders, validated=[entry])
    assert scores(layer) == {"T1105": 2, "T1071": 1} and len(problems) == 1

def test_project_layer(monkeypatch):
    """The committed layer is what the rules and hunts give now, and names only rules that the worker loads."""
    monkeypatch.chdir(ROOT)
    python_rules = rules_with_web() + windows_rules() + agent_rules()
    layer, problems = build_layer(ROOT / "rules" / "sigma", HUNTS_DIR, python_rules, yaml.safe_load(VALIDATED.read_text(encoding="utf-8")))
    assert not problems
    assert layer == json.loads(LAYER.read_text(encoding="utf-8")), "run python -m security_lake.coverage"

    found = scores(layer)
    assert "T1046" not in found  # The engine's port-scan rule isn't loaded here
    assert found["T1685.002"] == 4
    assert found["T1698"] == 4 and found["T1550.001"] == 2  # The rules on AI agents
    assert hunt_techniques(HUNTS_DIR / "03_cloudtrail_priv_esc.kql") <= set(found)
    named = {name.removeprefix("sigma:").removesuffix(".yml") for t in layer["techniques"] for name in re.findall(r"^rule (\S+)", t["comment"], re.M)}
    assert named <= {rule.name.removeprefix("sigma:") for rule in build_rules()}
