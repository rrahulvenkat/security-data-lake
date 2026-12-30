"""Writes an ATT&CK Navigator layer of the techniques that the rules and hunts look for.

    python -m security_lake.coverage

Open results/attack_coverage_layer.json at https://mitre-attack.github.io/attack-navigator/ (Open Existing Layer).
A technique in the layer means that a detection exists, not that every variant of the technique is caught.
"""
from __future__ import annotations

import inspect
import json
import re
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

import yaml
from detection_engine.agent import agent_rules
from detection_engine.correlation import ATTACK, CLOUD_LOGS_DISABLED, MORE_TECHNIQUES
from detection_engine.rules import Rule
from detection_engine.sigma_rules import load_rules
from detection_engine.web import rules_with_web
from detection_engine.windows import windows_rules

from security_lake.config import SIGMA_RULES_DIR

HUNTS_DIR, VALIDATED, LAYER = Path("hunts"), Path("coverage_validated.yml"), Path("results/attack_coverage_layer.json")

# From a layer exported by the hosted Navigator on 2026-12-30
VERSIONS = {"attack": "20", "navigator": "5.3.2", "layer": "4.5"}

SCORES = {
    1: ("Hunt only", "#c6dbef"),
    2: ("Real-time rule only", "#6baed6"),
    3: ("Rule and hunt", "#2171b5"),
    4: ("Caught in real data", "#41ab5d"),
}
TECHNIQUE = r"T\d{4}(?:\.\d{3})?"

def rule_techniques(rule: Rule) -> set[str]:
    techniques = {ATTACK[rule.name][0], *MORE_TECHNIQUES.get(rule.name, ())} - {"-"} if rule.name in ATTACK else set()
    if rule.name == "cloud-sensitive-action":
        techniques.add(CLOUD_LOGS_DISABLED[0])  # The engine gives this rule's alerts another technique when logs are switched off
    return techniques

def hunt_techniques(hunt: Path) -> set[str]:
    """The IDs in a hunt's "MITRE ATT&CK:" line. Raises ValueError if there are none, or one is malformed."""
    header = re.search(r"^(?:--|//)\s*MITRE ATT&CK:(.*)$", hunt.read_text(encoding="utf-8"), re.MULTILINE)
    if not header:
        raise ValueError('has no "MITRE ATT&CK:" line')
    words = re.findall(r"\bT\d[\w.]*", header[1])
    if malformed := [word for word in words if not re.fullmatch(TECHNIQUE, word)]:
        raise ValueError(f"has a malformed technique ID: {', '.join(malformed)}")
    if not words:
        raise ValueError('names no technique in its "MITRE ATT&CK:" line')
    return set(words)

def build_layer(sigma_dir: Path, hunts_dir: Path, python_rules: Iterable[Rule] = (), validated: Iterable[dict] = ()) -> tuple[dict, list[str]]:
    """Returns the layer, and a list of what had to be skipped."""
    rules: dict[str, list[str]] = defaultdict(list)  # Technique -> what detects it
    hunts: dict[str, list[str]] = defaultdict(list)
    problems = []

    # Only rules that the worker loads count. ATTACK also names rules that it doesn't
    for rule in python_rules:
        file = Path(inspect.getsourcefile(type(rule))).name
        for technique in rule_techniques(rule):
            rules[technique].append(f"rule {rule.name} (log-detection-engine, detection_engine/{file})")
    for file in sorted(sigma_dir.rglob("*.yml")):
        for technique in rule_techniques(load_rules([file])[0]):
            rules[technique].append(f"rule {file.name}")
    for hunt in sorted(file for file in hunts_dir.iterdir() if file.suffix in {".sql", ".kql"}):
        try:
            for technique in hunt_techniques(hunt):
                hunts[technique].append(f"hunt {hunt.name}")
        except ValueError as error:
            problems.append(f"{hunt.name} {error}")

    evidence: dict[str, list[str]] = defaultdict(list)
    for entry in validated:
        technique, caught_by = entry["technique"], entry["caught_by"]
        source = f"{caught_by.removeprefix('sigma:')}.yml" if caught_by.startswith("sigma:") else caught_by
        if not any(source == name.split()[1] for name in rules[technique] + hunts[technique]):
            problems.append(f"{caught_by} does not detect {technique}, although the validated list says so")
        elif "://" not in entry["evidence"] and not Path(entry["evidence"]).is_file():
            problems.append(f"the evidence for {technique}, {entry['evidence']}, does not exist")
        else:
            evidence[technique].append(f"caught in real data by {source}: {entry['evidence']}")

    techniques = []
    for technique in sorted(technique for technique in {*rules, *hunts} if rules[technique] or hunts[technique]):
        score = 4 if evidence[technique] else 3 if rules[technique] and hunts[technique] else 2 if rules[technique] else 1
        techniques.append({
            "techniqueID": technique,
            "score": score,
            "color": SCORES[score][1],
            "comment": "\n".join([*sorted(rules[technique]), *hunts[technique], *evidence[technique]]),
            "enabled": True,
        })
    layer = {
        "name": "security-data-lake detection coverage",
        "versions": VERSIONS,
        "domain": "enterprise-attack",
        "description": "Techniques with a detection in security-data-lake. It does not mean that every variant is caught. "
                       "Generated by python -m security_lake.coverage",
        "layout": {"layout": "side", "showID": True, "showName": True, "expandedSubtechniques": "annotated"},
        "techniques": techniques,
        "legendItems": [{"label": f"{score}: {label}", "color": color} for score, (label, color) in SCORES.items()],
    }
    return layer, problems

def main() -> None:
    validated = yaml.safe_load(VALIDATED.read_text(encoding="utf-8")) or []
    layer, problems = build_layer(SIGMA_RULES_DIR, HUNTS_DIR, rules_with_web() + windows_rules() + agent_rules(), validated)
    LAYER.parent.mkdir(exist_ok=True)
    LAYER.write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")
    for problem in problems:
        print(f"[COVERAGE] Skipped: {problem}")
    counts = {label: sum(t["score"] == score for t in layer["techniques"]) for score, (label, _) in SCORES.items()}
    print(f"[COVERAGE] {len(layer['techniques'])} techniques in {LAYER}: " + ", ".join(f"{n} {label.lower()}" for label, n in counts.items()))

if __name__ == "__main__":
    main()
