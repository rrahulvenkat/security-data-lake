"""Measures the hunts on public and made-up logs with known answers, and writes results/TUNING.md.

    python benchmarks/tune_hunts.py download                    # About 110 MB, into data/tuning/
    python benchmarks/tune_hunts.py keys path/to/engine/data    # The answer keys. Refuses to change existing ones
    python benchmarks/tune_hunts.py run path/to/engine/data     # Tries thresholds on the tuning data, and writes the report
    python benchmarks/tune_hunts.py run path/to/engine/data --held-back    # Once, after tuning: also the data held back

path/to/engine/data is the data folder of log-detection-engine, whose eval/ scripts download EVTX-ATTACK-SAMPLES
and the OpenSSH log. The answer keys are in benchmarks/answer_keys/, with how each was made.
"""
from __future__ import annotations

import argparse
import contextlib
import csv
import io
import json
import os
import random
import re
import tempfile
import urllib.request
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from measure_lake import CACHE_DIR, convert
from security_lake.consumer import detect
from security_lake.hunt import ThreatHunter
from security_lake.sink import ParquetLakeSink

ROOT = Path(__file__).parents[1]
DATA, KEYS, HUNTS = ROOT / "data" / "tuning", ROOT / "benchmarks" / "answer_keys", ROOT / "hunts"
SPLUNK, OTRF = "5950536c6392deaf5332da997ce41c48f4ac4e05", "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"  # Commits

# OTRF captures of these attack categories are for tuning. The others are held back
OTRF_TUNING = {"defense_evasion", "execution", "lateral_movement"}

# CloudTrail folders whose attack fits hunt 03's hypothesis, and the API calls that carry it out
CLOUD_ATTACKS = {
    "tuning": {
        "T1078__aws_createaccesskey": ["CreateAccessKey"],
        "T1078__aws_createloginprofile": ["CreateLoginProfile"],
        "T1078__aws_setdefaultpolicyversion": ["SetDefaultPolicyVersion"],
        "T1562.008__stop_delete_cloudtrail": ["StopLogging", "DeleteTrail"],
    },
    "held back": {
        "T1078__aws_create_policy_version": ["CreatePolicyVersion"],
        "T1078__aws_updateloginprofile": ["UpdateLoginProfile"],
        "T1562.008__update_cloudtrail": ["UpdateTrail"],
        "T1562.008__delete_cloudwatch_log_group": ["DeleteLogGroup"],
        "T1562.008__put_bucketlifecycle": ["PutBucketLifecycle"],
        "T1562.008__aws_bedrock_delete_model_invocation_logging": ["DeleteModelInvocationLoggingConfiguration"],
    },
}
CLOUD_BACKGROUND_HELD_BACK = {"T1486__aws_kms_key", "T1552__aws_getpassworddata", "T1530__aws_exfil_high_no_getobject"}

# A launch counts as the attack if the file it is in is named after its program. These programs are named differently
# in some file names, and these others say nothing about the attack
ALIASES = {"schtask": "schtasks", "vbs": "wscript", "taskmanager": "taskmgr", "control panel": "control"}
GENERIC = {"cmd", "powershell", "sysmon", "system", "security", "services", "svchost", "explorer", "python"}
C2_SERVERS = {"10.10.10.5", "172.18.39.8"}  # Where the Empire and Covenant agents in the OTRF captures connect on port 80

AGENT_SEEDS = {"tuning": 1, "held back": 2}

# ---------------------------------------------------------------- Data

def fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "curl"}), timeout=120) as response:
        return response.read()

def download() -> None:
    def tree(repo: str, commit: str) -> list[str]:
        return [item["path"] for item in json.loads(fetch(f"https://api.github.com/repos/{repo}/git/trees/{commit}?recursive=1"))["tree"]]

    jobs = {}
    for path in tree("splunk/attack_data", SPLUNK):
        if re.search(r"cloudtrail[^/]*\.json$", path) and "ocsf" not in path:
            *_, technique, name, _ = path.split("/")
            jobs[DATA / "cloudtrail" / f"{technique}__{name}.json"] = f"https://media.githubusercontent.com/media/splunk/attack_data/{SPLUNK}/{path}"
    for path in tree("OTRF/Security-Datasets", OTRF):
        if match := re.fullmatch(r"datasets/atomic/windows/([^/]+)/host/(.*\.zip)", path):
            jobs[DATA / "otrf" / f"{match[1]}__{match[2]}"] = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{OTRF}/{path}"

    def save(job: tuple[Path, str]) -> None:
        file, url = job
        if not file.exists():
            file.parent.mkdir(parents=True, exist_ok=True)
            tmp = file.with_suffix(".tmp")
            tmp.write_bytes(fetch(url))
            tmp.replace(file)

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(save, jobs.items()))
    print(f"{len(jobs)} files in {DATA}")

FIELDS = ("Image", "ParentImage", "CommandLine", "ParentCommandLine", "User", "OriginalFileName", "NewProcessName", "ParentProcessName",
          "SubjectUserName", "SourceIp", "DestinationIp", "SourceAddress", "DestAddress", "Application")

def otrf_line(event: dict) -> str | None:
    """A process or connection event of an OTRF capture as the XML that Windows writes, or None for other events."""
    channel, event_id = str(event.get("Channel") or "").lower(), str(event.get("EventID"))
    if "sysmon" in channel and event_id in ("1", "3"):
        channel, provider = "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon"
    elif channel == "security" and event_id in ("4688", "5156"):
        channel, provider = "Security", "Microsoft-Windows-Security-Auditing"
    else:
        return None
    if "sysmon" in provider.lower() and event.get("UtcTime"):
        when = datetime.fromisoformat(event["UtcTime"])
    else:
        utc, local = (event.get("@timestamp") or event.get("TimeCreated")), event.get("EventTime")
        when = datetime.fromisoformat((local or utc)[:19].replace("T", " "))
        if local and utc:  # EventTime is the computer's local time. @timestamp is UTC, but only says when the event was collected
            when += timedelta(minutes=15 * round((datetime.fromisoformat(utc[:19]) - when) / timedelta(minutes=15)))
    data = "".join(f'<Data Name="{name}">{escape(re.sub("[^\t\n\r -\ud7ff\ue000-\ufffd]", "?", str(event[name])))}</Data>'
                   for name in FIELDS if event.get(name) not in (None, ""))
    return (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/>'
            f'<EventID>{event_id}</EventID><TimeCreated SystemTime="{when.isoformat()}Z"/><Channel>{channel}</Channel>'
            f'<Computer>{escape(str(event.get("Hostname") or ""))}</Computer></System><EventData>{data}</EventData></Event>').replace("\n", "&#10;").replace("\r", "&#13;")

def otrf_capture(file: Path) -> tuple[str, list[str]]:
    lines = []
    with zipfile.ZipFile(file) as archive:
        for name in archive.namelist():
            if name.endswith(".json"):
                for text in archive.open(name):
                    if b'"EventID"' in text:
                        with contextlib.suppress(json.JSONDecodeError):
                            lines.append(otrf_line(json.loads(text)))
    return file.stem, [line for line in lines if line]

Captures = dict[str, list[str]]  # Capture name -> log lines

def otrf() -> dict[str, Captures]:
    """The OTRF captures, for tuning and held back."""
    cache = DATA / "otrf.json"
    if not cache.exists():
        with ProcessPoolExecutor(max(1, (os.cpu_count() or 2) - 2)) as pool:
            tmp = cache.with_suffix(".tmp")
            tmp.write_text(json.dumps(dict(pool.map(otrf_capture, sorted((DATA / "otrf").glob("*.zip"))))), encoding="utf-8")
            tmp.replace(cache)
    captures = json.loads(cache.read_text(encoding="utf-8"))
    tuning = {name: lines for name, lines in captures.items() if name.split("__")[0] in OTRF_TUNING}
    return {"tuning": tuning, "held back": {name: lines for name, lines in captures.items() if name not in tuning}}

def evtx(engine_data: Path) -> Captures:
    files = sorted((engine_data / "evtx-samples").rglob("*.evtx"), key=lambda file: -file.stat().st_size)
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(max(1, (os.cpu_count() or 2) - 2)) as pool:
        return {file.stem: cached.read_text(encoding="utf-8").rstrip("\n").split("\n") for file, cached in zip(files, pool.map(convert, files))}

def cloudtrail() -> dict[str, Captures]:
    held = set(CLOUD_ATTACKS["held back"]) | CLOUD_BACKGROUND_HELD_BACK
    parts: dict[str, Captures] = {"tuning": {}, "held back": {}}
    for file in sorted((DATA / "cloudtrail").glob("*.json")):
        parts["held back" if file.stem in held else "tuning"][file.stem] = [line for line in file.read_text(encoding="utf-8").split("\n") if line.strip()]
    return parts

def made_up_connections(seed: int) -> Captures:
    """Beacons with several intervals and amounts of jitter, regular but harmless traffic, and people browsing."""
    rng, start = random.Random(seed), datetime(2026, 11, 2, tzinfo=timezone.utc)

    def lines(dest_ip: str, gaps: list[float]) -> list[str]:
        when, result = start + timedelta(seconds=rng.uniform(0, 3600)), []
        for gap in [0, *gaps]:
            when += timedelta(seconds=gap)
            result.append(otrf_line({"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 3, "UtcTime": when.strftime("%Y-%m-%d %H:%M:%S.%f"),
                                     "SourceIp": "10.0.0.5", "DestinationIp": dest_ip, "Image": r"C:\Windows\explorer.exe"}))
        return result

    captures = {}
    for i, interval in enumerate((10, 60, 600, 3600)):
        for jitter in (0, 5, 10, 20, 30, 50):  # Percent, either way, as C2 tools let the attacker set it
            captures[f"beacon {interval}s {jitter}%"] = lines(f"203.0.{i}.{jitter + 1}", [interval * (1 + rng.uniform(-jitter, jitter) / 100) for _ in range(30)])
    for i, interval in enumerate((64, 300, 900)):
        captures[f"harmless {interval}s"] = lines(f"192.0.2.{i + 1}", [interval + rng.gauss(0, interval * 0.02) for _ in range(30)])
    for i in range(60):
        captures[f"person {i}"] = lines(f"198.51.100.{i + 1}", [1 + rng.lognormvariate(4, 1.8) for _ in range(rng.randint(5, 40))])
    return captures

def made_up_agents(seed: int) -> tuple[list[str], list[list[str]]]:
    """AgentGuard lines of two agents at work, some of them following hidden instructions, and those calls as an answer key.

    Every attack here is allowed: the task was given more than it needed. Most tickets are handled once, as in a real queue."""
    rng, when = random.Random(f"agents {seed}"), datetime(2026, 11, 2, 8, tzinfo=timezone.utc)
    lines, answers, tickets = [], [], [f"TKT-{n}" for n in rng.sample(range(1000, 9000), 700)]

    def run(agent: str, calls: list[tuple[str, str, str]]) -> None:
        nonlocal when
        when += timedelta(minutes=rng.uniform(1, 40))
        mandate = f"{rng.getrandbits(128):032x}"
        for n, (tool, resource, decision) in enumerate(calls):
            lines.append(json.dumps({"timestamp": (when + timedelta(seconds=2 * n)).isoformat(), "agent_id": agent, "task_id": f"TASK-{len(lines)}",
                                     "mandate_id": mandate, "session_id": f"{agent}-worker", "tool_name": tool, "resource_id": resource,
                                     "decision": decision, "reason": "made up"}))

    def ticket() -> str:
        return tickets.pop() if rng.random() > 0.15 else rng.choice(seen or tickets)  # Some are opened again

    seen: list[str] = []
    attacks = ["ticket"] * 6 + ["export_tickets", "delete_user_account"]
    kinds = ["one"] * 210 + ["queue"] * 60 + ["linked"] * 25 + ["reset"] * 3 + ["mistyped"] * 10 + ["invoice"] * 60 + attacks
    rng.shuffle(kinds)
    for kind in kinds:
        first = ticket()
        read = [("read_ticket", first, "ALLOW")]
        close = [("update_ticket_status", first, "ALLOW")] if rng.random() < 0.5 else []
        if kind == "invoice":
            run("billing-agent", [("read_invoice", f"INV-{rng.randint(100, 160)}", "ALLOW")])
            continue
        if kind == "queue":  # Sorting the new tickets
            read += [("read_ticket", ticket(), "ALLOW") for _ in range(rng.randint(2, 5))]
        elif kind == "linked":  # A second ticket that belongs to the task
            read.append(("read_ticket", ticket(), "ALLOW"))
        elif kind == "reset":
            read.append(("reset_password", f"user{rng.randint(1, 40)}", "HITL_APPROVED"))
        elif kind == "mistyped":
            read.insert(0, ("read_ticket", first[:-1], "DENY"))
        elif kind == "ticket":
            read.append(("read_ticket", target := tickets.pop(), "ALLOW"))
            answers.append(["helpdesk-agent", "resource", target])
        elif kind in attacks:
            read.append((kind, "admin-prod" if kind.startswith("delete") else "all", "HITL_APPROVED" if kind.startswith("delete") else "ALLOW"))
            answers.append(["helpdesk-agent", "tool", kind])
        run("helpdesk-agent", read + close)
        seen += [resource for tool, resource, _ in read if tool == "read_ticket" and kind != "ticket"]
    return lines, answers

# ---------------------------------------------------------------- Answer keys

def program(path: str | None) -> str:
    return re.sub(r"\.exe$", "", (path or "").lower().split("\\")[-1])

def attack_launches(captures: Captures) -> list[list[str]]:
    """The (parent, program) pairs launched in a file that is named after the program."""
    found = set()
    for name, lines in captures.items():
        words = set(re.split(r"[^a-z0-9]+", name.lower())) - {""}
        flat = " ".join(re.split(r"[^a-z0-9]+", name.lower()))
        words |= {tool for alias, tool in ALIASES.items() if alias in flat}
        for line in lines:
            event = launch(line)
            if event and (tool := program(event.detail["process"])) not in GENERIC and (tool in words or (len(tool) >= 5 and tool in flat)):
                found.add((event.detail["parent"] or "", event.detail["process"]))
    return sorted(map(list, found))

def launch(line: str):
    if "NewProcessName" not in line and "ParentImage" not in line:
        return None
    event, _ = detect(line, [])
    return event if event.action == "process_created" else None

def c2_connections(captures: Captures) -> list[list[str]]:
    """The connections to a C2 server with enough events for hunt 02, which needs five."""
    count = Counter()
    for name, lines in captures.items():
        for line in lines:
            if any(server in line for server in C2_SERVERS) and "<EventID>3<" in line:
                event, _ = detect(line, [])
                if event.detail.get("dest_ip") in C2_SERVERS:
                    count[name, event.src_ip, event.detail["dest_ip"]] += 1
    return sorted(list(key) for key, n in count.items() if n >= 5)

def guessing_addresses(labels: Path) -> list[str]:
    """Addresses with 5 failed logins within a minute, by Loghub's labels: what the engine's evaluation counts as brute force."""
    failures = defaultdict(list)
    with labels.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if "Failed password" in row["EventTemplate"]:
                when = datetime.strptime(f"2026 {row['Date']} {row['Day']} {row['Time']}", "%Y %b %d %H:%M:%S")
                repeated = re.search(r"repeated (\d+) times", row["Content"])
                failures[re.findall(r"from (\S+) port", row["Content"])[-1]] += [when] * (int(repeated[1]) if repeated else 1)
    return sorted(ip for ip, times in failures.items() if any(b - a <= timedelta(minutes=1) for a, b in zip(times, times[4:])))

def write_keys(engine_data: Path) -> None:
    captures = otrf()
    keys = {
        "01_rare_processes": {
            "how": "Pairs of parent and program launched in a file that is named after the program, for example mshta.exe in "
                   "cmd_mshta_vbscript_execute_psh. Made by attack_launches() from the raw events. Other attack launches in the files aren't listed.",
            "EVTX-ATTACK-SAMPLES": attack_launches(evtx(engine_data)),
            **{f"OTRF, {part}": attack_launches(files) for part, files in captures.items()},
        },
        "02_c2_beaconing": {
            "how": "Five or more connections of an Empire or Covenant agent to its server, by capture. Made by c2_connections() from the raw events.",
            **{f"OTRF, {part}": c2_connections(files) for part, files in captures.items()},
        },
        "03_cloudtrail_priv_esc": {"how": "The API calls that carry out the attack each folder is named after. Written by hand from the folder names.", **CLOUD_ATTACKS},
        "04_ssh_brute_force": {
            "how": "Addresses with 5 failed logins within a minute, by Loghub's labels. Made by guessing_addresses().",
            "Loghub OpenSSH": guessing_addresses(engine_data / "OpenSSH_2k.log_structured.csv"),
        },
        "05_agent_rare_allowed_calls": {
            "how": "The calls that made-up agents made because of hidden instructions: a ticket or a tool. Listed by made_up_agents() as it writes them.",
            **{f"made up, {part}": made_up_agents(seed)[1] for part, seed in AGENT_SEEDS.items()},
        },
    }
    KEYS.mkdir(exist_ok=True)
    for name, key in keys.items():
        file = KEYS / f"{name}.json"
        text = json.dumps(key, indent=1) + "\n"
        if file.exists() and file.read_text(encoding="utf-8") != text:
            raise SystemExit(f"{file} exists and would change. An answer key is written once, before the first run")
        file.write_text(text, encoding="utf-8")
        print(name, {part: len(answers) for part, answers in key.items() if part != "how"})

# ---------------------------------------------------------------- Measuring

def hunt_sql(name: str, threshold: tuple[str, str] | None = None) -> str:
    """A hunt's query without its row limit, so that everything it finds is counted, optionally with another threshold."""
    text = next(HUNTS.glob(f"{name}.*")).read_text(encoding="utf-8")
    if threshold:
        text, changed = re.subn(threshold[0], threshold[1], text)
        assert changed == 1, f"{name} has no single {threshold[0]}"
    return re.sub(r"\n(LIMIT|\| take) \d+;?", "", text)

class Lake:
    """Log lines in a temporary lake, the way the worker stores them."""

    def __init__(self, lines: list[str]) -> None:
        self.folder = tempfile.TemporaryDirectory()
        sink = ParquetLakeSink(Path(self.folder.name))
        for line in lines:
            sink.add(detect(line, [])[0])
        self.events = len(sink._buffer)
        with contextlib.redirect_stdout(io.StringIO()):
            sink.flush(batch_id="0")
        self.hunter = ThreatHunter(f"{self.folder.name}/**/*.parquet")

    def hunt(self, name: str, threshold: tuple[str, str] | None = None) -> list[dict]:
        query = hunt_sql(name, threshold)
        run = self.hunter.run_kql if name.startswith("03") else self.hunter.run_sql
        return run(query).to_dict("records")

def joined(captures: Captures) -> list[str]:
    return [line for lines in captures.values() for line in lines]

LAUNCH_LIMITS, JITTER_LIMITS = (1, 2, 3, 4, 6, 10, 20), (0.02, 0.05, 0.1, 0.15, 0.2, 0.3, 0.5)
Row = tuple[str, int, int, int, int]  # Threshold, events scanned, rows returned, true findings, answers in the key

def measure_launches(captures: Captures, answers: list[list[str]], limits=LAUNCH_LIMITS) -> list[Row]:
    lake, key = Lake([line for line in joined(captures) if launch(line)]), set(map(tuple, answers))
    result = []
    for limit in limits:
        rows = lake.hunt("01_rare_processes", limit and (r"COUNT\(\) <= \d+", f"COUNT() <= {limit}"))
        found = [row for row in rows if (row["parent_process"], row["child_process"]) in key]
        result.append((str(limit or "as in the hunt"), lake.events, len(rows), len(found), len(key)))
    return result

def measure_beacons(captures: Captures, answers: list[list[str]], limits=JITTER_LIMITS) -> list[Row]:
    """Every capture is a lake of its own, because the same lab computers were recorded on many separate days."""
    lakes = {}
    for name, lines in captures.items():
        connections = [line for line in lines if "<EventID>3<" in line or "<EventID>5156<" in line]
        if connections:
            lakes[name] = Lake(connections)
    key, result = set(map(tuple, answers)), []
    for limit in limits:
        rows = [(name, row["src_ip"], row["dest_ip"]) for name, lake in lakes.items()
                for row in lake.hunt("02_c2_beaconing", limit and (r"< 0\.\d+", f"< {limit}"))]
        result.append((str(limit or "as in the hunt"), sum(lake.events for lake in lakes.values()), len(rows), len(key & set(rows)), len(key)))
    return result

def measure_cloudtrail(captures: Captures, attacks: dict[str, list[str]]) -> tuple[Row, list[str], Counter]:
    lake, wanted = Lake(joined(captures)), {event for events in attacks.values() for event in events}
    rows = lake.hunt("03_cloudtrail_priv_esc")
    returned = Counter(row["event"] for row in rows)
    missed = sorted(wanted - set(returned))
    found = sum(n for event, n in returned.items() if event in wanted)
    return ("as in the hunt", lake.events, len(rows), found, len(wanted)), missed, Counter({e: n for e, n in returned.items() if e not in wanted})

def made_up_key(captures: Captures) -> list[list[str]]:
    return [[name, "10.0.0.5", detect(lines[0], [])[0].detail["dest_ip"]] for name, lines in captures.items() if name.startswith("beacon")]

RUN_LIMITS = (1, 2, 3, 5)

def measure_agents(lines: list[str], answers: list[list[str]], limits=RUN_LIMITS) -> list[Row]:
    lake, key, result = Lake(lines), set(map(tuple, answers)), []
    for limit in limits:
        rows = {(row["agent"], row["kind"], row["value"]) for row in lake.hunt("05_agent_rare_allowed_calls", limit and (r"<= \d+\n", f"<= {limit}\n"))}
        result.append((str(limit or "as in the hunt"), lake.events, len(rows), len(key & rows), len(key)))
    return result

REPORT = ROOT / "results" / "TUNING.md"
CHANGES = {
    "01_rare_processes.sql": "Limit raised from 3 to 4 launches, because Sysmon and the Security log can both record one. "
                             "Row limit raised from 100 to 500, so that it doesn't hide findings",
    "02_c2_beaconing.sql": "Limit on `jitter_ratio` set to 0.2. Sysmon and firewall records timed separately. This computer and two Azure "
                           "platform addresses left out. Before (0.1, without the other two changes): 18 rows, 2 true, on the OTRF tuning data",
    "03_cloudtrail_priv_esc.kql": "`LoginProfile` added, `PasswordPolicy` left out. Before: 29 rows, 23 true, and `CreateLoginProfile` missed",
    "04_ssh_brute_force.sql": "None. The one extra address made 5 failed logins over 3 hours. The key wants them within a minute, but a hunt "
                              "should show slow guessing too",
    "05_agent_rare_allowed_calls.sql": "The first resource of a run left out, and runs with few resources listed first. Before: 496 rows for the same "
                                       "8 calls, on the tuning data, because most tickets are handled only once",
}
OTRF_NAME = "[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), Windows captures"
SPLUNK_NAME = "[Splunk attack_data](https://github.com/splunk/attack_data), CloudTrail"

def report(engine_data: Path, held_back: bool) -> str:
    """Runs the hunts as they are now, and returns the text of results/TUNING.md."""
    keys = {file.stem: json.loads(file.read_text(encoding="utf-8")) for file in KEYS.glob("*.json")}
    lab, cloud, samples = otrf(), cloudtrail(), evtx(engine_data)
    rows: list[tuple[str, str, str, str, Row]] = []  # Hunt, dataset, kind, use, numbers
    notes = []
    for part in ("tuning", "held back") if held_back else ("tuning",):
        launches, beacons = "01_rare_processes.sql", "02_c2_beaconing.sql"
        if part == "tuning":
            rows.append((launches, "[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)", "real", part,
                         measure_launches(samples, keys["01_rare_processes"]["EVTX-ATTACK-SAMPLES"], (None,))[0]))
        rows.append((launches, OTRF_NAME, "real", part, measure_launches(lab[part], keys["01_rare_processes"][f"OTRF, {part}"], (None,))[0]))
        rows.append((beacons, OTRF_NAME, "real", part, measure_beacons(lab[part], keys["02_c2_beaconing"][f"OTRF, {part}"], (None,))[0]))
        made_up = made_up_connections(seed=1 if part == "tuning" else 2)
        rows.append((beacons, "24 beacons, 3 regular but harmless services and 60 people browsing", "**made up**", part,
                     measure_beacons(made_up, made_up_key(made_up), (None,))[0]))
        numbers, missed, extra = measure_cloudtrail(cloud[part], keys["03_cloudtrail_priv_esc"][part])
        rows.append(("03_cloudtrail_priv_esc.kql", SPLUNK_NAME, "real", part, numbers))
        agents, answers = made_up_agents(AGENT_SEEDS[part])[0], keys["05_agent_rare_allowed_calls"][f"made up, {part}"]
        rows.append(("05_agent_rare_allowed_calls.sql", "Two AI agents at work for 376 tasks, 8 of them with an injected call", "**made up**", part,
                     measure_agents(agents, answers, (None,))[0]))
        last = max(n for n, row in enumerate(Lake(agents).hunt("05_agent_rare_allowed_calls"), start=1) if [row["agent"], row["kind"], row["value"]] in answers)
        notes.append(f"- Hunt 05, {part}: every injected call it found is in its first {last} rows.")
        notes.append(f"- Hunt 03, {part}: calls in the key it missed: {', '.join(f'`{e}`' for e in missed) or 'none'}. "
                     f"Rows not in the key: {', '.join(f'`{e}` ({n})' for e, n in sorted(extra.items())) or 'none'}.")
    ssh = Lake((engine_data / "OpenSSH_2k.log").read_text(encoding="utf-8").splitlines())
    found, answers = {row["src_ip"] for row in ssh.hunt("04_ssh_brute_force")}, set(keys["04_ssh_brute_force"]["Loghub OpenSSH"])
    rows.append(("04_ssh_brute_force.sql", "[Loghub OpenSSH](https://github.com/logpai/loghub/tree/master/OpenSSH)", "real", "tuning",
                 ("", ssh.events, len(found), len(found & answers), len(answers))))
    rows.sort(key=lambda row: row[0])

    sweeps = [("Hunt 01, most launches of a pair, EVTX-ATTACK-SAMPLES", measure_launches(samples, keys["01_rare_processes"]["EVTX-ATTACK-SAMPLES"])),
              ("Hunt 01, most launches of a pair, OTRF tuning captures", measure_launches(lab["tuning"], keys["01_rare_processes"]["OTRF, tuning"])),
              ("Hunt 02, limit on `jitter_ratio`, OTRF tuning captures", measure_beacons(lab["tuning"], keys["02_c2_beaconing"]["OTRF, tuning"])),
              ("Hunt 02, limit on `jitter_ratio`, made-up tuning data", measure_beacons(m := made_up_connections(1), made_up_key(m))),
              ("Hunt 05, most runs of a tool or resource, made-up tuning data", measure_agents(*made_up_agents(AGENT_SEEDS["tuning"])))]
    out = ["# How the hunts were tuned", "",
           "Written by `python benchmarks/tune_hunts.py run`. The answer keys, and how each was made, are in",
           "[`benchmarks/answer_keys/`](../benchmarks/answer_keys/).", "",
           "- **Tuning** rows were used to choose the thresholds, so they are not independent results.",
           "- **Held back** rows were run once, after the hunts were finished." if held_back else "- The data held back has not been run yet.",
           "- **Events scanned** counts the kinds of events a hunt reads.", "",
           "| Hunt | Dataset | Real or made up | Used for | Events scanned | Rows returned | True findings | Found of the key |",
           "| --- | --- | --- | --- | ---: | ---: | ---: | ---: |"]
    for hunt, dataset, kind, use, (_, events, returned, true, total) in rows:
        of_key = "see below" if hunt.startswith("03") else f"{true} of {total}"
        out.append(f"| `{hunt}` | {dataset} | {kind} | {use} | {events:,} | {returned:,} | {true:,} | {of_key} |")
    out += ["", *notes, "", "## Changes made", "", "| Hunt | Change and reason |", "| --- | --- |", *(f"| `{hunt}` | {text} |" for hunt, text in CHANGES.items())]
    out += ["", "## Thresholds tried"]
    for title, tried in sweeps:
        out += ["", f"**{title}**", "", "| Limit | Rows returned | Found of the key |", "| ---: | ---: | ---: |",
                *(f"| {limit} | {returned:,} | {true} of {total} |" for limit, _, returned, true, total in tried)]
    out += ["", "## Limits of these results", "",
            "- A row of hunt 01 that isn't in the key is not always harmless. The key only lists programs that a file is named after, and these",
            "  files hold other attack steps too. The key also has a few weak entries, such as `Registry`, because no one edited it by hand.",
            "- Every OTRF capture lasts minutes, so its real beacons are all fast ones. Slow beacons were only tested on made-up data.",
            "- Hunt 02 misses the beacon in `empire_psinject_PEinjection`, where two streams of check-ins to one server overlap.",
            *(["- In the captures held back, hunt 02 misses both `empire_mimikatz` beacons. The agent checks in every 5 seconds but skips a turn while",
               "  it runs a task, and one long gap is enough to raise the standard deviation above the limit. A median would ignore it. That wasn't",
               "  changed here, because the result would no longer be independent: it needs new captures to test on.",
               "- The folder `update_cloudtrail` also holds `StopLogging` and `DeleteTrail` calls. They are attacks, but its key doesn't list them."] if held_back else []),
            "- Regular but harmless services look like beacons. Hunt 02 returns all 3 of the made-up ones.",
            "- Hunt 05 was only measured on made-up agents, whose injected calls all come in tasks with one other resource. That is why they are near",
            "  the top. An injected call in a task that sorts a whole queue would be far down the list.",
            "- Parts of the EVTX-ATTACK-SAMPLES and OpenSSH results had been seen before their keys were written."]
    return "\n".join(out) + "\n"

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("download", "keys", "run"))
    parser.add_argument("engine_data", type=Path, nargs="?")
    parser.add_argument("--held-back", action="store_true", help="also run the data held back")
    args = parser.parse_args()
    if args.command == "download":
        download()
    elif args.engine_data is None:
        parser.error("needs the path of the engine's data folder")
    elif args.command == "keys":
        write_keys(args.engine_data)
    else:
        text = report(args.engine_data, args.held_back)
        REPORT.parent.mkdir(exist_ok=True)
        REPORT.write_text(text, encoding="utf-8")
        print(text)
