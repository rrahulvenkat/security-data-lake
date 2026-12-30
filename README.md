# Security Data Lake

A streaming security telemetry pipeline and threat-hunting data lakehouse built in Python.

It ingests heterogeneous logs through Redis Streams, runs real-time detections via `log-detection-engine` (Python + pySigma), flushes normalized events into Hive-partitioned Apache Parquet files, and enables SQL and KQL threat hunting via DuckDB, where a hunt over 39,364 events takes 5 to 70 ms depending on how many files hold them ([benchmarks](#benchmarks)).

## Architecture

```text
[Raw Logs: Windows EVTX / Sysmon / CloudTrail / SSH / Web / AI agents]
                             │
                             ▼
               ┌───────────────────────────┐
               │    Redis Streams Queue    │  (Consumer Groups, XACK, Dead-Letter Queue)
               └─────────────┬─────────────┘
                             │
               ┌─────────────┴─────────────┐
               ▼                           ▼
 [Real-Time Detection Worker]  [Parquet Micro-Batch Sink]
 (log-detection-engine +       (Hive-partitioned columnar files:
  pySigma + deduplication)      source=<src>/date=<YYYY-MM-DD>/,
                                merged by compact.py)
               │                           │
               ▼                           ▼
       [security:alerts]       [DuckDB Threat-Hunting Engine]
                               (SQL & KQL-to-SQL retrospective hunts)
```

## Build Progress

- [x] **Milestone 1 — Streaming Ingestion & Worker:** Dockerized Redis Stack + `producer.py` & `consumer.py` with consumer groups, `XACK`, DLQ routing, protection against sending a file twice, and real-time `log-detection-engine` evaluation.
- [x] **Milestone 2 — Partitioned Parquet Lakehouse:** Micro-batch `ParquetLakeSink` writing every readable event to Snappy-compressed, Hive-partitioned `.parquet` files + `compact.py` to merge small ones.
- [x] **Milestone 3 — SQL & KQL Threat Hunting:** DuckDB query runner (`hunt.py`) + lightweight KQL-to-SQL transpiler (`kql.py`) + five hunts + Markdown hunt reporting.
- [x] **Milestone 4 — Benchmarks & CI/CD:** Storage/latency benchmarks (`benchmarks/measure_lake.py`) on EVTX/SSH logs + GitHub Actions integration pipeline with a Redis service container.

## Quickstart

```bash
# 1. Start Redis Streams + RedisInsight UI (http://localhost:8001)
docker compose up -d

# 2. Install package and upstream log-detection-engine
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 3. Start the real-time detection & Parquet sink worker
python -m security_lake.consumer

# 4. Stream logs into Redis: text, JSONL or Windows .evtx (in a second terminal)
#    Events sent before are skipped, so a growing log can be sent again. --resend sends them anyway
python -m security_lake.producer path/to/logs.jsonl

# 5. Optional: merge the worker's small files, for faster hunts (the worker can keep running)
python -m security_lake.compact

# 6. Run SQL & KQL threat hunts and write results/HUNT_REPORT.md
python -m security_lake.hunt
```

The producer takes one file at a time. For a folder of `.evtx` files:

```bash
find path/to/folder -name "*.evtx" -exec python -m security_lake.producer {} \;
```

Alerts are printed by the worker and kept in the `security:alerts` stream, which RedisInsight can show. To stop, press Ctrl+C in the worker's terminal and run `docker compose down`, which keeps the data in Redis. `docker compose down -v` deletes it.

## Hunts

| Hunt | Looks for | MITRE ATT&CK |
| --- | --- | --- |
| [`01_rare_processes.sql`](hunts/01_rare_processes.sql) | Parent-child process pairs seen four times or less | T1059, T1218 |
| [`02_c2_beaconing.sql`](hunts/02_c2_beaconing.sql) | Connections between two addresses at regular intervals, whether seconds or hours apart | T1071, T1573 |
| [`03_cloudtrail_priv_esc.kql`](hunts/03_cloudtrail_priv_esc.kql) | AWS calls that touch policies, access keys, console passwords or logging | T1098.001, T1098.003, T1685.002 |
| [`04_ssh_brute_force.sql`](hunts/04_ssh_brute_force.sql) | Addresses with five or more failed SSH logins, and whether they then got in | T1110, T1078 |
| [`05_agent_rare_allowed_calls.sql`](hunts/05_agent_rare_allowed_calls.sql) | Tools and resources an AI agent was allowed to use but rarely does | T1698 |

On the `Execution` folder of EVTX-ATTACK-SAMPLES and the OpenSSH log from the benchmarks below (2,541 events):

- **Rare processes** found 70 pairs. Among them were `regsvr32` running scripts from Pastebin and GitHub, and `mshta` creating a scheduled task that runs a remote script every hour. No rule had raised an alert for these, so two SigmaHQ rules that do were added to [`rules/sigma/`](rules/sigma/).
- **SSH brute force** found 12 addresses. None of them got in.
- **Beaconing** and **CloudTrail** found nothing. These samples hold no labelled beacons and no AWS events, so both hunts were tested on other data, below.

### How well they work

The hunts were tuned on public attack data, then run once on data that was held back. On the held-back data:

| Hunt | Real data | Found | Rows returned |
| --- | --- | ---: | ---: |
| Rare processes | OTRF Security-Datasets | 10 of 11 known attack programs | 185 |
| Beaconing | OTRF Security-Datasets | 1 of 3 known beacons | 3 |
| CloudTrail | Splunk attack_data | 4 rows match the answer key; 2 kinds of call missed | 15 |

SSH brute force has no held-back result: on the OpenSSH log it was tuned on, it found all 11 known attackers, and one slower address. [`results/TUNING.md`](results/TUNING.md) has every threshold tried, what changed, and the limits of these numbers. **Rare agent calls** was only measured on made-up agents, because few real sessions exist: it found all 8 injected calls in the held-back part, among 230 rows, with all 8 in the first 27.

The answer keys in [`benchmarks/answer_keys/`](benchmarks/answer_keys/) were written before the script ran the hunts.

```bash
python benchmarks/tune_hunts.py download                                  # About 110 MB, into data/tuning/
python benchmarks/tune_hunts.py run path/to/engine-data --held-back       # Writes results/TUNING.md
```

`path/to/engine-data` is a folder with `evtx-samples/` and `OpenSSH_2k.log`, the two data sets of the benchmarks below.

## AI Agents

[AgentGuard](https://github.com/rrahulvenkat/agent-guard) checks every tool call of an AI agent against what its task may do, and logs each decision. Send that log like any other:

```bash
python -m security_lake.producer path/to/agent-guard/logs/agent_audit.jsonl
```

| Alert | Severity | Fires when |
| --- | --- | --- |
| `agent-repeated-denials` | High | An agent is denied twice in one session within an hour |
| `agent-mandate-failure` | High | Its permission for the task is missing, invalid, revoked or another agent's |
| `agent-rejected-escalation` | Medium | A person refuses to approve an action it asked for |
| `agent-out-of-scope` | Low | It asks for something its task was never given |

In [AgentGuard's runs with real AI models](https://github.com/rrahulvenkat/agent-guard/blob/main/docs/llm-demo-output.txt), one model followed instructions hidden in a ticket and asked for a payroll ticket. AgentGuard blocked it, and `agent-out-of-scope` reports it. The rule was written after seeing that log, so this isn't an independent test.

An injected request that the task *does* allow raises no alert. Hunt 05 looks for those.

## Reading the Lake from an Agent

`analyst_api.py` has three functions that an AI analyst agent can use as its tools. They read alerts and logs, and can't change either.

| Function | Returns |
| --- | --- |
| `list_alerts(limit=20, rule="", severity="")` | The newest alerts |
| `get_alert(alert_id)` | One alert |
| `search_logs(host="", user="", src_ip="", process="", start="", end="", limit=50)` | The newest events that match every filter given |

In the agent's project, install the lake and say where it is:

```bash
pip install "security-data-lake @ git+https://github.com/rrahulvenkat/security-data-lake.git"
export SECURITY_LAKE_DIR=/path/to/security-data-lake/data_lake   # REDIS_URL too, if Redis isn't on localhost:6379
```

```python
from security_lake.analyst_api import list_alerts, search_logs

alert = list_alerts(severity="HIGH", limit=1)["rows"][0]
logs = search_logs(src_ip=alert["src_ip"] or "", end=alert["time"] or "")   # {"rows": [...], "more": True or False}
```

- **`more` means that the limit left rows out.** The agent has to know, because an attacker can write many events to push one out of the result.
- **Treat the text in logs as untrusted.** Attackers choose user names, URLs and command lines, and can write instructions for the agent into them. The functions return that text as it is. The agent's project has to mark it as data for its model.
- **An empty or missing lake is an error**, not an empty answer.

To limit what the agent may ask for, wrap the functions with [AgentGuard](https://github.com/rrahulvenkat/agent-guard). With this manifest, a task that is given one alert can't open another:

```yaml
policy_version: "1.1"
agent_identity:
  agent_id: "analyst-agent-v1"
  owner: "security-ops@company.local"
  max_calls_per_session: 20
resource_types:
  alert:
    immutable_fields: []
tools:
  get_alert:
    risk_tier: "READ"
    requires_hitl: false
    resource_type: alert
    resource_arg_key: alert_id
    arg_patterns:
      alert_id: "[0-9]{1,20}-[0-9]{1,20}"
  search_logs:
    risk_tier: "READ"
    requires_hitl: false
    resource_arg_key: null
    arg_patterns:
      host: "[A-Za-z0-9._-]{0,255}"
      user: "[^\\r\\n]{0,256}"
      src_ip: "[0-9A-Fa-f.:]{0,45}"
      process: "[^\\r\\n]{0,500}"
      start: "[0-9TZ:.+-]{0,40}"
      end: "[0-9TZ:.+-]{0,40}"
      limit: "[1-9][0-9]?|1[0-9]{2}|200"
```

AgentGuard checks one resource per call, so it can't limit `search_logs` to the hosts or users of one alert. `list_alerts` is left out because it shows every alert: call it from the code that starts the tasks.

## ATT&CK Coverage

The rules and hunts look for 29 ATT&CK techniques. **That means a detection exists, not that every variant of the technique is caught.**

[![ATT&CK Navigator showing the techniques covered](docs/attack_coverage.png)](docs/attack_coverage.png)

| Colour | Score | Techniques |
| --- | --- | ---: |
| Light blue | 1: hunt only | 3 |
| Blue | 2: real-time rule only | 14 |
| Dark blue | 3: rule and hunt | 1 |
| Green | 4: caught in real data, with the evidence listed in [`coverage_validated.yml`](coverage_validated.yml) | 11 |

```bash
python -m security_lake.coverage   # Rebuilds results/attack_coverage_layer.json from the rules and hunts
```

To explore it, open [the layer](results/attack_coverage_layer.json) in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) with **Open Existing Layer**. Each technique's comment names the rules and hunts behind it.

## Engineering Notes

Detailed design rationale, trade-offs, and query references live in [`notes/`](notes/):

- [`01_architecture_and_choices.md`](notes/01_architecture_and_choices.md) — Why Redis Streams + Parquet + DuckDB
- [`02_redis_streams_ingestion.md`](notes/02_redis_streams_ingestion.md) — Consumer groups, backpressure, `XACK`, and Dead-Letter Queues
- [`03_parquet_and_duckdb.md`](notes/03_parquet_and_duckdb.md) — Columnar storage layout, compression, and partition pruning
- [`04_sql_vs_kql_hunting.md`](notes/04_sql_vs_kql_hunting.md) — Proactive threat hunting vs. detection engineering + KQL/SQL guide

## Benchmarks

Measured on the [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (278 files) and [Loghub OpenSSH](https://github.com/logpai/loghub/tree/master/OpenSSH) logs: 39,364 events, all of them stored. The detection engine's rules use 2,202 of them. The rest are kept for hunting, with `action = 'other'`. Every row below holds the same events. Measured on an Apple M2 with 16 GB of memory, with DuckDB 2.0.1.

| Format                                 | Files | Size      | Process-Stacking Hunt (median of 30) |
| -------------------------------------- | ----: | --------: | -----------------------------------: |
| JSONL                                  |     1 | 70,330 KB |                              24.2 ms |
| Parquet lake, as the worker writes it  |   355 |  9,883 KB |                              70.4 ms |
| Parquet lake, after `compact`          |   212 |  8,264 KB |                              50.3 ms |
| Same rows, one Parquet file per source |     2 |  5,720 KB |                               5.3 ms |

The lake is 86% smaller than JSONL, but the hunt is slower on it, because opening many small files costs more than reading them. Merging helps only a little here: these samples come from 212 different days and sources, and `compact` keeps one file for each.

A real lake has many files per day instead. With all events given the same date (`--one-day`), merging makes the hunt about three times as fast:

| Format, all events on one day         | Files | Size      | Process-Stacking Hunt (median of 30) |
| ------------------------------------- | ----: | --------: | -----------------------------------: |
| JSONL                                 |     1 | 70,330 KB |                              56.1 ms |
| Parquet lake, as the worker writes it |    79 |  6,633 KB |                              26.2 ms |
| Parquet lake, after `compact`         |     2 |  5,925 KB |                               7.7 ms |

```bash
python benchmarks/measure_lake.py path/to/evtx-samples path/to/OpenSSH_2k.log             # First table
python benchmarks/measure_lake.py path/to/evtx-samples path/to/OpenSSH_2k.log --one-day   # Second table
```

The first run converts the `.evtx` files, which takes about two minutes. Later runs take seconds. Timings vary between runs: in three runs of the one-day test, merging made the hunt 2.5 to 3.4 times as fast, and JSONL took 25 to 59 ms. The tables show the last run. The lake's sizes stay the same.

## Tests

```bash
pytest                                                  # Redis in memory
TEST_REDIS_URL=redis://localhost:6379/15 pytest         # Also runs the real programs against the Redis from step 1
```

Every Sigma rule and every rule on AI agents has an attack log and a harmless log in [`tests/replay/`](tests/replay/). The tests send each through the producer, the worker and the lake, and check that the stream raises the same alerts as `log-detection-engine` finds in the file. The harmless ones must raise none.

GitHub Actions runs all of them on every push, on Python 3.10 and 3.13.

## Known Limits

- **Merging is manual.** Nothing runs `compact` on a schedule. Don't run it during a hunt or a search, which could count events twice. It needs macOS or Linux.
- **The queue holds about 100,000 events.** If the worker is stopped or falls further behind than that, Redis drops the oldest ones.
- **AWS log files need converting first.** The producer expects one CloudTrail event per line, but AWS delivers `.json.gz` files with many events in one `Records` list.
- **An `.evtx` file that has changed is sent again as a whole**, so its earlier events are stored twice. Exported files don't change.
- **Alerts can repeat.** A worker that restarts after a crash sends its last batch's alerts again.
- **Beaconing misses beacons with gaps.** One skipped check-in among a few regular ones is enough to hide a beacon. Harmless services that call home regularly are returned too.
- **CloudTrail misses some ways to lose logs**, such as `DeleteLogGroup` and `PutBucketLifecycle`.
- **Older alerts have less to go on.** Alerts from before the analyst functions were added have no time, host, user, address or process. Sending the logs again with `--resend` creates complete ones, but stores the events twice.
- **An alert's user may not exist.** In a failed login, it is whatever the attacker typed.
- **Only the three functions are read-only.** Other Python code on the same computer can still change the lake's files.
- **Agent alerts depend on AgentGuard's log.** Only calls that go through it are seen. `agent-out-of-scope` also fires when a model mistypes a ticket number.

## Related Projects

**[See how they connect](https://rrahulvenkat.github.io/security-portfolio/)**: one page with the main results and a five-minute demo.

- [log-detection-engine](https://github.com/rrahulvenkat/log-detection-engine): the parsers and rules that the worker runs
- [ssh-detection-eval](https://github.com/rrahulvenkat/ssh-detection-eval): rules against an LLM on the same SSH logs
- [ssh-hybrid-detector](https://github.com/rrahulvenkat/ssh-hybrid-detector): rules first, with an LLM only where they fall short
- [log-analyzer-agent](https://github.com/rrahulvenkat/log-analyzer-agent): Claude reading SSH logs
- [agent-guard](https://github.com/rrahulvenkat/agent-guard): authorization of AI agents' tool calls
