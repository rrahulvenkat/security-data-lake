# 04. Threat Hunting vs. Detection Engineering (SQL & KQL)

## Core Distinction

- **Detection Engineering (Automated Magnets):** Systematic engineering of version-controlled rules (Sigma, Python) tested in CI/CD to catch known and behavioral threats in real time with near-zero false positives.
- **Threat Hunting (Proactive Needle Search):** Hypothesis-driven exploration across historical data lakes—starting with zero alerts—to uncover stealthy attackers who bypassed real-time rules. Once confirmed, a hunt becomes a new automated rule.

## What the Lake Holds

Every readable event is stored, not only those the detection rules use: a hunt often needs exactly what no rule looked at. Events the engine doesn't use have `action = 'other'` and no rule runs on them. Their basic fields are columns, including the `dest_ip` of network connections that the beaconing hunt needs. All their Windows fields are in `detail`, for example `detail->>'$.fields.TargetFilename'`.

## Three Core Hunting Techniques

1. **Least-Frequency Stacking (`GROUP BY` + `HAVING COUNT(*) <= 4`):** Surfaces rare parent-child process executions (e.g., `wmiprvse.exe` -> `powershell.exe`) hidden beneath thousands of normal browser/OS launches.
2. **Statistical Beaconing Detection (`LAG()` + `STDDEV()`):** Measures how much the time between repeated `(src_ip, dest_ip)` connections varies, to catch automated C2 check-ins that look benign individually. The standard deviation ("jitter") is divided by the average interval. A fixed limit in seconds would miss an hourly beacon that varies by a minute, although that is far more regular than a 5-second one that varies by two.
3. **Retroactive IOC Sweeps:** Searches the stored Parquet history when a new malicious IP or LOLBin flag is published.

## From Hunt to Rule: A Worked Example

1. **Hunt:** Stacking on attack samples surfaced `regsvr32 /i:http://pastebin.com/...` and `mshta.exe` starting `schtasks.exe`. All 25 rules had stayed silent.
2. **Rule:** Every process rule in the SigmaHQ release was run against the 1,533 process launches in the samples. `proc_creation_win_regsvr32_network_pattern` and `proc_creation_win_schtasks_susp_pattern` matched these techniques and nothing else, so both were added unmodified.
3. **What is still left to hunting:** `jabber.exe`, which looks like a renamed `regsvr32`, matches neither rule. Stacking finds it, because it doesn't depend on the name.

## Tuning a Hunt

[`results/TUNING.md`](../results/TUNING.md) holds the numbers. What it taught:

- **Write the answer key first.** Otherwise it is easy to decide that whatever the hunt returned was right.
- **Hold data back.** Beaconing found 3 of 4 real beacons on the data it was tuned on, but 1 of 3 on the data held back.
- **Then leave the hunt alone.** The held-back data showed why beacons were missed: an agent skips a check-in while it runs a task, and one long gap raises the standard deviation. A median would probably help, but testing it on the same data would prove nothing. It needs new captures.
- **The same event can be logged twice.** Sysmon and the Windows logs both record process launches and connections. That doubled the counts of rare processes, and hid a beacon between extra timestamps.

## Hunting an AI Agent

[AgentGuard](https://github.com/rrahulvenkat/agent-guard) logs what an AI agent asked for and whether it was allowed. Denied calls raise alerts. Hunt 05 looks at the *allowed* ones, in case a task was given too many permissions.

- **"Rare" alone doesn't work.** Most tickets are handled once, so stacking by ticket listed nearly all of them: 496 rows for 8 injected calls. The hunt now skips the first ticket of each task, because an agent has to read its own ticket before it can find instructions in it. That left 228 rows, with all 8 in the first 28.
- **The log quotes the attacker.** `resource_id` and `reason` can hold whatever the agent was told to type. The rules only trust the start of `reason`, which AgentGuard writes, and alerts never repeat either field.
- **Names get reused.** Six separate runs shared one `session_id`, so the hunt counts `mandate_id`, which is new for every task.

## KQL Pitfall: `and` Binds Tighter Than `or`

`where source == "cloudtrail" and event contains "Policy" or event contains "Trail"` applies the source check to the first condition only. The CloudTrail hunt had this mistake. It now has a `where` step for the source and another for the alternatives, and events must pass both. Brackets work too: `source == "cloudtrail" and (... or ...)`.

## Side-by-Side Query Reference: KQL vs. DuckDB SQL

| Task          | Kusto Query Language (KQL)                                                     | DuckDB SQL Equivalent                                                                          |
| ------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| Filter rows   | `SecurityEvents \| where source == "windows" and command_line contains "-enc"` | `SELECT * FROM security_events WHERE source = 'windows' AND LOWER(command_line) LIKE '%-enc%'` |
| Group & count | `SecurityEvents \| summarize count() by host, process`                         | `SELECT host, process, COUNT(*) AS count_ FROM security_events GROUP BY host, process`         |
| Sort & limit  | `\| order by count_ desc \| take 10`                                           | `ORDER BY count_ DESC LIMIT 10`                                                                |
