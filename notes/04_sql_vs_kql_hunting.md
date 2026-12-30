# 04. Threat Hunting vs. Detection Engineering (SQL & KQL)

## Core Distinction

- **Detection Engineering (Automated Magnets):** Systematic engineering of version-controlled rules (Sigma, Python) tested in CI/CD to catch known and behavioral threats in real time with near-zero false positives.
- **Threat Hunting (Proactive Needle Search):** Hypothesis-driven exploration across historical data lakes—starting with zero alerts—to uncover stealthy attackers who bypassed real-time rules. Once confirmed, a hunt becomes a new automated rule.

## What the Lake Holds

Every readable event is stored, not only those the detection rules use: a hunt often needs exactly what no rule looked at. Events the engine doesn't use have `action = 'other'` and no rule runs on them. Their basic fields are columns, including the `dest_ip` of network connections that the beaconing hunt needs. All their Windows fields are in `detail`, for example `detail->>'$.fields.TargetFilename'`.

## Three Core Hunting Techniques

1. **Least-Frequency Stacking (`GROUP BY` + `HAVING COUNT(*) <= 3`):** Surfaces rare parent-child process executions (e.g., `wmiprvse.exe` -> `powershell.exe`) hidden beneath thousands of normal browser/OS launches.
2. **Statistical Beaconing Detection (`LAG()` + `STDDEV()`):** Measures the standard deviation ("jitter") of time intervals between repeated `(src_ip, dest_ip)` connections to catch automated C2 check-ins that look benign individually.
3. **Retroactive IOC Sweeps:** Scans weeks of compressed Parquet history in milliseconds when a new malicious IP or LOLBin flag is published.

## From Hunt to Rule: A Worked Example

1. **Hunt:** Stacking on attack samples surfaced `regsvr32 /i:http://pastebin.com/...` and `mshta.exe` starting `schtasks.exe`. All 25 rules had stayed silent.
2. **Rule:** Every process rule in the SigmaHQ release was run against the 1,533 process launches in the samples. `proc_creation_win_regsvr32_network_pattern` and `proc_creation_win_schtasks_susp_pattern` matched these techniques and nothing else, so both were added unmodified.
3. **What is still left to hunting:** `jabber.exe`, which looks like a renamed `regsvr32`, matches neither rule. Stacking finds it, because it doesn't depend on the name.

## KQL Pitfall: `and` Binds Tighter Than `or`

`where source == "cloudtrail" and event contains "Policy" or event contains "Trail"` applies the source check to the first condition only. The CloudTrail hunt had this mistake. Put brackets around the alternatives: `source == "cloudtrail" and (... or ...)`.

## Side-by-Side Query Reference: KQL vs. DuckDB SQL

| Task          | Kusto Query Language (KQL)                                                     | DuckDB SQL Equivalent                                                                          |
| ------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| Filter rows   | `SecurityEvents \| where source == "windows" and command_line contains "-enc"` | `SELECT * FROM security_events WHERE source = 'windows' AND LOWER(command_line) LIKE '%-enc%'` |
| Group & count | `SecurityEvents \| summarize count() by host, process`                         | `SELECT host, process, COUNT(*) AS count_ FROM security_events GROUP BY host, process`         |
| Sort & limit  | `\| order by count_ desc \| take 10`                                           | `ORDER BY count_ DESC LIMIT 10`                                                                |
