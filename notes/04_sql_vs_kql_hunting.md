# 04. Threat Hunting vs. Detection Engineering (SQL & KQL)

## Core Distinction

- **Detection Engineering (Automated Magnets):** Systematic engineering of version-controlled rules (Sigma, Python) tested in CI/CD to catch known and behavioral threats in real time with near-zero false positives.
- **Threat Hunting (Proactive Needle Search):** Hypothesis-driven exploration across historical data lakes—starting with zero alerts—to uncover stealthy attackers who bypassed real-time rules. Once confirmed, a hunt becomes a new automated rule.

## What the Lake Holds

Every readable event is stored, not only those the detection rules use: a hunt often needs exactly what no rule looked at. Events the engine doesn't use have `action = 'other'` and no rule runs on them. Their basic fields are columns, and all their Windows fields are in `detail`, for example `detail->>'$.fields.TargetFilename'`.

## Three Core Hunting Techniques

1. **Least-Frequency Stacking (`GROUP BY` + `HAVING COUNT(*) <= 3`):** Surfaces rare parent-child process executions (e.g., `wmiprvse.exe` -> `powershell.exe`) hidden beneath thousands of normal browser/OS launches.
2. **Statistical Beaconing Detection (`LAG()` + `STDDEV()`):** Measures the standard deviation ("jitter") of time intervals between repeated `(src_ip, dest_ip)` connections to catch automated C2 check-ins that look benign individually.
3. **Retroactive IOC Sweeps:** Scans weeks of compressed Parquet history in milliseconds when a new malicious IP or LOLBin flag is published.

## Side-by-Side Query Reference: KQL vs. DuckDB SQL

| Task          | Kusto Query Language (KQL)                                                     | DuckDB SQL Equivalent                                                                          |
| ------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| Filter rows   | `SecurityEvents \| where source == "windows" and command_line contains "-enc"` | `SELECT * FROM security_events WHERE source = 'windows' AND LOWER(command_line) LIKE '%-enc%'` |
| Group & count | `SecurityEvents \| summarize count() by host, process`                         | `SELECT host, process, COUNT(*) AS count_ FROM security_events GROUP BY host, process`         |
| Sort & limit  | `\| order by count_ desc \| take 10`                                           | `ORDER BY count_ DESC LIMIT 10`                                                                |
