-- Hypothesis: Attackers use Living-off-the-Land binaries (LOLBins) or unusual
-- parent-child execution chains (e.g., Office/WMI spawning shells) that occur
-- far less frequently than normal administrative activity.
-- MITRE ATT&CK: T1059 (Command and Scripting Interpreter), T1218 (System Binary Proxy Execution)
-- Tuning (results/TUNING.md): the limit is 4, because Sysmon and the Security log can
-- both record a launch, which then counts twice. Raising it from 3 found 5 more of 27
-- known attacks for 27 more rows; raising it to 6 found no more.
SELECT
COALESCE(parent, '') AS parent_process,
process AS child_process,
COUNT() AS execution_count,
COUNT(DISTINCT host) AS affected_hosts,
MIN(timestamp) AS first_seen,
MAX(timestamp) AS last_seen,
ANY_VALUE(command_line) AS sample_command_line
FROM security_events
WHERE source = 'windows'
AND action = 'process_created'
GROUP BY 1, 2
HAVING COUNT() <= 4
ORDER BY execution_count ASC, parent_process ASC
LIMIT 500;