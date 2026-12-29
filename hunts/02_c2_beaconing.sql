-- Hypothesis: Compromised hosts communicate with Command & Control (C2) servers
-- at periodic intervals with low timing variance (jitter), blending into normal
-- outbound traffic and evading single-event signature rules.
-- MITRE ATT&CK: T1071 (Application Layer Protocol), T1573 (Encrypted Channel)
WITH connection_intervals AS (
SELECT
src_ip,
dest_ip,
CAST(timestamp AS TIMESTAMP) AS event_ts,
EXTRACT(EPOCH FROM (
CAST(timestamp AS TIMESTAMP)
- LAG(CAST(timestamp AS TIMESTAMP)) OVER (
PARTITION BY src_ip, dest_ip
ORDER BY CAST(timestamp AS TIMESTAMP)
)
)) AS delta_seconds
FROM security_events
WHERE src_ip IS NOT NULL
AND dest_ip IS NOT NULL
)
SELECT
src_ip,
dest_ip,
COUNT() + 1 AS total_connections,
ROUND(AVG(delta_seconds), 2) AS avg_interval_sec,
ROUND(STDDEV(delta_seconds), 3) AS jitter_sec,
MIN(event_ts) AS window_start,
MAX(event_ts) AS window_end
FROM connection_intervals
WHERE delta_seconds IS NOT NULL
AND delta_seconds > 1.0
GROUP BY 1, 2
HAVING COUNT() >= 4
AND STDDEV(delta_seconds) < 2.5
ORDER BY jitter_sec ASC, total_connections DESC
LIMIT 20;