-- Hypothesis: Compromised hosts communicate with Command & Control (C2) servers
-- at periodic intervals with low timing variance (jitter), blending into normal
-- outbound traffic and evading single-event signature rules.
-- MITRE ATT&CK: T1071 (Application Layer Protocol), T1573 (Encrypted Channel)
-- jitter_ratio is the jitter as a share of the interval, so an hourly beacon is
-- judged by the same standard as one that calls every minute.
-- Gaps of a second or less are left out: they are bursts within one visit.
-- At least 4 intervals are needed, because fewer can look regular by chance.
-- Tuning (results/TUNING.md):
--   A limit of 0.2 finds beacons with up to 30% jitter either way. On real traffic
--   it returned nothing that 0.1 didn't.
--   Sysmon and the Windows firewall log can both record a connection, seconds
--   apart, which hid a real beacon. So each log is timed on its own, and the
--   more regular one is shown.
--   Left out: this computer, and two addresses that Azure's own agents poll. No
--   attacker can run a server there: 169.254.169.254 never leaves the host, and
--   168.63.129.16 is a virtual address of the Azure platform.
WITH connection_intervals AS (
SELECT
src_ip,
dest_ip,
detail->>'event_id' AS log_type,
CAST(timestamp AS TIMESTAMP) AS event_ts,
EXTRACT(EPOCH FROM (
CAST(timestamp AS TIMESTAMP)
- LAG(CAST(timestamp AS TIMESTAMP)) OVER (
PARTITION BY src_ip, dest_ip, detail->>'event_id'
ORDER BY CAST(timestamp AS TIMESTAMP)
)
)) AS delta_seconds
FROM security_events
WHERE src_ip IS NOT NULL
AND dest_ip IS NOT NULL
AND dest_ip NOT IN ('127.0.0.1', '::1', '0:0:0:0:0:0:0:1', '169.254.169.254', '168.63.129.16')
)
SELECT
src_ip,
dest_ip,
COUNT() + 1 AS total_connections,
ROUND(AVG(delta_seconds), 2) AS avg_interval_sec,
ROUND(STDDEV(delta_seconds), 3) AS jitter_sec,
ROUND(STDDEV(delta_seconds) / AVG(delta_seconds), 4) AS jitter_ratio,
MIN(event_ts) AS window_start,
MAX(event_ts) AS window_end
FROM connection_intervals
WHERE delta_seconds IS NOT NULL
AND delta_seconds > 1.0
GROUP BY src_ip, dest_ip, log_type
HAVING COUNT() >= 4
AND STDDEV(delta_seconds) / AVG(delta_seconds) < 0.2
QUALIFY ROW_NUMBER() OVER (PARTITION BY src_ip, dest_ip ORDER BY STDDEV(delta_seconds) / AVG(delta_seconds), COUNT() DESC) = 1
ORDER BY jitter_ratio ASC, total_connections DESC
LIMIT 20;
