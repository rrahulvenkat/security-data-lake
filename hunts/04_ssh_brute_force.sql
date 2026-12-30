-- Hypothesis: An address that fails many SSH logins is guessing passwords. If it
-- then logs in, the guess worked and that account is compromised.
-- got_in_as lists the accounts it logged in to after at least 5 failed attempts.
-- MITRE ATT&CK: T1110 (Brute Force), T1078 (Valid Accounts)
WITH logins AS (
SELECT
src_ip,
"user",
outcome,
timestamp,
COALESCE(CAST(detail->>'count' AS INTEGER), 1) AS attempts -- syslog folds repeated lines into one
FROM security_events
WHERE source = 'sshd'
AND action = 'login'
AND src_ip IS NOT NULL
),
counted AS (
SELECT
*,
SUM(CASE WHEN outcome = 'failure' THEN attempts ELSE 0 END)
OVER (PARTITION BY src_ip ORDER BY timestamp) AS failed_so_far
FROM logins
)
SELECT
src_ip,
CAST(MAX(failed_so_far) AS INTEGER) AS failed_logins,
COUNT(DISTINCT "user") FILTER (WHERE outcome = 'failure') AS users_tried,
COALESCE(STRING_AGG(DISTINCT "user", ', ' ORDER BY "user") FILTER (WHERE outcome = 'success' AND failed_so_far >= 5), '') AS got_in_as,
MIN(timestamp) AS first_seen,
MAX(timestamp) AS last_seen
FROM counted
GROUP BY src_ip
HAVING MAX(failed_so_far) >= 5
ORDER BY got_in_as = '' ASC, failed_logins DESC
LIMIT 100;
