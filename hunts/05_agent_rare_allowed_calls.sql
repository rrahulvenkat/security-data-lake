-- Hypothesis: An AI agent whose task was given too many permissions follows
-- instructions hidden in a ticket, and the call is allowed. No rule fires, but
-- the tool or the resource is one this agent rarely uses.
-- MITRE ATT&CK: T1698 (Indirect Prompt Injection)
-- A run is one mandate (one task). Older logs have none, so there it is a session.
-- Tuning (results/TUNING.md):
--   Most tickets are handled once, so nearly every ticket is rare. A run's first
--   resource is left out: the agent has to read its own ticket before it can find
--   instructions in it.
--   Runs that touched few resources come first. In a run that sorts a whole queue,
--   one more ticket says little, so those are at the end rather than left out.
--   A rare call is only a lead: compare it with what the task was for.
WITH calls AS (
SELECT
user AS agent,
action AS tool,
resource_id,
COALESCE(detail->>'mandate_id', session_id) AS run,
timestamp
FROM security_events
WHERE source = 'agent'
AND decision IN ('ALLOW', 'HITL_APPROVED')
),
runs AS (
SELECT run, ARG_MIN(resource_id, timestamp) AS first_resource, COUNT(DISTINCT resource_id) AS resources
FROM calls
GROUP BY run
),
pairs AS (
SELECT agent, 'tool' AS kind, tool AS value, run, timestamp FROM calls
UNION ALL
SELECT agent, 'resource' AS kind, resource_id AS value, run, timestamp
FROM calls JOIN runs USING (run)
WHERE resource_id <> first_resource
)
SELECT
agent,
kind,
value,
COUNT(DISTINCT run) AS runs,
(SELECT COUNT(DISTINCT run) FROM calls WHERE calls.agent = pairs.agent) AS runs_of_agent,
MIN(resources) AS resources_in_run,
ARG_MIN(run, resources) AS example_run,
MIN(timestamp) AS first_seen,
MAX(timestamp) AS last_seen
FROM pairs JOIN runs USING (run)
GROUP BY agent, kind, value
HAVING COUNT(DISTINCT run) <= 2
ORDER BY kind DESC, resources_in_run ASC, runs ASC, agent ASC, value ASC
LIMIT 500;
