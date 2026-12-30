# Replay logs

Made-up logs, one folder per Sigma rule in [`rules/sigma/`](../../rules/sigma/): the rule must fire on every event in
`attack.*`, and no rule at all may fire on `benign.*`. [`test_replay.py`](../test_replay.py) sends each file through the
producer, the worker and the lake, and compares the alerts with what `log-detection-engine` finds in the same file.

Eleven folders are copied **unmodified** from
[log-detection-engine](https://github.com/rrahulvenkat/log-detection-engine/tree/v0.3.0/tests/replay), tag `v0.3.0`,
the version this repository installs. Copy them again when that version changes. Two were written here, for rules the
engine doesn't have: `proc_creation_win_regsvr32_network_pattern` and `proc_creation_win_schtasks_susp_pattern`.
