# How the hunts were tuned

Written by `python benchmarks/tune_hunts.py run`. The answer keys, and how each was made, are in
[`benchmarks/answer_keys/`](../benchmarks/answer_keys/).

- **Tuning** rows were used to choose the thresholds, so they are not independent results.
- **Held back** rows were run once, after the hunts were finished.
- **Events scanned** counts the kinds of events a hunt reads.

| Hunt | Dataset | Real or made up | Used for | Events scanned | Rows returned | True findings | Found of the key |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| `01_rare_processes.sql` | [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | real | tuning | 1,531 | 349 | 51 | 51 of 59 |
| `01_rare_processes.sql` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), Windows captures | real | tuning | 1,317 | 166 | 25 | 25 of 27 |
| `01_rare_processes.sql` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), Windows captures | real | held back | 2,126 | 185 | 10 | 10 of 11 |
| `02_c2_beaconing.sql` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), Windows captures | real | tuning | 7,376 | 3 | 3 | 3 of 4 |
| `02_c2_beaconing.sql` | 24 beacons, 3 regular but harmless services and 60 people browsing | **made up** | tuning | 2,202 | 23 | 20 | 20 of 24 |
| `02_c2_beaconing.sql` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), Windows captures | real | held back | 7,224 | 3 | 1 | 1 of 3 |
| `02_c2_beaconing.sql` | 24 beacons, 3 regular but harmless services and 60 people browsing | **made up** | held back | 2,394 | 23 | 20 | 20 of 24 |
| `03_cloudtrail_priv_esc.kql` | [Splunk attack_data](https://github.com/splunk/attack_data), CloudTrail | real | tuning | 34,934 | 25 | 24 | see below |
| `03_cloudtrail_priv_esc.kql` | [Splunk attack_data](https://github.com/splunk/attack_data), CloudTrail | real | held back | 854 | 15 | 4 | see below |
| `04_ssh_brute_force.sql` | [Loghub OpenSSH](https://github.com/logpai/loghub/tree/master/OpenSSH) | real | tuning | 2,000 | 12 | 11 | 11 of 11 |
| `05_agent_rare_allowed_calls.sql` | Two AI agents at work for 376 tasks, 8 of them with an injected call | **made up** | tuning | 783 | 228 | 8 | 8 of 8 |
| `05_agent_rare_allowed_calls.sql` | Two AI agents at work for 376 tasks, 8 of them with an injected call | **made up** | held back | 797 | 230 | 8 | 8 of 8 |

- Hunt 05, tuning: every injected call it found is in its first 28 rows.
- Hunt 03, tuning: calls in the key it missed: none. Rows not in the key: `PutBucketPolicy` (1).
- Hunt 05, held back: every injected call it found is in its first 27 rows.
- Hunt 03, held back: calls in the key it missed: `DeleteLogGroup`, `PutBucketLifecycle`. Rows not in the key: `CreateTrail` (1), `DeleteTrail` (2), `GetKeyPolicy` (4), `PutBucketPolicy` (1), `PutKeyPolicy` (1), `StartLogging` (1), `StopLogging` (1).

## Changes made

| Hunt | Change and reason |
| --- | --- |
| `01_rare_processes.sql` | Limit raised from 3 to 4 launches, because Sysmon and the Security log can both record one. Row limit raised from 100 to 500, so that it doesn't hide findings |
| `02_c2_beaconing.sql` | Limit on `jitter_ratio` set to 0.2. Sysmon and firewall records timed separately. This computer and two Azure platform addresses left out. Before (0.1, without the other two changes): 18 rows, 2 true, on the OTRF tuning data |
| `03_cloudtrail_priv_esc.kql` | `LoginProfile` added, `PasswordPolicy` left out. Before: 29 rows, 23 true, and `CreateLoginProfile` missed |
| `04_ssh_brute_force.sql` | None. The one extra address made 5 failed logins over 3 hours. The key wants them within a minute, but a hunt should show slow guessing too |
| `05_agent_rare_allowed_calls.sql` | The first resource of a run left out, and runs with few resources listed first. Before: 496 rows for the same 8 calls, on the tuning data, because most tickets are handled only once |

## Thresholds tried

**Hunt 01, most launches of a pair, EVTX-ATTACK-SAMPLES**

| Limit | Rows returned | Found of the key |
| ---: | ---: | ---: |
| 1 | 247 | 36 of 59 |
| 2 | 313 | 45 of 59 |
| 3 | 337 | 47 of 59 |
| 4 | 349 | 51 of 59 |
| 6 | 362 | 51 of 59 |
| 10 | 379 | 55 of 59 |
| 20 | 388 | 58 of 59 |

**Hunt 01, most launches of a pair, OTRF tuning captures**

| Limit | Rows returned | Found of the key |
| ---: | ---: | ---: |
| 1 | 39 | 1 of 27 |
| 2 | 133 | 19 of 27 |
| 3 | 139 | 20 of 27 |
| 4 | 166 | 25 of 27 |
| 6 | 172 | 25 of 27 |
| 10 | 184 | 26 of 27 |
| 20 | 194 | 27 of 27 |

**Hunt 02, limit on `jitter_ratio`, OTRF tuning captures**

| Limit | Rows returned | Found of the key |
| ---: | ---: | ---: |
| 0.02 | 2 | 2 of 4 |
| 0.05 | 3 | 3 of 4 |
| 0.1 | 3 | 3 of 4 |
| 0.15 | 3 | 3 of 4 |
| 0.2 | 3 | 3 of 4 |
| 0.3 | 4 | 3 of 4 |
| 0.5 | 6 | 4 of 4 |

**Hunt 02, limit on `jitter_ratio`, made-up tuning data**

| Limit | Rows returned | Found of the key |
| ---: | ---: | ---: |
| 0.02 | 6 | 4 of 24 |
| 0.05 | 11 | 8 of 24 |
| 0.1 | 16 | 13 of 24 |
| 0.15 | 19 | 16 of 24 |
| 0.2 | 23 | 20 of 24 |
| 0.3 | 26 | 23 of 24 |
| 0.5 | 27 | 24 of 24 |

**Hunt 05, most runs of a tool or resource, made-up tuning data**

| Limit | Rows returned | Found of the key |
| ---: | ---: | ---: |
| 1 | 217 | 8 of 8 |
| 2 | 228 | 8 of 8 |
| 3 | 230 | 8 of 8 |
| 5 | 230 | 8 of 8 |

## Limits of these results

- A row of hunt 01 that isn't in the key is not always harmless. The key only lists programs that a file is named after, and these
  files hold other attack steps too. The key also has a few weak entries, such as `Registry`, because no one edited it by hand.
- Every OTRF capture lasts minutes, so its real beacons are all fast ones. Slow beacons were only tested on made-up data.
- Hunt 02 misses the beacon in `empire_psinject_PEinjection`, where two streams of check-ins to one server overlap.
- In the captures held back, hunt 02 misses both `empire_mimikatz` beacons. The agent checks in every 5 seconds but skips a turn while
  it runs a task, and one long gap is enough to raise the standard deviation above the limit. A median would ignore it. That wasn't
  changed here, because the result would no longer be independent: it needs new captures to test on.
- The folder `update_cloudtrail` also holds `StopLogging` and `DeleteTrail` calls. They are attacks, but its key doesn't list them.
- Regular but harmless services look like beacons. Hunt 02 returns all 3 of the made-up ones.
- Hunt 05 was only measured on made-up agents, whose injected calls all come in tasks with one other resource. That is why they are near
  the top. An injected call in a task that sorts a whole queue would be far down the list.
- Parts of the EVTX-ATTACK-SAMPLES and OpenSSH results had been seen before their keys were written.
