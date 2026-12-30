"""Runs the producer and the worker as separate programs against a real Redis server.

Skipped unless TEST_REDIS_URL names an EMPTY database, which the test clears afterwards:

    TEST_REDIS_URL=redis://localhost:6379/15 pytest tests/test_real_redis.py
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
import redis

from security_lake.config import ALERT_STREAM, CONSUMER_GROUP, DLQ_STREAM, RAW_LOG_STREAM
from security_lake.hunt import ThreatHunter

ROOT = Path(__file__).parents[1]
URL = os.environ.get("TEST_REDIS_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_REDIS_URL is not set")

@pytest.fixture
def client():
    client = redis.Redis.from_url(URL, decode_responses=True)
    if client.dbsize():
        pytest.fail("The database in TEST_REDIS_URL is not empty, and this test would clear it")
    yield client
    client.flushdb()

def test_producer_to_lake(client, tmp_path):
    log = tmp_path / "auth.log"
    failures = [f"Nov 27 10:15:{s:02d} web01 sshd[811]: Failed password for root from 198.51.100.7 port 4022 ssh2" for s in range(5)]
    log.write_text("\n".join([*failures, "not a log line"]), encoding="utf-8")
    (tmp_path / "rules").symlink_to(ROOT / "rules")
    program = {"cwd": tmp_path, "env": {**os.environ, "REDIS_URL": URL}}

    worker = subprocess.Popen([sys.executable, "-m", "security_lake.consumer"], **program)
    try:
        subprocess.run([sys.executable, "-m", "security_lake.producer", str(log)], check=True, timeout=30, **program)

        def finished() -> bool:
            groups = client.xinfo_groups(RAW_LOG_STREAM)
            return bool(groups) and groups[0]["last-delivered-id"] == client.xinfo_stream(RAW_LOG_STREAM)["last-generated-id"] \
                and client.xpending(RAW_LOG_STREAM, CONSUMER_GROUP)["pending"] == 0

        deadline = time.monotonic() + 30
        while not finished():
            assert worker.poll() is None, "The worker stopped"
            assert time.monotonic() < deadline, "The worker did not finish the messages in time"
            time.sleep(0.1)
        worker.send_signal(signal.SIGINT)
        assert worker.wait(timeout=15) == 0
    finally:
        if worker.poll() is None:
            worker.kill()
            worker.wait()

    assert "brute-force" in [fields["rule"] for _, fields in client.xrange(ALERT_STREAM)]
    assert [fields["raw_line"] for _, fields in client.xrange(DLQ_STREAM)] == ["not a log line"]
    hunter = ThreatHunter(f"{tmp_path}/data_lake/events/**/*.parquet")
    assert len(hunter.run_sql("SELECT * FROM security_events")) == 5

    # An analyst agent runs in a folder of its own
    code = "from security_lake.analyst_api import *; a = list_alerts()['rows'][0]; print(a['src_ip'], len(search_logs(src_ip=a['src_ip'])['rows']))"
    analyst = {"cwd": tmp_path / "rules", "env": {**program["env"], "SECURITY_LAKE_DIR": str(tmp_path / "data_lake")}}
    assert subprocess.run([sys.executable, "-c", code], check=True, timeout=30, capture_output=True, text=True, **analyst).stdout == "198.51.100.7 5\n"
