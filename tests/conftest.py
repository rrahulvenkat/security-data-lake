"""An in-memory Redis for the tests, and a way to run the whole pipeline on it."""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import fakeredis
import pytest
import redis

from security_lake import consumer, producer
from security_lake.config import CONSUMER_GROUP, RAW_LOG_STREAM
from security_lake.hunt import ThreatHunter

ROOT = Path(__file__).parents[1]

class InMemoryRedis(fakeredis.FakeRedis):
    """Stops the worker the way Ctrl+C does, once it has read every new message."""

    def xreadgroup(self, **kwargs) -> list:
        response = super().xreadgroup(**{**kwargs, "block": None})
        if not response and kwargs["streams"][RAW_LOG_STREAM] == ">":
            raise KeyboardInterrupt
        return response

@pytest.fixture
def client(monkeypatch) -> redis.Redis:
    """A connection to the Redis that the producer and the worker use."""
    server = fakeredis.FakeServer()
    monkeypatch.setattr(redis.Redis, "from_url", lambda url, **options: InMemoryRedis(server=server, **options))
    return redis.Redis.from_url("", decode_responses=True)

@pytest.fixture
def run(client, tmp_path, monkeypatch):
    """Sends log lines or a log file to Redis, runs the worker until it has read them all, and returns a hunter for its lake."""
    monkeypatch.setattr(consumer, "LAKE_EVENTS_DIR", tmp_path / "events")
    monkeypatch.setattr(consumer, "SIGMA_RULES_DIR", ROOT / "rules" / "sigma")

    def run(log: Path | Sequence[str] = ()) -> ThreatHunter:
        if not isinstance(log, Path):
            lines, log = log, tmp_path / "events.log"
            log.write_text("\n\n".join(lines), encoding="utf-8")
            assert producer.stream_file_to_redis(log) == len(lines)
        else:
            producer.stream_file_to_redis(log)
        consumer.run_worker()
        return ThreatHunter(f"{tmp_path}/events/**/*.parquet")
    return run

def entries(client: redis.Redis, stream: str) -> list[dict[str, str]]:
    return [fields for _, fields in client.xrange(stream)]

def unfinished(client: redis.Redis) -> int:
    """The number of messages the worker has read but not acknowledged."""
    return client.xpending(RAW_LOG_STREAM, CONSUMER_GROUP)["pending"]
