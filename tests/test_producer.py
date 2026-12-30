"""Checks that the producer sends every event once, however often it is given the same file."""
from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock, Mock

import fakeredis
import pytest
import redis
from detection_engine.windows import event_xml

from security_lake import producer
from security_lake.config import RAW_LOG_STREAM
from security_lake.producer import stream_file_to_redis

@pytest.fixture
def sent(monkeypatch):
    """Returns the lines in Redis so far."""
    server = fakeredis.FakeServer()
    monkeypatch.setattr(redis.Redis, "from_url", lambda url, **options: fakeredis.FakeRedis(server=server, **options))
    client = redis.Redis.from_url("", decode_responses=True)
    return lambda: [fields["raw_line"] for _, fields in client.xrange(RAW_LOG_STREAM)]

@pytest.fixture
def log(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("one\n\ntwo\r\nthree\n", encoding="utf-8")
    return log

def test_same_file_twice(sent, log, tmp_path):
    assert stream_file_to_redis(log) == 3
    assert stream_file_to_redis(log) == 0
    copy = log.rename(tmp_path / "renamed.log")
    assert stream_file_to_redis(copy) == 0
    assert stream_file_to_redis(copy, resend=True) == 3
    assert sent() == ["one", "two", "three"] * 2

def test_file_that_grew(sent, log):
    stream_file_to_redis(log)
    for line in ("four\n", "five\n"):
        with log.open("a", encoding="utf-8") as f:
            f.write(line)
        assert stream_file_to_redis(log) == 1
    assert stream_file_to_redis(log) == 0
    assert sent() == ["one", "two", "three", "four", "five"]

def test_line_that_was_still_being_written(sent, log):
    with log.open("a", encoding="utf-8") as f:
        f.write("fo")
    stream_file_to_redis(log)
    with log.open("a", encoding="utf-8") as f:
        f.write("ur\nfive\n")
    stream_file_to_redis(log)
    assert sent() == ["one", "two", "three", "fo", "four", "five"]

def test_lines_added_while_reading(sent, log, monkeypatch):
    original = producer.already_sent

    def grow(*args):
        result = original(*args)
        with log.open("a", encoding="utf-8") as f:
            f.write("four\n")
        return result

    with monkeypatch.context() as patch:
        patch.setattr(producer, "already_sent", grow)
        assert stream_file_to_redis(log) == 3
    assert stream_file_to_redis(log) == 1
    assert sent() == ["one", "two", "three", "four"]

def test_different_files(sent, log, tmp_path):
    """The same line in another file is another event."""
    other = tmp_path / "other.log"
    other.write_text("zero\none\n", encoding="utf-8")
    assert stream_file_to_redis(log) + stream_file_to_redis(other) == 5

@pytest.mark.parametrize("grows", [False, True])
def test_crash_in_the_middle(sent, log, monkeypatch, grows):
    monkeypatch.setattr(producer, "SEND_BATCH", 2)
    original, calls = producer.publish, iter([None, OSError("crash")])

    def fail_second(*args):
        if error := next(calls):
            raise error
        original(*args)

    with monkeypatch.context() as patch, pytest.raises(OSError, match="crash"):
        patch.setattr(producer, "publish", fail_second)
        stream_file_to_redis(log)
    assert sent() == ["one", "two"]
    if grows:
        with log.open("a", encoding="utf-8") as f:
            f.write("four\n")
    stream_file_to_redis(log)
    assert sent() == ["one", "two", "three", *(["four"] if grows else [])]

def test_evtx_file_is_not_converted_twice(sent, tmp_path, monkeypatch):
    file = tmp_path / "Security.evtx"
    file.write_bytes(b"content")
    evtx = MagicMock()
    event = Mock(xml=lambda: event_xml(4688, datetime(2026, 11, 27, tzinfo=timezone.utc), {"CommandLine": "x"}))
    evtx.return_value.__enter__.return_value.records.return_value = [event]
    monkeypatch.setattr(producer, "Evtx", evtx)
    assert [stream_file_to_redis(file), stream_file_to_redis(file)] == [1, 0]
    assert evtx.call_count == 1
