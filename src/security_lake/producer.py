from __future__ import annotations

import argparse
import hashlib
import io
import json
import time
from collections.abc import Iterator
from itertools import islice
from pathlib import Path
import redis
from detection_engine.evtx import Converter
from Evtx.Evtx import Evtx
from security_lake.config import RAW_LOG_STREAM, REDIS_URL, SENT_FILES

SEND_BATCH = 200  # Events sent to Redis at a time

class FirstBytes(io.RawIOBase):
    """The first bytes of a file, so that lines added while it is being read wait for the next time."""

    def __init__(self, file: io.RawIOBase, size: int) -> None:
        self.file, self.left = file, size

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        data = self.file.read(min(len(buffer), self.left))
        self.left -= len(data)
        buffer[:len(data)] = data
        return len(data)

def is_evtx(file_path: Path) -> bool:
    return file_path.suffix.lower() == ".evtx"

def evtx_events(file_path: Path) -> Iterator[str]:
    """Yields each event of a Windows .evtx file as XML, or "" for a damaged one, so that it doesn't stop the rest."""
    with Evtx(str(file_path)) as log:
        for record in log.records():
            try:
                xml = record.xml()
            except Exception:  # On damaged data, python-evtx raises anything from KeyError to its own errors
                xml = ""
            yield xml

def read_lines(file_path: Path, size: int | None = None) -> Iterator[str]:
    """Yields the lines in a text log's first `size` bytes, or one line of XML per event for a Windows .evtx file."""
    if not is_evtx(file_path):
        with file_path.open("rb", buffering=0) as f:
            head = io.BufferedReader(FirstBytes(f, file_path.stat().st_size if size is None else size))
            yield from io.TextIOWrapper(head, encoding="utf-8", errors="replace")
        return

    converter = Converter()
    yield from converter.lines(evtx_events(file_path))
    if converter.skipped:
        print(f"[PRODUCER] Skipped {converter.skipped} damaged events in {file_path.name}")

def already_sent(client: redis.Redis, file_path: Path) -> tuple[str, int, int]:
    """Returns the file's fingerprint and size, and how many of its events were sent before.

    A fingerprint is the size and hash of the content, so a renamed copy is recognized. A text log that has
    grown since still starts with the content sent before, so it is recognized too.
    """
    records = {name: json.loads(value) for name, value in client.hgetall(SENT_FILES).items()}
    size = file_path.stat().st_size
    earlier_sizes = set() if is_evtx(file_path) else {int(name.split(":")[0]) for name in records}

    digest, position, last_byte, sent, fingerprint = hashlib.sha256(), 0, b"", 0, ""
    with file_path.open("rb") as f:
        for stop in sorted({s for s in earlier_sizes if s < size} | {size}):
            while position < stop:
                data = f.read(min(1 << 20, stop - position))
                if not data:
                    raise OSError(f"{file_path} became shorter while it was being read")
                digest.update(data)
                position += len(data)
                last_byte = data[-1:]
            fingerprint = f"{stop}:{digest.hexdigest()}"
            if record := records.get(fingerprint):
                count = record["events"]
                if stop < size and record["finished"] and last_byte != b"\n":
                    count -= 1  # The last line was still being written, so send it again as a whole
                sent = max(sent, count)
    return fingerprint, size, sent

def stream_file_to_redis(file_path: Path, source_hint: str = "auto", eps_limit: int = 0, resend: bool = False) -> int:
    """Publishes raw log lines or Windows .evtx events into Redis Streams, except those already sent."""
    client = redis.Redis.from_url(REDIS_URL, decode_responses=True)
    fingerprint, size, skipped = already_sent(client, file_path)
    if resend:
        skipped = 0
    lines = (line for text in read_lines(file_path, size) if (line := text.strip()))
    if skipped:
        record = client.hget(SENT_FILES, fingerprint)
        if record and json.loads(record)["finished"]:
            lines = iter(())  # Nothing new: don't convert the whole file to find that out
        else:
            lines = islice(lines, skipped, None)

    sent = 0
    while batch := list(islice(lines, 1 if eps_limit > 0 else SEND_BATCH)):
        sent += len(batch)
        publish(client, batch, file_path.name, source_hint, fingerprint, {"events": skipped + sent, "finished": False})
        if eps_limit > 0:
            time.sleep(1.0 / eps_limit)
    if sent:
        publish(client, [], file_path.name, source_hint, fingerprint, {"events": skipped + sent, "finished": True})

    print(f"[PRODUCER] Published {sent} events from {file_path.name} -> {RAW_LOG_STREAM}")
    if skipped:
        print(f"[PRODUCER] Skipped {skipped} events that were sent before. To send them again, add --resend")
    return sent

def publish(client: redis.Redis, lines: list[str], file_name: str, source_hint: str, fingerprint: str, progress: dict) -> None:
    """Sends events and records the progress in one transaction, so a crash can't leave one without the other."""
    with client.pipeline(transaction=True) as transaction:
        for line in lines:
            transaction.xadd(
                RAW_LOG_STREAM,
                {
                    "raw_line": line,
                    "file_name": file_name,
                    "source_hint": source_hint,
                    "ingested_at": str(time.time()),
                },
                maxlen=100_000,  # Cap stream memory usage
            )
        transaction.hset(SENT_FILES, fingerprint, json.dumps(progress))
        transaction.execute()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Sends a log file to Redis: text, JSONL or Windows .evtx.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--resend", action="store_true",
                        help="also send events that were sent before, for example after deleting the lake")
    args = parser.parse_args()
    if not args.file.is_file():
        parser.error(f"{args.file} is not a file")
    stream_file_to_redis(args.file, resend=args.resend)
