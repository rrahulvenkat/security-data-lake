from __future__ import annotations

import time
from pathlib import Path
import redis
from security_lake.config import RAW_LOG_STREAM, REDIS_URL

def stream_file_to_redis(file_path: Path, source_hint: str = "auto", eps_limit: int = 0) -> int:
    """Publishes raw log lines or EVTX/XML records into Redis Streams."""
    client = redis.Redis.from_url(REDIS_URL, decode_responses=True)
    sent = 0
    delay = (1.0 / eps_limit) if eps_limit > 0 else 0.0

    with file_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            client.xadd(
                RAW_LOG_STREAM,
                {
                    "raw_line": line,
                    "file_name": file_path.name,
                    "source_hint": source_hint,
                    "ingested_at": str(time.time()),
                },
                maxlen=100_000,  # Cap stream memory usage
            )
            sent += 1
            if delay > 0:
                time.sleep(delay)

    print(f"[PRODUCER] Published {sent} events from {file_path.name} -> {RAW_LOG_STREAM}")
    return sent

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python -m security_lake.producer <path_to_log_file>")
        sys.exit(1)
    stream_file_to_redis(Path(sys.argv[1]))
