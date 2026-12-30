import os
from pathlib import Path

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
RAW_LOG_STREAM = "security:raw_logs"
ALERT_STREAM = "security:alerts"
DLQ_STREAM = "security:dlq"
SENT_FILES = "security:sent_files"  # Which files the producer has sent, and how far it got

CONSUMER_GROUP = "detection_lake_workers"
CONSUMER_NAME = "worker-1"  # Unique per running worker: it resumes unfinished messages by this name

LAKE_DIR = Path(os.environ.get("SECURITY_LAKE_DIR", "data_lake"))
LAKE_EVENTS_DIR = LAKE_DIR / "events"
LAKE_ALERTS_DIR = LAKE_DIR / "alerts"
SIGMA_RULES_DIR = Path("rules/sigma")

BATCH_SIZE = 500          # Flush to Parquet every 500 events
FLUSH_INTERVAL_SEC = 5.0  # Or every 5 seconds
