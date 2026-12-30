from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
import duckdb
from security_lake.config import LAKE_EVENTS_DIR
from security_lake.kql import kql_to_sql
from security_lake.sink import EVENT_SCHEMA

class ThreatHunter:
    def __init__(self, parquet_glob: str = f"{LAKE_EVENTS_DIR}/**/*.parquet") -> None:
        self.con = duckdb.connect(":memory:")
        # The empty table adds, as NULL, any column that is newer than every file in the lake
        self.con.register("all_columns", EVENT_SCHEMA.empty_table())
        self.con.execute(f"""
            CREATE VIEW security_events AS
            SELECT * FROM read_parquet('{parquet_glob}', union_by_name=True, hive_partitioning=True)
            UNION ALL BY NAME SELECT * FROM all_columns;
        """)

    def run_sql(self, sql: str):
        return self.con.execute(sql).fetchdf()

    def run_kql(self, kql: str):
        sql = kql_to_sql(kql, table_name="security_events")
        return self.con.execute(sql).fetchdf()

    def generate_hunt_report(self, hunts_dir: Path, output_md: Path) -> None:
        """Executes all .sql and .kql files in hunts/ and writes a Markdown report."""
        lines = [
            "# Threat Hunting Report",
            f"*Generated UTC: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}*\n",
        ]

        for hunt_file in sorted(hunts_dir.iterdir()):
            if hunt_file.suffix not in {".sql", ".kql"}:
                continue
            query_text = hunt_file.read_text(encoding="utf-8")
            df = self.run_kql(query_text) if hunt_file.suffix == ".kql" else self.run_sql(query_text)

            lines.append(f"## Hunt: `{hunt_file.name}` ({len(df)} findings)")
            lines.append("```" + hunt_file.suffix.lstrip("."))
            lines.append(query_text.strip())
            lines.append("```\n")
            lines.append(df.to_markdown(index=False) if not df.empty else "_No anomalies matched._")
            lines.append("\n---\n")

        output_md.parent.mkdir(parents=True, exist_ok=True)
        output_md.write_text("\n".join(lines), encoding="utf-8")
        print(f"[REPORT] Saved threat-hunting findings to {output_md}")

if __name__ == "__main__":
    if not any(LAKE_EVENTS_DIR.rglob("*.parquet")):
        sys.exit(f"No events in {LAKE_EVENTS_DIR.resolve()} yet.\n"
                 "Start Redis and the worker, then stream some logs: steps 1, 3 and 4 in README.md.")
    hunter = ThreatHunter()
    hunter.generate_hunt_report(Path("hunts"), Path("results/HUNT_REPORT.md"))
