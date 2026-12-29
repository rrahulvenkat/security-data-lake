from __future__ import annotations

import re

def kql_to_sql(kql_query: str, table_name: str = "security_events") -> str:
    """
    Translates core KQL pipe queries into DuckDB SQL:
      SecurityEvents
      | where source == "windows" and command_line contains "powershell"
      | summarize count() by host, process
      | order by count_ desc
      | take 10
    """
    stages = [s.strip() for s in kql_query.strip().split("|") if s.strip()]
    if not stages:
        raise ValueError("Empty KQL query")

    # First token is table name
    select_clause = "*"
    where_clauses = []
    group_by_clause = ""
    order_by_clause = ""
    limit_clause = ""

    for stage in stages[1:]:
        lower = stage.lower()
        if lower.startswith("where "):
            cond = stage[6:].strip()
            cond = cond.replace("==", "=")
            cond = re.sub(r'(\w+)\s+contains\s+"([^"]+)"', r"LOWER(\1) LIKE LOWER('%\2%')", cond)
            where_clauses.append(cond)

        elif lower.startswith("summarize "):
            expr = stage[10:].strip()
            if " by " in expr.lower():
                agg_part, grp_part = re.split(r"\s+by\s+", expr, maxsplit=1, flags=re.IGNORECASE)
                agg_sql = agg_part.replace("count()", "COUNT(*) AS count_")
                select_clause = f"{grp_part.strip()}, {agg_sql}"
                group_by_clause = f"GROUP BY {grp_part.strip()}"
            else:
                select_clause = expr.replace("count()", "COUNT(*) AS count_")

        elif lower.startswith("project "):
            select_clause = stage[8:].strip()

        elif lower.startswith("order by ") or lower.startswith("sort by "):
            order_by_clause = f"ORDER BY {stage[9:].strip()}"

        elif lower.startswith("take ") or lower.startswith("limit "):
            limit_clause = f"LIMIT {stage[5:].strip()}"

    sql_parts = [f"SELECT {select_clause}", f"FROM {table_name}"]
    if where_clauses:
        sql_parts.append("WHERE " + " AND ".join(where_clauses))
    if group_by_clause:
        sql_parts.append(group_by_clause)
    if order_by_clause:
        sql_parts.append(order_by_clause)
    if limit_clause:
        sql_parts.append(limit_clause)

    return "\n".join(sql_parts) + ";"
