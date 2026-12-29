from __future__ import annotations

import re

_COMMENT_OR_STRING = re.compile(
    r"""
      //[^\n]*
    | @"(?:[^"\n]|"")*"   | @'(?:[^'\n]|'')*'      # verbatim: a quote inside is doubled
    | "(?:\\.|[^"\\\n])*" | '(?:\\.|[^'\\\n])*'    # regular: a quote inside is \" or \'
    """,
    re.VERBOSE,
)
_PLACEHOLDER = re.compile(r"\x00(\d+)\x00")
_TEXT_FILTER = re.compile(r"(\w+) (==|!=|=~|!~|contains) (\x00\d+\x00|\( \x00\d+\x00 \))")
_IN_FILTER = re.compile(r"(\w+) in (\( [^()]* \))")

# These are always true or false, because KQL has no missing text, only "". SQL's = and <> give NULL for a
# missing value instead, which drops the row even inside not(...).
# CONTAINS is used rather than LIKE so that % and _ in the search text are not wildcards.
_TEXT_OPERATORS = {
    "==": "{column} IS NOT DISTINCT FROM {text}",
    "!=": "{column} IS DISTINCT FROM {text}",
    "=~": "LOWER({column}) IS NOT DISTINCT FROM LOWER({text})",
    "!~": "LOWER({column}) IS DISTINCT FROM LOWER({text})",
    "contains": "COALESCE(CONTAINS(LOWER({column}), LOWER({text})), FALSE)",
}

# The only words allowed before a "(". Many other functions exist in DuckDB too, but with another meaning:
# its substring() counts from 1, for example, and KQL's from 0.
_ALLOWED_CALLS = {"where", "and", "or", "not", "in", "contains", "count", "countif", "sum", "avg", "min", "max"}

def _sql_string(literal: str) -> str:
    """Converts a KQL string literal to a SQL one."""
    if literal.startswith("@"):
        quote = literal[1]
        text = literal[2:-1].replace(quote * 2, quote)
    else:
        # Other backslashes are kept, so "C:\temp" matches that path even without doubling them
        text = re.sub(r"\\u([0-9a-fA-F]{4})|\\([\\\"'])", lambda m: chr(int(m[1], 16)) if m[1] else m[2], literal[1:-1])
    return "'" + text.replace("'", "''") + "'"

def _sort_key(key: str) -> str:
    """Spells out KQL's defaults: descending order, with missing values at the low end."""
    match = re.fullmatch(r"(\w+)(?: (asc|desc))?(?: nulls (first|last))?", key.strip(), re.IGNORECASE)
    if not match:
        raise ValueError(f"Unsupported KQL sort key: {key.strip()}")
    direction = (match[2] or "desc").upper()
    return f"{match[1]} {direction} NULLS {match[3] or ('FIRST' if direction == 'ASC' else 'LAST')}"

def kql_to_sql(kql_query: str, table_name: str = "security_events") -> str:
    """
    Translates core KQL pipe queries into DuckDB SQL:
      SecurityEvents
      | where source == "windows" and command_line contains "powershell"
      | summarize count() by host, process
      | order by count_ desc
      | take 10

    Steps: where, summarize, project, order by (or sort by) and take (or limit), in any order.
    Text filters: ==, !=, =~, !~, contains, in (...) and not(...).
    Other KQL fails with an error, rather than returning the wrong rows.
    """
    literals: list[str] = []

    def mask(match: re.Match[str]) -> str:
        if match[0].startswith("//"):
            return " "
        literals.append(_sql_string(match[0]))
        return f" \x00{len(literals) - 1}\x00 "

    def text_column(column: str, text: str) -> str:
        """The column to compare with this text. When the text includes "", a missing value has to match it."""
        has_empty = any(literals[int(index)] == "''" for index in _PLACEHOLDER.findall(text))
        return f"COALESCE({column}, '')" if has_empty else column

    def text_filter(match: re.Match[str]) -> str:
        column, operator, text = match.groups()
        return _TEXT_OPERATORS[operator].format(column=text_column(column, text), text=text)

    def in_filter(match: re.Match[str]) -> str:
        column, texts = match.groups()
        return f"COALESCE({text_column(column, texts)} IN {texts}, FALSE)"

    def expression(kql: str) -> str:
        sql = _IN_FILTER.sub(in_filter, _TEXT_FILTER.sub(text_filter, kql))
        sql = sql.replace("==", "IS NOT DISTINCT FROM").replace("!=", "IS DISTINCT FROM")
        if unsupported := re.search(r"!\S*|=~|(?<= )=(?= )", sql):  # "=" alone names a column in KQL
            raise ValueError(f"Unsupported KQL operator: {unsupported[0]}")
        return sql

    # Swap string literals for placeholders, so a | or == inside quotes is not read as KQL syntax,
    # and put exactly one space around everything else, so that the patterns above can rely on it
    masked = _COMMENT_OR_STRING.sub(mask, kql_query).rstrip("; \r\n\t")
    if unsupported := re.search(r"[^\w\s\x00|=!~<>(),.*/+-]", masked):
        raise ValueError(f"Unsupported KQL syntax: {unsupported[0]!r}")
    masked = re.sub(r"==|!=|=~|!~|<=|>=|[|=<>(),]", r" \g<0> ", masked)
    for call in re.findall(r"(\S*\w)\s+\(", masked):
        if call.lower() not in _ALLOWED_CALLS:
            raise ValueError(f"Unsupported KQL: {call}(...)")

    steps = [" ".join(step.split()) for step in masked.split("|") if step.strip()]
    if not steps or not re.fullmatch(r"\w+", steps[0]):
        raise ValueError("A KQL query has to start with a table name")

    # Like a KQL pipe, every step works on the result of the one before it
    sql = f"SELECT * FROM {table_name}"
    for step in steps[1:]:
        name, _, rest = step.partition(" ")
        name = name.lower()

        if name == "where":
            sql = f"SELECT * FROM ({sql}) WHERE {expression(rest)}"

        elif name == "summarize":
            aggregates, *groups = re.split(" by ", expression(rest), maxsplit=1, flags=re.IGNORECASE)
            aggregates = aggregates.replace("count ( )", "COUNT(*) AS count_").replace("countif (", "COUNT(*) FILTER (WHERE")
            if groups:
                sql = f"SELECT {groups[0]}, {aggregates} FROM ({sql}) GROUP BY {groups[0]}"
            else:
                sql = f"SELECT {aggregates} FROM ({sql})"

        elif name == "project":
            sql = f"SELECT {expression(rest)} FROM ({sql})"

        elif name in ("order", "sort") and rest.lower().startswith("by "):
            sql = f"SELECT * FROM ({sql}) ORDER BY {', '.join(map(_sort_key, rest[3:].split(',')))}"

        elif name in ("take", "limit"):
            sql = f"SELECT * FROM ({sql}) LIMIT {rest}"

        else:
            raise ValueError(f"Unsupported KQL step: {name}")

    return _PLACEHOLDER.sub(lambda m: literals[int(m[1])], sql) + ";"
