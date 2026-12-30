"""Expanded database-error signatures for VulnLens.

Educational use only: only scan systems you own or have explicit
written permission to test.
"""
import re

# (database, pattern) — error text leaked by common database engines.
SQL_ERROR_SIGNATURES = [
    ("mysql", r"you have an error in your sql syntax"),
    ("mysql", r"warning: mysql"),
    ("mysql", r"mysql_fetch_(array|assoc|object)\(\)"),
    ("mysql", r"supplied argument is not a valid mysql"),
    ("mariadb", r"mariadb server version for the right syntax"),
    ("postgresql", r"pg_query\(\)"),
    ("postgresql", r"postgresql.{0,40}error"),
    ("postgresql", r"syntax error at or near"),
    ("postgresql", r"psycopg2\.errors"),
    ("sqlite", r"sqlite3?\.operationalerror"),
    ("sqlite", r"sqlite error"),
    ("sqlite", r"unrecognized token:"),
    ("mssql", r"unclosed quotation mark"),
    ("mssql", r"microsoft ole db provider for sql server"),
    ("mssql", r"\[microsoft\]\[odbc sql server driver\]"),
    ("oracle", r"quoted string not properly terminated"),
    ("oracle", r"\bora-\d{5}\b"),
    ("mongodb", r"mongoerror"),
    ("mongodb", r"e11000 duplicate key"),
    ("generic", r"odbc.{0,40}driver"),
    ("generic", r"sqlstate\[\w+\]"),
    ("generic", r"syntax error.{0,30}sql"),
]

_COMPILED = [(db, re.compile(p, re.I)) for db, p in SQL_ERROR_SIGNATURES]
SQL_ERRORS = re.compile("|".join(p for _, p in SQL_ERROR_SIGNATURES), re.I)


def detect_sql_error(text: str):
    """Return (database, matched_text) if DB error text is present, else None."""
    if not text:
        return None
    for db, pattern in _COMPILED:
        m = pattern.search(text)
        if m:
            return db, m.group(0)
    return None
