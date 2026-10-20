"""Database connections for SecureVote Trust.

This is the only file that reads passwords. Settings come from environment
variables; a local .env file (next to this file) fills in what is missing.
Each role only needs its own settings, so a deployed app never needs the
admin password.

Roles:
  app      -> sv_app      (submit.py: may only insert)
  auditor  -> sv_auditor  (verify_chain.py: may only read three views)
  admin    -> ADMIN_USER  (setup_db.py and the tests: superuser)
"""

import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv

ENV_FILE = Path(__file__).with_name(".env")
PLACEHOLDERS = {"your-postgres-password", "choose-a-password", "choose-another-password"}

OWNER_ROLE = "sv_owner"
APP_ROLE = "sv_app"
AUDITOR_ROLE = "sv_auditor"
TEST_DB_SUFFIX = "_test"


def get_setting(name: str) -> str:
    """Return one setting, or raise a clear error if it is missing or still a placeholder."""
    load_dotenv(ENV_FILE)  # does not overwrite variables that are already set (useful in CI)
    value = os.environ.get(name, "")
    if value == "":
        raise RuntimeError(f"Setting {name} is missing. Copy .env.example to .env and fill it in.")
    if value in PLACEHOLDERS:
        raise RuntimeError(f"Setting {name} still has the example value. Edit your .env file.")
    return value


def database_name(test: bool = False) -> str:
    """Name of the development database, or of the separate test database."""
    name = get_setting("DB_NAME")
    return name + TEST_DB_SUFFIX if test else name


def connect(role: str, dbname: str | None = None) -> psycopg.Connection:
    """Open a connection as 'app', 'auditor' or 'admin'. Autocommit is on; use conn.transaction()."""
    if role == "app":
        user, password = APP_ROLE, get_setting("APP_PASSWORD")
    elif role == "auditor":
        user, password = AUDITOR_ROLE, get_setting("AUDITOR_PASSWORD")
    elif role == "admin":
        user, password = get_setting("ADMIN_USER"), get_setting("ADMIN_PASSWORD")
    else:
        raise ValueError(f"unknown role {role!r}")
    conn = psycopg.connect(
        host=get_setting("DB_HOST"),
        port=get_setting("DB_PORT"),
        dbname=dbname or database_name(),
        user=user,
        password=password,
        autocommit=True,
        connect_timeout=10,
        client_encoding="utf8",
        application_name=f"securevote-trust-{role}",
    )
    if role == "app":
        # submit.py relies on READ COMMITTED: after waiting for the per-election
        # lock it must see the row that the previous voter just committed.
        conn.isolation_level = psycopg.IsolationLevel.READ_COMMITTED
    return conn
