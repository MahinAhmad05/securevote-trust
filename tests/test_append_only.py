"""Tests for the lock-down: roles, privileges, triggers and log settings."""

import psycopg
import pytest
from psycopg import sql

import db

TABLES = ["used_token", "ballot", "audit_log"]
CHANGES = {
    "UPDATE": "UPDATE trust.{table} SET election_id = 'changed'",
    "DELETE": "DELETE FROM trust.{table}",
    "TRUNCATE": "TRUNCATE trust.{table}",
}


@pytest.fixture
def one_vote(vote):
    """A database with one stored vote, so UPDATE and DELETE have a row to hit."""
    assert vote("candidate-a")["status"] == "RECORDED"


# --- Layer 1: privileges. The app may only insert. --------------------------

@pytest.mark.parametrize("table", TABLES)
@pytest.mark.parametrize("operation", CHANGES)
def test_app_cannot_change_or_delete(one_vote, app_conn, table, operation):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute(CHANGES[operation].format(table=table))


@pytest.mark.parametrize("table", ["ballot", "used_token"])
def test_app_cannot_read_ballots_or_tokens(one_vote, app_conn, table):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute(f"SELECT * FROM trust.{table}")


def test_app_cannot_switch_off_triggers(app_conn):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("ALTER TABLE trust.ballot DISABLE TRIGGER ALL")


def test_app_cannot_create_objects_in_the_schema(app_conn):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("CREATE TABLE trust.extra (x int)")


def test_app_is_not_a_member_of_the_owner_role(admin_conn):
    member = admin_conn.execute("SELECT pg_has_role(%s, %s, 'MEMBER')", (db.APP_ROLE, db.OWNER_ROLE)).fetchone()[0]
    assert member is False


# --- The auditor may only read the three views. -----------------------------

@pytest.mark.parametrize("table", TABLES)
def test_auditor_cannot_read_the_tables(one_vote, auditor_conn, table):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        auditor_conn.execute(f"SELECT * FROM trust.{table}")


def test_auditor_cannot_insert(auditor_conn):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        auditor_conn.execute(
            "INSERT INTO trust.ballot VALUES ('3f1c9a44-0000-4000-8000-000000000001', 'election-1', 'candidate-a')"
        )


def test_auditor_reads_the_views_but_sees_no_system_columns(one_vote, auditor_conn):
    assert auditor_conn.execute("SELECT count(*) FROM trust.v_ballot").fetchone()[0] == 1
    assert auditor_conn.execute("SELECT count(*) FROM trust.v_audit_log").fetchone()[0] == 1
    assert auditor_conn.execute("SELECT used_tokens FROM trust.v_token_counts").fetchone()[0] == 1
    with pytest.raises(psycopg.errors.UndefinedColumn):
        auditor_conn.execute("SELECT xmin FROM trust.v_ballot")


def test_ballot_view_hides_the_insertion_order(vote, auditor_conn, admin_conn):
    for _ in range(20):
        vote("candidate-a")
    stored_order = [row[0] for row in admin_conn.execute("SELECT ballot_id FROM trust.ballot ORDER BY ctid")]
    view_order = [row[0] for row in auditor_conn.execute("SELECT ballot_id FROM trust.v_ballot")]
    assert view_order == sorted(stored_order)  # sorted by the random id, not by when it was stored
    assert view_order != stored_order


def test_token_view_shows_only_the_number(one_vote, auditor_conn):
    columns = [col.name for col in auditor_conn.execute("SELECT * FROM trust.v_token_counts").description]
    assert columns == ["election_id", "used_tokens"]


# --- Layer 2: triggers stop the owner too. ----------------------------------

@pytest.mark.parametrize("table", TABLES)
@pytest.mark.parametrize("operation", CHANGES)
def test_owner_is_stopped_by_the_triggers(one_vote, owner_conn, table, operation):
    with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
        owner_conn.execute(CHANGES[operation].format(table=table))


def test_owner_cannot_bypass_triggers_with_replica_mode(owner_conn):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        owner_conn.execute("SET session_replication_role = replica")


def test_triggers_also_stop_a_superuser_in_normal_mode(one_vote, admin_conn):
    with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
        admin_conn.execute("DELETE FROM trust.ballot")


# --- Log settings: the app's statements never reach the server log. ---------

def test_app_statements_are_not_logged(app_conn):
    assert app_conn.execute("SHOW log_statement").fetchone()[0] == "none"
    assert app_conn.execute("SHOW log_min_duration_statement").fetchone()[0] == "-1"


@pytest.mark.parametrize("setting", ["log_statement = 'all'", "log_min_duration_statement = 0"])
def test_app_cannot_switch_logging_on(app_conn, setting):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute(f"SET {setting}")


def test_role_setting_wins_over_a_database_setting(admin_conn, test_db):
    """Even if someone sets log_statement = 'all' for the database, sv_app is not logged."""
    database = sql.Identifier(test_db)
    admin_conn.execute(sql.SQL("ALTER DATABASE {} SET log_statement = 'all'").format(database))
    try:
        with db.connect("app", dbname=test_db) as conn:
            assert conn.execute("SHOW log_statement").fetchone()[0] == "none"
    finally:
        admin_conn.execute(sql.SQL("ALTER DATABASE {} RESET log_statement").format(database))
